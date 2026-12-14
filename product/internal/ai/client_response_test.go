package ai

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChatParsesFinalAnswerWithoutReplayingReasoningContent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message": map[string]any{
					"role": "assistant", "content": "سلام، خوبم.",
					"reasoning_content": "private model reasoning must not enter chat history",
				},
			}},
		})
	}))
	defer srv.Close()

	msg, err := NewClient(srv.URL, "", "test").Chat(context.Background(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Content != "سلام، خوبم." {
		t.Fatalf("content = %q", msg.Content)
	}
	if strings.Contains(msg.Content, "private model reasoning") {
		t.Fatal("reasoning content leaked into the user-facing answer")
	}
	encoded, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "reasoning_content") {
		t.Fatalf("provider-specific reasoning metadata was replayed: %s", encoded)
	}
}

func TestChatRejectsReasoningOnlyResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "length",
				"message": map[string]any{
					"role": "assistant", "content": "",
					"reasoning_content": "private reasoning text",
				},
			}},
		})
	}))
	defer srv.Close()

	_, err := NewClient(srv.URL, "", "test").Chat(context.Background(), nil, nil)
	if err == nil || !strings.Contains(err.Error(), "reasoning-only response") {
		t.Fatalf("expected a reasoning-only response error, got %v", err)
	}
	if strings.Contains(err.Error(), "private reasoning text") {
		t.Fatal("provider reasoning leaked through the error")
	}
}

func TestProviderTimeoutUsesLongerDeadlineForPrivateEndpoints(t *testing.T) {
	for _, endpoint := range []string{
		"http://10.77.10.2:18642/v1",
		"http://127.0.0.1:11434/v1",
		"http://qwen4.lab.local/v1",
	} {
		if got := providerTimeout(endpoint); got != localProviderTimeout {
			t.Errorf("providerTimeout(%q) = %s, want %s", endpoint, got, localProviderTimeout)
		}
	}
	if got := providerTimeout("https://api.openai.com/v1"); got != defaultProviderTimeout {
		t.Fatalf("public provider timeout = %s, want %s", got, defaultProviderTimeout)
	}
}

func TestChatHonorsConfiguredRequestDeadline(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(srv.URL, "", "test", 30*time.Millisecond)
	_, err := c.Chat(context.Background(), nil, nil)
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected request deadline error, got %v", err)
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request never reached the provider")
	}
	if !strings.Contains(err.Error(), "timed out after 30ms") {
		t.Fatalf("timeout error is not actionable: %v", err)
	}
}

func TestChatResponseBodyReadHonorsRequestDeadline(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		close(started)
		<-release
	}))
	defer srv.Close()

	c := newClient(srv.URL, "", "test", 30*time.Millisecond)
	_, err := c.Chat(context.Background(), nil, nil)
	close(release)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected response-body deadline error, got %v", err)
	}
	select {
	case <-started:
	default:
		t.Fatal("provider did not send response headers")
	}
	if !strings.Contains(err.Error(), "while reading the response") {
		t.Fatalf("response-body timeout is not actionable: %v", err)
	}
}

func TestChatCallerCancellationDoesNotTripProviderCircuit(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := newClient(srv.URL, "", "test", time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := c.Chat(ctx, nil, nil)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("request never reached the provider")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			close(release)
			t.Fatalf("expected caller cancellation, got %v", err)
		}
	case <-time.After(time.Second):
		close(release)
		t.Fatal("caller cancellation did not stop the provider request")
	}
	close(release)
	if err := c.breaker.allow(time.Now()); err != nil {
		t.Fatalf("caller cancellation must not trip the provider circuit: %v", err)
	}
}

[executed on device: lab-farman (1e27526f-7012-4c0b-a188-9b7c434a2f51)]