package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// AppSetting is a persisted runtime setting. Secret values are expected to be
// encrypted before reaching the store layer.
type AppSetting struct {
	Key       string    `json:"key"`
	Value     string    `json:"-"`
	IsSecret  bool      `json:"is_secret"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ListAppSettings returns all runtime settings keyed by name.
func (s *Store) ListAppSettings(ctx context.Context) (map[string]AppSetting, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, value, is_secret, updated_at FROM app_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AppSetting{}
	for rows.Next() {
		var st AppSetting
		if err := rows.Scan(&st.Key, &st.Value, &st.IsSecret, &st.UpdatedAt); err != nil {
			return nil, err
		}
		out[st.Key] = st
	}
	return out, rows.Err()
}

// GetAppSetting returns one setting by key.
func (s *Store) GetAppSetting(ctx context.Context, key string) (*AppSetting, error) {
	var st AppSetting
	err := s.pool.QueryRow(ctx, `SELECT key, value, is_secret, updated_at FROM app_settings WHERE key=$1`, key).
		Scan(&st.Key, &st.Value, &st.IsSecret, &st.UpdatedAt)
	if err == pgx.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &st, nil
}

// DeleteAppSetting removes a setting; a missing one is not an error.
func (s *Store) DeleteAppSetting(ctx context.Context, key string) error {
	return s.writeAppSetting(ctx, key, `DELETE FROM app_settings WHERE key=$1`, key)
}

// UpsertAppSetting writes a setting value.
func (s *Store) UpsertAppSetting(ctx context.Context, key, value string, secret bool) error {
	return s.writeAppSetting(ctx, key, `
		INSERT INTO app_settings (key, value, is_secret, updated_at)
		VALUES ($1,$2,$3,now())
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, is_secret=EXCLUDED.is_secret, updated_at=now()`,
		key, value, secret)
}

// Serialize the pause switch with the final autonomous send, even when the
// setting has never been saved and no row exists yet.
func (s *Store) writeAppSetting(ctx context.Context, key, sql string, args ...any) error {
	if key != "ai.autonomy_paused" {
		_, err := s.pool.Exec(ctx, sql, args...)
		return err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('autonomy:pause'))`); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, sql, args...); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// FarmanOperationalGroupImpact reports the current group membership and
// devices with their own policy; no setting values are exposed.
func (s *Store) FarmanOperationalGroupImpact(ctx context.Context, groupID string)(total,overrides int,err error){
 err=s.pool.QueryRow(ctx,`SELECT count(*),count(p.key) FROM agents a LEFT JOIN app_settings p ON p.key='farman.operational_limits.device.'||a.id::text WHERE a.group_id=$1 AND a.revoked_at IS NULL`,groupID).Scan(&total,&overrides)
 return
}


// GetFarmanOperationalDeviceSetting resolves the current device membership and
// the highest-precedence setting in one PostgreSQL statement snapshot.
// A missing setting is a valid deployment-default result; a missing agent is not.
func (s *Store) GetFarmanOperationalDeviceSetting(ctx context.Context, agentID string) (*AppSetting, string, string, error) {
	var row AppSetting
	var source, sourceID string
	var updated *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT CASE WHEN d.key IS NOT NULL THEN 'device' WHEN g.key IS NOT NULL THEN 'group' ELSE 'default' END,
		       CASE WHEN d.key IS NOT NULL THEN a.id::text WHEN g.key IS NOT NULL THEN a.group_id::text ELSE '' END,
		       COALESCE(d.key,g.key,''), COALESCE(d.value,g.value,''),
		       COALESCE(d.is_secret,g.is_secret,false), COALESCE(d.updated_at,g.updated_at)
		FROM agents a
		LEFT JOIN app_settings d ON d.key='farman.operational_limits.device.'||a.id::text
		LEFT JOIN app_settings g ON g.key='farman.operational_limits.group.'||a.group_id::text
		WHERE a.id=$1`, agentID).Scan(&source, &sourceID, &row.Key, &row.Value, &row.IsSecret, &updated)
	if err == pgx.ErrNoRows {
		return nil, "", "", ErrNotFound
	}
	if err != nil {
		return nil, "", "", err
	}
	if row.Key == "" {
		return nil, source, sourceID, nil
	}
	if updated != nil {
		row.UpdatedAt = *updated
	}
	return &row, source, sourceID, nil
}
