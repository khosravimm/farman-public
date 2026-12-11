# L4 identity runtime candidate

This is a restrictive, optional server gate, not general privileged execution.
When FARMAN_L4_IDENTITY_POLICY_FILE is set, every automatic MCP preapproved
action must additionally match the operator-provisioned identity grant:
individual authenticated user scope, device, environment, script ID, current
native release hash, unexpired/nonrevoked grant. The file is re-read each time.
The configured deployment must mount the policy read-only, controlled by the
operator, never by an endpoint or MCP client. Native permission, release,
approval, deny-list, device scope and rate controls are unchanged.

Only the explicitly reviewed identity diagnostics are in this first candidate's
operational scope. The gate does not grant permissions or elevate Agent identity.
An absent setting leaves existing native behavior unchanged (L4 inactive).
Malformed, expired, revoked, ambiguous, unmatched or unauditable decisions deny
automatic execution. No AI-created grants. In-flight jobs are not cancelled by
revocation; revocation is checked for new dispatch attempts. A distinct shared
API credential cannot satisfy an individual scoped grant. Production activation
and live grant lifecycle are not yet accepted.
