# Capability contract — 0.13.2-farman-mcp.2
Source: pinned OpenRMM 076bd755064916ab6fa2db6bc9c5a948eb1cc50d. The current authenticated tool catalog is authoritative; availability differs by role.
| Tool | Workflow | Side effect |
|---|---|---|
| list_devices | resolve exact agent ID and OS | inventory lookup |
| get_inventory | last collected hardware/software/services | inventory lookup |
| fleet_summary | aggregate fleet report | lookup |
| list_patches | available/missing patches | lookup |
| get_job_status | inspect durable job ID and result | lookup |
| propose_script | submit requested single-device job | creates approval-gated job; not execution |
| propose_bulk_deploy | explicitly scoped multi-device proposal | creates review-gated batches; not execution |
| cancel_job | cancel a specific requested job | mutation, may stop process |
| query_device | inspect requested current device state if exposed | may require approval/autonomy; do not classify as inherently read-only |
| run_preapproved_action | only an explicitly released action and authorized scope | may execute; never substitute for arbitrary scripts |
Use only the tools actually exposed by the current authenticated connection.
Use current schemas for parameter names and limits. No direct file/terminal/desktop MCP claim. Console and REST capability are separate.

Configure your own HTTPS endpoint and use approved OAuth discovery and registration.

## Native autonomy and identity
Prefer the existing fixed `query_device` operation to an unnecessary new script. `list_preapproved_actions` reports released actions and whether automatic execution is allowed; `run_preapproved_action` is limited to the released script and declared parameters. Do not assume any action is released. The new agent execution_identity field is a separately tested candidate, not a live accepted capability; absence means unknown. Agent process identity is not AI authority or future job identity.
