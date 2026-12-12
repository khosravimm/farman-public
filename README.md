# فرمان | Farman
Independent self-hosted device management and MCP integration.
**Development candidate, not a production release.** No organization-specific deployment, credentials, live endpoint or operational audit data is included.

## Historical source and build (retired; migration pending)
OpenRMM base: [pinned commit](https://github.com/openrmm-project/openrmm/tree/076bd755064916ab6fa2db6bc9c5a948eb1cc50d). The extensions directory holds Farman modifications and tests. Historical workflows are archived under docs/history/workflows and must not be executed. The independent engineering repository now contains the integrated product; this public repository awaits a reviewed distribution snapshot. No new signed release is available. The example MCP skill points to a deliberately non-resolving placeholder; replace it with your authorized deployment endpoint before building the skill.

## Scope
- MCP OAuth/discovery compatibility and scoped device operations
- Console branding and native agent identity reporting
- Bounded workspace metadata queries and authorization policy components
- Candidate build and test pipelines; six platform build targets

Direct File/Terminal/Desktop MCP and production signed releases are not yet accepted. Do not deploy unsigned candidates.

## License
GNU Affero General Public License v3. See LICENSE and THIRD_PARTY_NOTICES. OpenRMM is the upstream project; Farman modifications are provided under AGPL-3.0. Upstream copyright and attribution remain intact.

## Binding owner decision — 2026-12-11: independent development
**فرمان پروژه‌ای کاملاً مستقل است و از این تاریخ هیچ وابستگی توسعه‌ای، عملیاتی یا سازمانی به پروژه OpenRMM نباید داشته باشد.** توسعه، نگهداری، رفع اشکال، ساخت، آزمون، انتشار و استقرار صرفاً در چارچوب پروژه Farman انجام می‌شود. OpenRMM is historical source provenance only, not an active upstream, build input, runtime dependency or development target. Do not fetch, patch or track OpenRMM for future development. Consolidate the required existing source into Farman-controlled repositories and remove external source checkout/overlay dependencies; preserve applicable license, copyright, attribution and corresponding-source obligations. This decision supersedes conflicting earlier architecture/build instructions. Existing overlay workflows are migration debt, not evidence that independence has already been implemented. Technical migration and acceptance remain open until a clean independent build and regression tests pass.

## Repository governance
This public repository is one of the two primary Farman repositories; the other is the private engineering repository. Public source and releases must exclude organization-specific deployment information and secrets.
