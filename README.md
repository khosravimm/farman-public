# فرمان | Farman

Independent self-hosted device management and MCP integration. **Source candidate; not an installed production release.**

The complete local product source is in [product/](product/). [SOURCE.json](SOURCE.json) records the exact engineering revision and Git product tree. Public distribution does not include internal deployment records, credentials, or private repository history.

## Independent server/console delivery
- Build from this repository's product tree only using the independent server-console workflow. No external OpenRMM checkout or patch operation.
- The protected release workflow signs the exact reviewed manifest on main using the existing release environment. It does not publish an agent update feed or authorize deployment.
- Server/console packages and agent release/update payloads are separate. Existing agent trust and signed feed must not be changed by this package.
- Historical upstream-derived workflows are retained under docs/history/workflows for provenance only.

## License and attribution
AGPL-3.0. Preserve copyright, third-party notices and corresponding source obligations. OpenRMM is historical source provenance, not an active development or runtime dependency.

## Binding owner decision — 2026-12-11: independent development
**فرمان پروژه‌ای کاملاً مستقل است و از این تاریخ هیچ وابستگی توسعه‌ای، عملیاتی یا سازمانی به پروژه OpenRMM نباید داشته باشد.** توسعه، نگهداری، رفع اشکال، ساخت، آزمون، انتشار و استقرار صرفاً در چارچوب پروژه Farman انجام می‌شود. OpenRMM is historical source provenance only, not an active upstream, build input, runtime dependency or development target. Do not fetch, patch or track OpenRMM for future development. Consolidate the required existing source into Farman-controlled repositories and remove external source checkout/overlay dependencies; preserve applicable license, copyright, attribution and corresponding-source obligations. This decision supersedes conflicting earlier architecture/build instructions. Existing overlay workflows are migration debt, not evidence that independence has already been implemented. Technical migration and acceptance remain open until a clean independent build and regression tests pass.

## Repository governance
This public repository is one of the two primary Farman repositories; the other is the private engineering repository. Public source and releases must exclude organization-specific deployment information and secrets.
