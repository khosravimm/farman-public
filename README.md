# فرمان | Farman
Self-hosted device management and MCP integration, developed as an overlay on [OpenRMM](https://github.com/openrmm-project/openrmm).
**Development candidate, not a production release.** No organization-specific deployment, credentials, live endpoint or operational audit data is included.

## Source and build
OpenRMM base: [pinned commit](https://github.com/openrmm-project/openrmm/tree/076bd755064916ab6fa2db6bc9c5a948eb1cc50d). The extensions directory holds Farman modifications and tests. The workflows describe the checkout, patch application, dependency resolution, build and test process for the server, console and agents. The example MCP skill points to a deliberately non-resolving placeholder; replace it with your authorized deployment endpoint before building the skill.

## Scope
- MCP OAuth/discovery compatibility and scoped device operations
- Console branding and native agent identity reporting
- Bounded workspace metadata queries and authorization policy components
- Candidate build and test pipelines; six platform build targets

Direct File/Terminal/Desktop MCP and production signed releases are not yet accepted. Do not deploy unsigned candidates.

## License
GNU Affero General Public License v3. See LICENSE and THIRD_PARTY_NOTICES. OpenRMM is the upstream project; Farman modifications are provided under AGPL-3.0. Upstream copyright and attribution remain intact.
