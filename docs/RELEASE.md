# Release pipeline

The initial public source snapshot is a development candidate. Unsigned build artifacts and drafts are **not installable releases**. The draft pipeline assembles only immutable artifacts from a successful public build and uses the pinned upstream sidecar/installer payload, preserving licenses. It verifies all six agent binaries against recorded SHA-256 values and generates a dependency SBOM. Three alternate architectures are cross-compiled only; native acceptance and mixed-version sidecar compatibility remain open.

The release environment is restricted to main and requires owner approval. Permanent signing credentials must be provisioned by the owner in that environment, not in the repository or in messages. Use the upstream signing runbook (pinned OpenRMM docs/18-update-signing-runbook.md). Verify the package with tools/verify_release_artifacts.py using independently obtained public keys. A signed candidate is not a deployment authorization. Existing agents must retain strict verification; any trust transition requires explicit operator-controlled authorization and a separately accepted canary.

Do not include private endpoint settings, deployment evidence, or signing material in this public repository.

## Independent migration gate
The historical upstream-dependent release/build workflows are archived, not active on main. The protected release environment is retained. No signing or distribution may proceed from the old overlay pipeline. Import reviewed independent Farman product source, verify exact source lineage and license/notice coverage, and build using local Farman source only before restoring an active signing workflow. Do not transfer private operational records or secrets. No release authorization or trust change in this migration step.
