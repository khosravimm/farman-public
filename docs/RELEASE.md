# Independent server-console candidate release

Build local product source at exact public commit. The artifact contains Linux amd64 server, compiled console, license, notices, build information and a SHA256 manifest. The engineering product tree must match SOURCE.json. A distinct server-console version avoids relabeling or updating enrolled agents.

Protected signing is manually dispatched on main with the successful main build run, immutable artifact ID and reviewed manifest SHA-256. The release environment's existing reviewer and main policy remain intact. The signing job revalidates the manifest, compiles the local signer, verifies both configured public keys match their protected private keys, signs only SHA256SUMS and independently verifies both signatures. No private key in source or logs. Signed manifest covers archive and metadata; this is not the full six-agent update release format and must never be published to /dl as an agent feed.

A signed package is not deployment authorization. Stage, verify against independently selected trusted public keys, retain prior server/console images and database backup, preserve the current signed agent feed, apply versioned canary rollout and actual MCP acceptance. Do not mix the historical upstream overlay with the independent package. Historical workflows and release evidence remain archived.
