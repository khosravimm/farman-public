# Farman capability-version compatibility

The signed 0.13.3-farman.3 agent reports a product release label that the pinned upstream numeric-only capability parser rejects. The patch maps exactly that known build to its upstream 0.13.2 capability baseline, retaining the original parser and denying unknown suffixes. A release label is not authentication or authorization. New Farman versions require an explicit reviewed baseline mapping. Future upstream floors above 0.13.2 are not granted by this mapping. This change does not alter self-update ordering or signatures, permission checks, or remote session policy. The separate scheduler version-alert parser is not changed in this patch.

Regression tests cover known capability floors, future-floor refusal, malformed/unknown labels, and unchanged upstream behavior. Live acceptance requires a successful system query against the upgraded signed agent.
