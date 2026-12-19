# Security overview

This repository is public. Keep secrets, tenant identifiers, subscription
identifiers, real resource names, private addresses, local paths, personal
data, copied vendor documentation, and unredacted incident evidence out of
tracked files, commit messages, issues, pull requests, logs, and artifacts.

Report vulnerabilities through GitHub private vulnerability reporting as
described in `SECURITY.md`. Public issues are for non-sensitive product
defects only.

Changes arrive through pull requests. Public workflows do not receive secrets
or cloud identity, and do not contain cloud-login actions, target values, or
deployment commands. Exact deployment targets and identities remain outside
the public repository. Trusted workflows pin actions to immutable commits,
use restricted permissions, and invoke only reviewed scripts. Release
approval remains manual.

Before a push, run:

```text
python -B tools/hygiene/check.py
```

The command scans the complete candidate workspace and outgoing commits, lints
workflows, runs the focused Python checks, and verifies locked restore inputs
without writing feed configuration.
The read-only settings verifier reports pass or fail for each settings group:

```text
python -B tools/github/verify.py --repository owner/repository
```
