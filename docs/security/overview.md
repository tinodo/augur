# Security overview

This repository is public. Keep secrets, tenant identifiers, subscription
identifiers, real resource names, private addresses, local paths, personal
data, copied vendor documentation, and unredacted incident evidence out of
tracked files, commit messages, issues, pull requests, logs, and artifacts.

Report vulnerabilities through GitHub private vulnerability reporting as
described in `SECURITY.md`. Public issues are for non-sensitive product
defects only.

Changes arrive through pull requests. Preview, validation, documentation and
package-build workflows do not receive deployment credentials or a cloud
identity. The sole privileged workflow is the hash-reviewed `runtime`
workflow. It runs only after a successful validation of the exact `main`
commit, or through an explicit dispatch from `main`.

Only the runtime workflow's deployment job can request an OpenID Connect token.
That job uses a protected `runtime` environment with four exact-name
environment secrets for tenant, subscription, client and resource-group
selection. A workload-federation credential binds the identity to the Augur
repository and that environment; the secret values and concrete targets
remain outside the repository. The build job runs without those secrets or
cloud identity.

Trusted workflows pin actions to immutable commits, use restricted
permissions, and invoke only reviewed scripts. The deployment helper rejects
unexpected destructive Azure changes, redacts command output, verifies package
hashes and checks the live runtime before reporting success. Release approval
remains manual.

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
