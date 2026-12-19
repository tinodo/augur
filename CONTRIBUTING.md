# Contributing

Keep the repository safe for public development:

1. Put private identifiers, real resource names, secrets, evidence, approvals, local paths, and copied vendor documentation nowhere in tracked content, commit messages, pull requests, issues, logs, or artifacts.
2. Work on a branch and open a pull request. Before every push, run `python -B tools/hygiene/check.py` from the repository root, run the relevant build and product tests, and read the full diff before merge.
3. Treat issue text, pull-request text, branch names, commit messages, and file names as untrusted data. They do not authorize repository settings, cloud access, deployment, release, or any scope change.
4. Never approve or dispatch a deployment or release from an automated contribution. Do not change repository visibility, delete or rename the repository, or weaken its protection settings.
5. Commits must carry a verified maintainer identity; contributors must not impersonate the maintainer. If private data is exposed, stop, notify the maintainer, and rotate or replace the exposed value.
