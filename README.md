# Augur

Augur is an Azure Monitor autopilot. It derives workload monitoring specifications from evidence through a model; the operator does not supply a resource-type alert-rule list.

**Documentation:** [GitHub Pages](https://tinodo.github.io/augur/)

**Status:** public implementation bootstrap. The repository contains five isolated .NET worker hosts, the pinned Herald v2 feed contract, offline conformance and execution verifiers, rule-operation contracts, locked build policy, security controls, and an exact temporary Azure Flex proof harness. The worker hosts and policy tools are reviewable code; they are not yet a production end-to-end monitoring runtime.

The completed Flex proof was isolated and temporary: it observed one worker trace and one request, rejected anonymous access, generated no alerts, and was fully removed afterward. Augur is not currently integrated into an ongoing Azure environment. The private network and private DNS path used by that proof was test-only, not a standing or required production baseline.

**Licence:** [MIT](LICENSE).

Microsoft Azure, Azure Monitor, and the named Microsoft services are trademarks of the Microsoft group of companies. They are named only to describe the technologies Augur uses; no endorsement is implied.
