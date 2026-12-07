# Contributing

Thanks for helping improve 1337 Security Workbench.

Before making changes, read [DEVELOPMENT_PROTOCOL.md](DEVELOPMENT_PROTOCOL.md). It is the canonical engineering and Git workflow for this repository.

For a normal contribution:

1. Start from an existing issue or open one first.
2. Create a local branch from current `develop` and complete the owning Task there.
3. Use small commits with focused tests. Include relevant documentation.
4. Review the whole diff and verify locally testable acceptance before publishing
   the reviewed commits together in one push.
5. Attach the local test results, commands and exact tested SHA to both Task and pull request to `develop`. Follow the
   [development flow](docs/RELEASE_WORKFLOW.md#normal-development-flow) for
   existing drafts, review fixes and required checks.

The Python naming audit in CI checks function and method names, parameters, and
function-scope local bindings. Module-level bindings and class fields require
separate review. See the [naming audit implementation](tools/python_naming.py).

Do not report security vulnerabilities in public issues. Follow [SECURITY.md](SECURITY.md) instead.
