# Contributing to OnoOS

Thanks for your interest in OnoOS. The project is at an early planning stage, so discussions, design documents, and research are as welcome as code.

## Branch model

| Branch | Purpose |
| --- | --- |
| `main` | Stable branch. Documentation lands here. Releases are tagged from here. |
| `test` | Pre-release testing of code and builds. Receives `dev` when it is ready to be tested. |
| `dev` | Integration branch. **All contributions target `dev`.** |
| feature branches | Optional, one per change, e.g. `feature/object-manager`, `fix/boot-hang`. |

Flows:

- **Documentation** (README, CONTRIBUTING, ROADMAP, `docs/`, repository config): `dev` → pull request into `main`.
- **Code and builds:** `dev` → pull request into `test` for testing → `test` → `main` once tested and stable.
- **Releases** are tagged from `main` only.

Only the maintainer merges into `test` and `main` and publishes releases.

## Pull requests

- Keep pull requests small and focused on one change.
- Describe what changed and why, and how it was tested.
- Code, comments, commit messages, and documentation are written in **English**.

## Commit messages

Use a short imperative summary line (max ~72 characters), e.g. `Add initial object manager skeleton`, followed by a blank line and details if needed.

## Clean-room policy

OnoOS must stay legally clean:

- Do not submit code copied from, derived from, or written while looking at Microsoft source code (including leaked code) or disassembled Microsoft binaries.
- If you have seen Microsoft Windows source code, do not contribute to kernel, driver, or system DLL components.
- Public documentation (Microsoft Learn, SDK/WDK headers' documented behaviour, books) and black-box testing are fine.
- Code taken from other open-source projects must keep its licence notice and be compatible with the AGPL-3.0.

## Licence

By contributing, you agree that your contributions are licensed under the [AGPL-3.0](LICENSE).
