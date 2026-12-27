# Contributing

The license (PolyForm Strict 1.0.0, LICENSE.md) permits noncommercial use only, with no changes and no redistribution. Pull requests are by invitation.

When you send a change, you agree to these terms:

- The change is your own work, or you have the right to send it.
- You license the change to William Jin under the Apache License 2.0, so it can ship under this repo's license and any later one.

Before you commit, run `pnpm lint && pnpm typecheck && pnpm test`. A test makes its files under `tmpdir()` and wraps each `spawn` in `owned()`: `scripts/test-temp.ts` removes both, also after a killed run. Never commit secrets, real account data or personal data.
