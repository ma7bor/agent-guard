# Notes for AI coding agents working on this repo

- Read CONTRIBUTING.md first. Runtime code is `cli.js` only, with zero dependencies.
- Run `node --test` and `npm run demo` before proposing changes.
- Test samples must be defanged: `example.invalid` domains, fake keys, and invisible characters built in code (see `tag()` in `test.js`), never pasted raw.
- This file is protected by `.agent-guard.lock` and CODEOWNERS. Changes to it need maintainer review.
