# Contributing

Thanks for improving DSH Password Manager.

## Change discipline

- Keep each commit focused on one change and use a Conventional Commits subject:
  `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `sec:` or `chore:`.
- Describe the user-visible reason in the commit body when it is not obvious.
- Run `node --test` before committing. Do not commit with failing tests.
- Update [CHANGELOG.md](CHANGELOG.md) for user-visible changes.
- Use semantic versions (`MAJOR.MINOR.PATCH`) and release tags such as `v0.2.0`.

## Keep secrets out of Git

Never commit a Chrome password export, `vault.json`, `.credentials.yaml`, tokens,
or screenshots containing real usernames, passwords or keys. The `.gitignore`
already excludes CSV files and vault files as a safety net; do not bypass it.

Use synthetic test data only. Security-sensitive changes should include a test
and an updated explanation in the README when the trust model changes.
