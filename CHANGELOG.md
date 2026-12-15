# Changelog

All notable changes to DSH Password Manager are documented here. This project
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic
versioning.

## [Unreleased]

### Changed

- Clarified the username-only fallback wording: it imports the website and
  username first, then lets you fill in each password in Edit.
- Documentation now defaults to Simplified Chinese in [README.md](README.md);
  the English guide is at [README.en.md](README.en.md), with a language
  switcher at the top of both files.

## [0.2.0] - 2026-12-15

### Added

- Import from Chrome in the Passwords settings page, with a CSV file picker,
  import summary, optional overwrite and an optional usernames-only mode.
- Username-only entries for Chrome exports without passwords. They show a
  "No password set" badge and stay out of autofill until a password is added.
- Manual fallback for environments where Chrome export is unavailable: paste
  `website username` lines and add passwords later in Edit.
- Host `/password-manager/import-chrome` route with authenticated CSV and
  username-line import, 8 MiB and 20,000-row limits, and merge/overwrite rules.
- Contribution guide, changelog, test workflow and documentation preview image.

### Changed

- The public package is named `dsh-password-manager` and versioned `0.2.0`.
- Passwordless entries are returned with `hasPassword: false` metadata but are
  excluded from autofill match results.

### Security

- CSV import validates headers, skips non-HTTP(S) addresses, normalizes origins,
  never lets an empty row erase a password, and reuses the encrypted vault.
- Chrome import does not read Chrome's local password database or OS keys.

## [0.1.0] - 2026-12-15

### Added

- Initial DSH Desktop password manager for the sidebar browser.
- AES-256-GCM vault, configurable storage folder, credential-store key,
  Settings page, save/update prompts, trusted-event autofill and the on-demand
  credential delivery protocol.
