**English** | [简体中文](README.zh-CN.md)

# DSH Password Manager

A Chrome-like password manager for the DeepSeek Harness (DSH) in-app browser. Save a password without leaving the page, fill it after a trusted click, and keep the encrypted vault in a folder you choose.

![DSH password manager settings page with the Chrome import panel](docs/preview.png)

## What it does

- **Save and update prompts.** After a login is submitted with a trusted click or Enter, a prompt asks whether to save the new password or replace the saved one. Nothing is written until you confirm.
- **Fill saved passwords.** A key button appears when the focused login field belongs to a site with a saved login. Choose an account from the popup to fill the username and password. With one saved password and *Fill a single saved login automatically* enabled, a trusted click on the login field fills it directly. For keyboard use, Tab to a login field, press ↓ to open the list, Enter to choose, and Esc to close.
- **Manage passwords in Settings.** Open **Settings → Passwords**. Saved passwords come first: add, edit, delete, or search them. Below are the autofill switches and the encrypted storage location.
- **Import from Chrome.** Chrome Desktop can export saved passwords to a CSV after system verification. Choose that file in **Settings → Passwords → Import from Chrome** to import the URLs, usernames, and passwords together. Existing passwords are kept unless you explicitly enable overwrite. Username-only entries are supported too.
- **Configurable storage location.** The default is `<DSH_HOME>/password-manager` (`~/.dsh/password-manager` when `DSH_HOME` is unset). Changing the folder moves the encrypted vault after the new setting is saved; a failed save rolls the move back and the old location stays active.
- **Encrypted at rest.** The vault is one AES-256-GCM encrypted JSON document. Its 32-byte key is kept separately in DSH's credential store under `dsh-password-manager/master-key`.

## Where it works

Autofill is implemented for **DSH Desktop's right-sidebar Browser**, which renders each page in an Electron `<webview>`. A password is saved for the page's exact origin (`scheme://host:port`); paths and query strings never enter the vault.

The Web GUI renders sidebar pages in sandboxed iframes. A plugin in the DSH page cannot reach those frames, so autofill is not available there; managing the vault still works. External browsers and DSH's own account/policy login windows are outside this plugin's scope. Forms inside iframes (including same-origin iframes) and closed shadow roots are not reached by the login-field detector.

## Install

Install the published GitHub repository with **Plugins → Add plugin**, or:

```text
dsh plugin --profile <profile> add github:wingpuiLaw/dsh-password-manager
```

For local development, install this checkout directly instead:

```text
dsh plugin --profile <profile> add <path-to-dsh-password-manager>
```

To install it from a DSH plugin index, enable **Custom plugin indexes** under **Plugins → Experimental plugins**, then add this format-1 index URL in **Plugins → Discover → Add index source**:

```text
https://raw.githubusercontent.com/wingpuiLaw/dsh-password-manager/main/index.json
```

Then open **Settings → Passwords**. On the default Desktop layout, Settings is under the account menu at the bottom of the left sidebar.

## Settings and configuration

| Field | Default | Meaning |
|---|---|---|
| `vaultDir` | `""` | Empty uses `<DSH_HOME>/password-manager`. A non-empty value must be an absolute folder path (or start with `~/`). |
| `autoFillSingle` | `true` | Fill the only saved password after a trusted pointer click into a login field. Multiple saved passwords always use the popup. |
| `savePrompts` | `true` | Ask whether to save or update the password after a login control is clicked or Enter is pressed in a login form. |

The Settings page writes these fields through DSH's config editor. The fields are volatile, so a saved change takes effect in the running Host without restarting the plugin.

Changing the storage folder has these rules:

- An empty target folder receives the current vault; the old encrypted file is removed only after the setting is saved.
- A folder that already contains `vault.json` is adopted only when the current folder has no vault. If both folders contain vaults, the change is refused instead of guessing which copy to discard.
- A failed settings write removes a vault copy written to the new folder and keeps the old folder active.

Manual editing of `cordis.patch.yml` also works; the Settings page shows the resulting folder and values on its next load.

## Importing from Chrome

Chrome Desktop can export saved passwords. The plugin does not read Chrome's password database or its OS encryption keys.

1. In Chrome, open `chrome://password-manager/settings`, choose **Export passwords**, complete the system verification, and save the CSV file. (Chrome also documents the import/export format in its [password manager help](https://support.google.com/chrome/answer/13068232).)
2. In DSH, open **Settings → Passwords → Import from Chrome** and choose the exported CSV. The file is read locally by the DSH Host and is not uploaded anywhere else.
3. Review the import summary. It reports added, updated, unchanged, skipped-existing, invalid, and duplicate-merged rows.

Import rules:

- Headers are matched by name. A Chrome export normally has `name,url,username,password,note`; `url` and `username` are required and `password` is optional. Column order and extra columns do not matter. Quoted fields, commas, embedded newlines, UTF-8 BOM, and CRLF are handled.
- Only `http://` and `https://` addresses can be stored. The vault keeps just the origin (`scheme://host:port`); rows such as `android://…` or addresses without an HTTP(S) scheme are skipped and counted as invalid.
- Multiple rows for the same origin and username are merged. The last non-empty password wins, and an empty row never erases a non-empty one.
- Existing vault passwords are not replaced by default. Enable **Replace saved passwords when they differ** to update them. A previously imported entry with no password is filled in when a real password is imported for it.
- A row with a username but no password creates a **username-only** entry. It shows a "No password set" badge and stays out of autofill matches until you open **Edit** and set a password. This makes the fallback below useful without ever filling an empty password.
- If Chrome export is unavailable, expand **Chrome export not available? Import websites and usernames first** in the import panel and paste one `website username` per line (separated by a space or Tab). Both the website origin and username are imported; passwords are left blank and can be added later through **Edit**.
- Limits: 8 MiB CSV/text and 20,000 data rows per import.

The exported CSV is plaintext. Delete it from Downloads after importing; DSH stores only the encrypted vault.

## Security notes and limitations

- **Key storage.** The vault file is encrypted, but its key is stored by the DSH credential store under the record above. That store is currently a local file readable by the same OS user. This is protection for a copied or synced vault folder, not an OS-keychain boundary. Back up the DSH credential store together with the vault folder; without the key record the vault cannot be decrypted. If the key is missing while a vault file exists, the plugin refuses to replace the key so the old data is not silently destroyed.
- **Same-user processes.** Agent shell/file tools run as the same OS user. The plugin registers no agent tools and never sends decrypted vault contents to the model, but a same-user process with filesystem access can still read files the user can read.
- **Exact origins only.** Passwords saved for `https://example.com` are not sent to `https://sub.example.com`, another port, or an HTTP version of the same host.
- **Passwords are delivered on demand.** On page load the injected helper receives only the matching usernames for that exact origin, plus a random per-install secret. It never receives the password list. A password is fetched for one origin and username only after the helper reports a selection or submission from a trusted user event. That report is challenge-bound and HMAC-SHA-256 signed with the per-install secret; the parent verifies it before fetching and filling. Results that are unsigned, replayed, or from a synthetic event are rejected.
- **Main-world isolation is not a hard boundary.** The helper is injected with `webview.executeJavaScript` into the page's main world, with no separate extension world or preload. A page can still interfere with page globals and built-in APIs, can read the usernames that are eligible for autofill, and can read a password after it is filled into its own form. The signing and trusted-event checks raise the bar against a page forging a selection, but they cannot make a malicious main-world page safe. Do not use this plugin as the only defense against a malicious site.
- **DSH UI trust boundary.** The Host exposes authenticated routes: `/state`, `/matches`, `/credential`, `/save-check`, `/import-chrome`, `/save`, `/delete`, `/config`, and `/content.js` under `/password-manager`. `/matches` returns only usernames and ids for an exact origin; `/credential` returns one password for an exact origin and username; there is no endpoint that lists all passwords. Any authenticated DSH UI client can call these routes, so the DSH UI and the plugins you install into it are part of the trust boundary. Do not install untrusted UI plugins in a profile whose stored passwords you need to protect from that plugin.
- **Prompt timing.** The save prompt is offered after a trusted click or Enter, before knowing whether the server accepted the login. Dismiss it if the login failed.
- **No cross-process lock.** Two DSH processes or profiles pointed at the same storage folder can race and overwrite each other. Do not share one vault folder between concurrent DSH instances.
- **Vault size limit.** The vault file is limited to 8 MiB; reads and writes reject larger files with an error.
- **No previous-generation backup.** Each successful write atomically replaces `vault.json`; a `.bak` copy is not kept. Removing a saved password or moving the vault therefore does not securely erase old ciphertext from filesystem snapshots, backups, or SSD blocks.
- **No TOTP or password generation.** Passkeys, TOTP codes, and password generation are not implemented.

## Prior art and why this is a native plugin

Browser password managers such as [Bitwarden](https://github.com/bitwarden/clients) and [KeePassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser) provide form detection and origin matching, but rely on WebExtension APIs that are not available inside a DSH Electron `<webview>`. Their patterns informed the form and origin checks here; no code was copied.

DSH community integrations found during review — the [DSH integration for Agent Autofill](https://github.com/lifan-builds/agent-autofill/tree/main/integrations/dsh-plugin) and [dsh-bitwarden](https://github.com/Jindom/dsh-bitwarden) — connect an external vault or expose credentials to agent tooling rather than offering save/update prompts inside the in-app Browser. This plugin is an original DSH-native implementation with no third-party runtime dependencies. The DSH browser's `<webview>` guests and Electron's `executeJavaScript` made the injection possible.

## Development and tests

Runtime files are plain JavaScript; there is no build step.

```text
cd dsh-password-manager
node --test
```

The 32 shipped tests cover origin normalization, vault encryption/decryption, key loss, tamper detection, CRUD, storage-folder migration/rollback, authenticated Host routes, single-credential delivery, save classification without returning stored secrets, Chrome CSV and username-only import with merge/overwrite rules, passwordless-entry activation, atomic writes without a previous-generation copy, and the vault size limit. During development a jsdom harness exercised the content script's trusted-event rules and signed selection/capture flow, and real DSH Desktop checks exercised the sidebar browser, a strict-CSP local HTTP login page, the Settings page, the save prompt, and the Chrome import UI end to end.

## License

MIT. See [LICENSE](LICENSE).
