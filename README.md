# DSH Password Manager

A Chrome-like password manager for the DeepSeek Harness (DSH) in-app browser. Save a password without leaving the page, fill it after a trusted click, and keep the encrypted vault in a folder you choose.

中文说明见下方。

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

---

# DSH 密码管理器（中文）

为 DeepSeek Harness（DSH）内置浏览器提供类似 Chrome 的密码保存与自动填充。无需离开页面即可保存密码，在真实点击后填入，并把加密的密码库放在你指定的文件夹中。

## 功能

- **保存/更新提示**：用户真实点击登录按钮或在登录表单中按 Enter 后，提示是否保存新密码或替换已保存的密码；只有确认后才会写入。
- **填充已保存的密码**：聚焦的登录输入框所在站点有匹配的已保存密码时，会出现钥匙按钮。打开列表并选择账号即可填充用户名和密码。若只保存了一个密码且启用了“仅有一个账号时自动填充”，真实点击登录输入框时会直接填充。键盘用户可先按 Tab 聚焦登录输入框，按 ↓ 打开列表，按 Enter 选择，按 Esc 关闭。
- **在设置中管理密码**：打开 **设置 → 密码**。首屏就是“已保存的密码”，可添加、编辑、删除或搜索；下方是自动填充开关和加密存储位置。
- **从 Chrome 导入**：Chrome 桌面版可在系统验证后把已保存的密码导出为 CSV。在 **设置 → 密码 → 从 Chrome 导入** 选择该文件，即可把网址、用户名和密码一起导入。默认保留已保存的密码；也可以显式勾选覆盖。仅含用户名的记录同样支持。
- **可配置存储位置**：默认是 `<DSH_HOME>/password-manager`（未设置 `DSH_HOME` 时为 `~/.dsh/password-manager`）。更改位置会移动加密后的密码库文件；如果配置保存失败，会撤销移动并保留当前位置。
- **静态加密**：密码库是一个 AES-256-GCM 加密的 JSON 文件，32 字节密钥单独存放在 DSH 凭据存储的 `dsh-password-manager/master-key` 记录中。

## 适用范围

自动填充仅支持 **DSH 桌面版右侧边栏浏览器**（Electron `<webview>`）。密码按页面精确站点源（`协议://主机:端口`）保存，路径和查询参数不会进入密码库。

网页版 DSH 的右侧浏览器使用带沙箱的 iframe，DSH 页面里的插件无法注入这些 iframe，因此网页版只能管理密码库，不能自动填充。外部浏览器以及 DSH 自己的账号/授权登录窗口不在本插件范围内。位于 iframe（包括同源 iframe）中的表单，以及 closed Shadow DOM 中的登录框，不会被登录字段检测器识别。

## 安装

可通过 **插件 → 添加插件** 从 GitHub 安装，或执行：

```text
dsh plugin --profile <profile> add github:wingpuiLaw/dsh-password-manager
```

本地开发时，也可以直接安装当前目录：

```text
dsh plugin --profile <profile> add <path-to-dsh-password-manager>
```

也可以通过 DSH 插件索引安装：在 **插件 → 实验性插件** 中启用“自定义插件索引”，然后在 **插件 → 发现 → 添加索引源** 中添加本仓库的 format 1 索引 URL：

```text
https://raw.githubusercontent.com/wingpuiLaw/dsh-password-manager/main/index.json
```

安装后打开 **设置 → 密码**。默认桌面布局下，设置入口在左侧边栏底部的账号菜单中。

## 设置项

| 字段 | 默认值 | 说明 |
|---|---|---|
| `vaultDir` | `""` | 留空使用 `<DSH_HOME>/password-manager`；非空时必须是绝对路径，或以 `~/` 开头。 |
| `autoFillSingle` | `true` | 用户真实点击登录输入框时，为唯一的已保存密码自动填充。保存多个密码时始终通过弹窗选择。 |
| `savePrompts` | `true` | 用户点击登录控件或在登录表单中按 Enter 后，询问是否保存或更新密码。 |

设置页通过 DSH 配置编辑器保存字段。这些字段都是 volatile 字段，修改后无需重启插件即可生效。

更改存储位置的规则：

- 目标文件夹为空时，当前密码库会写到新位置；配置保存成功后，旧位置的加密文件才会被删除。
- 仅当当前文件夹没有密码库时，才会采用已有 `vault.json` 的目标文件夹；两边都有密码库时直接拒绝，避免猜测应保留哪一份。
- 配置写入失败时，会删除刚写到新目录的副本，保持旧目录为当前密码库。

直接编辑 `cordis.patch.yml` 同样有效；设置页下次加载时会显示新的存储位置和选项。

## 从 Chrome 导入密码

Chrome 桌面版可以导出已保存的密码。本插件不读取 Chrome 的密码数据库，也不读取其操作系统加密密钥。

1. 在 Chrome 中打开 `chrome://password-manager/settings`，选择 **导出密码**，完成系统身份验证并保存 CSV 文件。（Chrome 官方[密码管理器帮助](https://support.google.com/chrome/answer/13068232)也说明了导入/导出格式。）
2. 在 DSH 中打开 **设置 → 密码 → 从 Chrome 导入**，选择导出的 CSV。文件由 DSH Host 在本机读取，不会上传到其他地方。
3. 查看导入结果：会分别统计新增、更新、未更改、已存在跳过、无效以及合并重复的行数。

导入规则：

- 按列名识别表头。Chrome 导出的文件通常是 `name,url,username,password,note`；必须有 `url` 和 `username`，`password` 可以省略。列顺序和多余列不影响导入。支持带引号的字段、逗号、字段内换行、UTF-8 BOM 和 CRLF。
- 只接受 `http://` 和 `https://` 地址。密码库只保存站点源（`协议://主机:端口`）；`android://…` 或没有 HTTP(S) 协议的地址会跳过并计入无效行。
- 同一站点源和用户名的多行会合并：以最后一条非空密码为准，空密码永远不会覆盖已有密码。
- 默认不覆盖密码库中已保存的不同密码。勾选 **覆盖已保存的不同密码** 后才会更新。之前仅导入用户名、尚无密码的记录，在导入到真实密码时会自动补上密码。
- 只有用户名、没有密码的行会创建 **仅用户名** 条目：列表显示“尚未设置密码”徽标，并且不会进入自动填充匹配，直到你在 **编辑** 中补上密码。这样下面的回退方式也始终安全。
- 如果无法从 Chrome 导出密码，可在导入面板展开 **无法从 Chrome 导出密码？先导入网址和用户名**，每行粘贴 `网址 用户名`（用空格或 Tab 分隔）。插件会同时导入网址和用户名，密码先留空，之后再通过 **编辑** 手动补填。
- 限制：每次导入 CSV/文本最大 8 MiB，最多 20,000 行。

导出的 CSV 是明文文件；导入后请从“下载”文件夹删除。DSH 中只保存加密后的密码库。

## 安全说明与限制

- **密钥存储**：密码库文件已加密，但加密密钥由 DSH 凭据存储保管（记录见上文）。该存储目前是同一系统用户可读的本地文件，因此本插件主要防范密码库目录被单独复制或同步的情况，不等同于操作系统钥匙串的安全边界。请将 DSH 凭据存储与密码库一起备份；没有密钥记录时密码库无法解密。如果密钥缺失但密码库文件仍存在，插件会拒绝生成新密钥，避免静默覆盖旧数据。
- **同一用户进程**：Agent 的 shell/文件工具以同一系统用户运行。本插件有意不注册任何 Agent 工具，也不会把解密后的密码库交给模型；但同一用户下有权访问文件系统的进程仍可以读取该用户可读的文件。
- **精确站点源**：为 `https://example.com` 保存的密码不会发送给 `https://sub.example.com`、其他端口或同主机的 HTTP 版本。
- **密码按需下发**：页面加载时，注入的辅助脚本只会拿到当前精确站点源的匹配用户名，以及每次注入随机生成的一个密钥；它不会拿到密码列表。只有辅助脚本报告了来自真实用户事件的“选择”或“提交”后，父端才会按站点源和用户名取回单个密码并填入。该报告绑定本次随机挑战值，并用辅助脚本的安装密钥做 HMAC-SHA-256 签名；父端验证通过后才取密码。无签名、重放结果或合成事件都会被拒绝。
- **主世界隔离不是硬边界**：辅助脚本通过 `webview.executeJavaScript` 注入页面的主世界，没有独立的扩展世界或 preload。页面仍可以干扰页面全局对象和内置 API，可以读取哪些用户名可被自动填充，也可以在密码填入它自己的表单后读取该值。签名和真实事件检查提高了伪造选择/提交结果的难度，但无法让恶意的页面主世界脚本变得安全。请不要把本插件当作防御恶意网站的唯一手段。
- **DSH UI 信任边界**：Host 提供需要认证的路由（均位于 `/password-manager` 下）：`/state`、`/matches`、`/credential`、`/save-check`、`/import-chrome`、`/save`、`/delete`、`/config`、`/content.js`。`/matches` 只返回精确站点源的匹配用户名和 id；`/credential` 按精确站点源和用户名返回单个密码；没有返回全部密码的列表接口。任何已认证的 DSH UI 客户端都可以调用这些路由，因此 DSH UI 以及你安装的 UI 插件都属于信任边界。不要把需要防止被 UI 插件读取的密码保存在安装了不可信 UI 插件的 profile 中。
- **提交提示时机**：保存提示在用户真实点击登录按钮或按 Enter 后立即出现，此时还无法确认服务端是否接受了登录。如果登录失败，请选择“暂不”。
- **无跨进程锁**：两个 DSH 进程或 profile 指向同一存储文件夹时可能相互覆盖。不要让并发的 DSH 实例共享一个密码库文件夹。
- **密码库大小限制**：密码库文件最大 8 MiB；读取和写入都会拒绝更大的文件并报错。
- **不保留上一代备份**：每次成功写入都会原子替换 `vault.json`，不会保留 `.bak` 副本。因此删除已保存的密码或移动密码库后，旧密文仍可能存在于文件系统快照、备份或 SSD 块中，不能保证安全擦除。
- **暂不支持**：TOTP、通行密钥（passkeys）和密码生成器。

## 参考的开源方案

[Bitwarden](https://github.com/bitwarden/clients) 和 [KeePassXC-Browser](https://github.com/keepassxreboot/keepassxc-browser) 等浏览器密码管理器提供了表单识别和站点匹配的成熟做法，但它们依赖浏览器扩展 API，无法直接用于 DSH 的 Electron `<webview>`。本插件参考了这些交互思路和校验原则，未复制其代码。

评审期间找到的 DSH 社区方案——[Agent Autofill 的 DSH 集成](https://github.com/lifan-builds/agent-autofill/tree/main/integrations/dsh-plugin) 与 [dsh-bitwarden](https://github.com/Jindom/dsh-bitwarden)——主要连接外部密码库或把凭据提供给 Agent 工具，而不是在内置浏览器中提供保存/更新提示。本插件是一个独立的、无第三方运行时依赖的 DSH 原生实现。内置浏览器的 `<webview>` 创建方式和 `executeJavaScript` 接口来自 DSH 自带的浏览器插件。

## 开发与测试

运行时文件是纯 JavaScript，无构建步骤。

```text
cd dsh-password-manager
node --test
```

随包的 32 项测试覆盖站点归一化、密码库加解密、密钥丢失、篡改检测、增删改查、存储目录迁移与回滚、需要认证的 Host 路由、单凭据按需下发、不返回已存密钥的保存分类、Chrome CSV 与仅用户名导入的合并/覆盖规则、无密码条目激活、无上一代副本的原子写入，以及密码库大小限制。开发期间还在 jsdom 环境检查了内容脚本的真实事件规则与签名选择/提交流程，并在真实 DSH 桌面版中通过严格 CSP 的本地 HTTP 登录页、设置页、保存提示和 Chrome 导入界面完成了端到端检查。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
