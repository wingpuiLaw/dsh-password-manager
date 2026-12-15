/**
 * Browser half of `dsh-password-manager`.
 *
 * It owns three user-facing surfaces:
 *  - the Settings > Passwords page (vault folder, autofill options, login CRUD);
 *  - a small save/update prompt in the shell overlay after a login submission;
 *  - the daemon that injects `content.js` into DSH Sidebar Browser webviews and
 *    keeps that guest's view of the vault current.
 *
 * Vault mutations run through the Host's authenticated routes. The Guest
 * initially receives only usernames for its exact origin. A password is fetched
 * and pushed only after a trusted user selection, and guest results are
 * HMAC-verified with a secret that stays in the parent's closure and the
 * injected helper's closure.
 */
window.__ModuleLoader__.load({
  id: 'dsh-password-manager',
  factory(require) {
    const React = require('react')
    const h = React.createElement
    const NS = 'password-manager'
    const API_BASE = '/password-manager'
    const WEBVIEW_SELECTOR = 'webview[data-sidebar-browser-frame="webview"]'
    const MAX_IMPORT_FILE_BYTES = 8 * 1024 * 1024

    const en = {
      nav: 'Passwords',
      title: 'Passwords',
      intro: 'Save a password once, then fill it into the DSH in-app browser.',

      'vault.title': 'Vault',
      'vault.body': "Saved passwords are encrypted with AES-256-GCM. The key stays in DSH's credential store.",
      'vault.count': 'Saved passwords: {count}',
      'vault.folder': 'Storage location',
      'vault.defaultAt': 'Default folder: {path}',
      'vault.change': 'Change location',
      'vault.saveFolder': 'Move vault',
      'vault.savingFolder': 'Moving…',
      'vault.pathLabel': 'Vault folder path',
      'vault.pathPlaceholder': 'Absolute folder path, or leave empty for the default',
      'vault.pathHint': 'Changing this moves the encrypted vault file and deletes the old copy. Choose an empty folder, or choose a folder that already holds a vault only when this vault is empty.',
      'vault.useDefault': 'Use default',
      'vault.saved': 'Storage location updated.',
      'vault.cancel': 'Cancel',
      'vault.pathWarning': 'The configured vault folder was invalid. The default folder is in use.',

      'autofill.title': 'Autofill',
      'autofill.autoFillSingle.title': 'Fill a single saved login automatically',
      'autofill.autoFillSingle.description': 'When you click a login field and only one login is saved for that site, fill it without opening the list.',
      'autofill.savePrompts.title': 'Prompt to save passwords',
      'autofill.savePrompts.description': 'After a login form is submitted, ask whether to save or update the password.',
      'autofill.available': 'Open the Browser panel in the right sidebar to use saved passwords.',
      'autofill.unavailable': "Autofill requires the DSH desktop app's in-app browser. You can still manage saved logins here.",

      'saved.title': 'Saved passwords',
      'saved.add': 'Add password',
      'saved.import': 'Import from Chrome',
      'saved.search': 'Search saved passwords',
      'saved.empty': 'No saved passwords yet.',
      'saved.emptyHint': 'Save one from the in-app browser, or add one here.',
      'saved.noMatch': 'No saved passwords match your search.',
      'saved.edit': 'Edit',
      'saved.delete': 'Delete',
      'saved.deleteConfirm': 'Delete this saved password?',
      'saved.deleteButton': 'Delete',
      'saved.cancel': 'Cancel',
      'saved.noUsername': 'No username',
      'saved.noPassword': 'No password set',
      'saved.loading': 'Loading saved passwords…',
      'saved.updated': 'Saved.',
      'saved.deleted': 'Deleted.',
      'saved.addTitle': 'Add password',
      'saved.editTitle': 'Edit password',
      'saved.retry': 'Retry',

      'form.site': 'Website',
      'form.sitePlaceholder': 'https://example.com',
      'form.siteHint': 'Only the site origin (scheme, host, and port) is saved.',
      'form.username': 'Username',
      'form.usernamePlaceholder': 'name@example.com',
      'form.password': 'Password',
      'form.passwordPlaceholderNew': 'Password',
      'form.passwordPlaceholderEdit': 'Leave blank to keep the current password',
      'form.passwordPlaceholderUnset': 'Enter a password (you can do this later)',
      'form.passwordUnsetHint': 'This login was imported with only a website and username. Add a password to use it for autofill.',
      'form.showPassword': 'Show password',
      'form.hidePassword': 'Hide password',
      'form.save': 'Save password',
      'form.saveEdit': 'Save changes',
      'form.saving': 'Saving…',
      'form.cancel': 'Cancel',
      'form.requiredSite': 'Enter a website such as https://example.com.',
      'form.requiredPassword': 'Enter a password to save.',

      'prompt.saveTitle': 'Save password?',
      'prompt.updateTitle': 'Update saved password?',
      'prompt.saveBody': 'Save this password in Passwords?',
      'prompt.updateBody': 'Replace the saved password for this login?',
      'prompt.save': 'Save password',
      'prompt.update': 'Update password',
      'prompt.dismiss': 'Not now',
      'prompt.saving': 'Saving…',
      'prompt.more': 'More save prompts: {count}',
      'prompt.insecure': 'This site uses an insecure HTTP connection.',

      'content.title': 'Saved passwords',
      'content.noUsername': 'No username',
      'content.manageHint': 'Manage in Settings → Passwords',
      'content.keyButton': 'Show saved passwords',

      'import.title': 'Import from Chrome',
      'import.step1': 'In Chrome, open chrome://password-manager/settings and choose Export passwords.',
      'import.step2': 'Complete the system verification and save the CSV file.',
      'import.step3': 'Choose that file below. DSH reads it locally.',
      'import.securityHint': 'The CSV contains plaintext passwords. Delete the downloaded file after importing.',
      'import.chooseFile': 'Choose CSV file',
      'import.overwrite': 'Replace saved passwords when they differ',
      'import.onlyUsernames': 'Import websites and usernames only (ignore passwords in the file)',
      'import.fallbackSummary': 'Chrome export not available? Import websites and usernames first',
      'import.fallbackHint': 'One login per line: website, then username, separated by a space or Tab. Leave passwords blank and add them later in Edit.',
      'import.fallbackPlaceholder': 'https://example.com username\nhttps://another.example another-user',
      'import.fallbackButton': 'Import websites and usernames',
      'import.busy': 'Importing…',
      'import.close': 'Close',
      'import.resultTitle': 'Import result',
      'import.source': 'Source: {name}',
      'import.summary': 'Read {totalRows} rows: added {created}, updated {updated}, unchanged {unchanged}, skipped existing {skippedExisting}, invalid {invalid}, duplicates merged {duplicates}.',
      'import.passwordlessWarning': '{count} imported logins have no password. They will not be used for autofill until you add a password in Edit.',
      'import.fallbackEmpty': 'Paste at least one line with a website and a username.',

      'error.network': 'Cannot reach DSH. Try again.',
      'error.unauthorized': 'Your DSH session is not signed in. Reload DSH and try again.',
      'error.invalid-request': 'The request was not accepted. Reload the page and try again.',
      'error.invalid-input': 'Check the form and try again.',
      'error.invalid-origin': 'Enter a valid http:// or https:// website address.',
      'error.invalid-path': 'Enter an absolute folder path, or a path starting with ~/.',
      'error.not-found': 'That saved password no longer exists. Refresh the list.',
      'error.conflict': 'That login already exists.',
      'error.target-has-vault': 'The chosen folder already contains a vault. Choose an empty folder.',
      'error.password-required': 'Enter a password to save this login.',
      'error.key-missing': "The vault encryption key is missing from DSH's credential store. Restore the key record to unlock this vault.",
      'error.key-invalid': 'The stored vault encryption key is invalid.',
      'error.key-store-failed': 'The vault encryption key could not be stored in the DSH credential store.',
      'error.vault-unreadable': 'The vault file cannot be read or decrypted. It may be damaged or use a different key.',
      'error.vault-io': 'The vault folder cannot be read or written. Check its path and permissions.',
      'error.vault-error': 'The vault operation failed. Try again.',
      'error.vault-too-large': 'The password vault is too large (limit: 8 MB). Remove some saved passwords before adding more.',
      'error.config-unavailable': 'This DSH profile cannot save plugin settings.',
      'error.config-rejected': 'DSH rejected the settings change. Check the plugin configuration and try again.',
      'error.script-unavailable': 'The autofill script is unavailable. Reinstall the plugin.',
      'error.credentials-unavailable': 'The DSH credential store is unavailable, so the vault cannot be unlocked.',
      'error.import-format': 'This is not a valid Chrome password CSV. The first row must include url and username columns (and usually password).',
      'error.import-too-large': 'The import file is too large (limit: 8 MB).',
      'error.import-too-many-rows': 'The CSV or username list has too many rows (limit: 20,000).',
      'error.internal-error': 'Something went wrong. Try again.',
    }

    const zh = {
      nav: '密码',
      title: '密码',
      intro: '保存密码后，即可在 DSH 内置浏览器中自动填充。',

      'vault.title': '密码库',
      'vault.body': '已保存的密码使用 AES-256-GCM 加密，密钥存放在 DSH 凭据存储中。',
      'vault.count': '已保存密码：{count}',
      'vault.folder': '存储位置',
      'vault.defaultAt': '默认文件夹：{path}',
      'vault.change': '更改位置',
      'vault.saveFolder': '移动密码库',
      'vault.savingFolder': '正在移动…',
      'vault.pathLabel': '存储文件夹路径',
      'vault.pathPlaceholder': '绝对路径，留空使用默认文件夹',
      'vault.pathHint': '更改后会移动加密的密码库文件，并删除旧位置的加密文件。请选择空文件夹；仅当当前密码库为空时，才能选择已有密码库的文件夹。',
      'vault.useDefault': '使用默认',
      'vault.saved': '存储位置已更新。',
      'vault.cancel': '取消',
      'vault.pathWarning': '配置的密码库文件夹无效，当前使用默认文件夹。',

      'autofill.title': '自动填充',
      'autofill.autoFillSingle.title': '仅有一个账号时自动填充',
      'autofill.autoFillSingle.description': '点击登录输入框时，如果该网站只保存了一个密码，直接填入，无需打开列表。',
      'autofill.savePrompts.title': '提示保存密码',
      'autofill.savePrompts.description': '提交登录表单后，询问是否保存或更新密码。',
      'autofill.available': '在右侧边栏打开浏览器面板即可使用已保存的密码。',
      'autofill.unavailable': '自动填充需要使用 DSH 桌面版内置浏览器。你仍可在此管理已保存的密码。',

      'saved.title': '已保存的密码',
      'saved.add': '添加密码',
      'saved.import': '从 Chrome 导入',
      'saved.search': '搜索已保存的密码',
      'saved.empty': '还没有保存的密码。',
      'saved.emptyHint': '可以在内置浏览器中保存，也可以在这里手动添加。',
      'saved.noMatch': '没有匹配的密码。',
      'saved.edit': '编辑',
      'saved.delete': '删除',
      'saved.deleteConfirm': '删除这条密码？',
      'saved.deleteButton': '删除',
      'saved.cancel': '取消',
      'saved.noUsername': '无用户名',
      'saved.noPassword': '尚未设置密码',
      'saved.loading': '正在加载已保存的密码…',
      'saved.updated': '已保存。',
      'saved.deleted': '已删除。',
      'saved.addTitle': '添加密码',
      'saved.editTitle': '编辑密码',
      'saved.retry': '重试',

      'form.site': '网站',
      'form.sitePlaceholder': 'https://example.com',
      'form.siteHint': '仅保存站点源（协议、主机和端口），不保存路径。',
      'form.username': '用户名',
      'form.usernamePlaceholder': 'name@example.com',
      'form.password': '密码',
      'form.passwordPlaceholderNew': '密码',
      'form.passwordPlaceholderEdit': '留空以保留当前密码',
      'form.passwordPlaceholderUnset': '输入密码（可稍后填写）',
      'form.passwordUnsetHint': '此账号仅导入了网址和用户名。补上密码后才会用于自动填充。',
      'form.showPassword': '显示密码',
      'form.hidePassword': '隐藏密码',
      'form.save': '保存密码',
      'form.saveEdit': '保存更改',
      'form.saving': '正在保存…',
      'form.cancel': '取消',
      'form.requiredSite': '请输入网站地址，例如 https://example.com。',
      'form.requiredPassword': '请输入要保存的密码。',

      'prompt.saveTitle': '保存密码？',
      'prompt.updateTitle': '更新已保存的密码？',
      'prompt.saveBody': '要保存这个密码吗？',
      'prompt.updateBody': '要更新这个账号已保存的密码吗？',
      'prompt.save': '保存密码',
      'prompt.update': '更新密码',
      'prompt.dismiss': '暂不',
      'prompt.saving': '正在保存…',
      'prompt.more': '还有 {count} 条保存提示。',
      'prompt.insecure': '该站点使用不安全的 HTTP 连接。',

      'content.title': '已保存的密码',
      'content.noUsername': '无用户名',
      'content.manageHint': '在「设置 → 密码」中管理',
      'content.keyButton': '显示已保存的密码',

      'import.title': '从 Chrome 导入密码',
      'import.step1': '在 Chrome 中打开 chrome://password-manager/settings，选择「导出密码」。',
      'import.step2': '完成系统身份验证并保存 CSV 文件。',
      'import.step3': '在下面选择该文件。DSH 只在本机读取它。',
      'import.securityHint': 'CSV 文件包含明文密码。导入后请删除下载的 CSV 文件。',
      'import.chooseFile': '选择 CSV 文件',
      'import.overwrite': '覆盖已保存的不同密码',
      'import.onlyUsernames': '仅导入网址和用户名（忽略文件中的密码）',
      'import.fallbackSummary': '无法从 Chrome 导出密码？先导入网址和用户名',
      'import.fallbackHint': '每行一条：先写网址，再写用户名，用空格或 Tab 分隔。密码先留空，稍后可在列表中逐个编辑补填。',
      'import.fallbackPlaceholder': 'https://example.com username\nhttps://another.example another-user',
      'import.fallbackButton': '导入网址和用户名',
      'import.busy': '正在导入…',
      'import.close': '关闭',
      'import.resultTitle': '导入结果',
      'import.source': '来源：{name}',
      'import.summary': '共读取 {totalRows} 行：新增 {created}，更新 {updated}，未更改 {unchanged}，已存在跳过 {skippedExisting}，无效 {invalid}，合并重复 {duplicates}。',
      'import.passwordlessWarning': '{count} 条导入的账号没有密码，编辑补上密码后才会用于自动填充。',
      'import.fallbackEmpty': '请至少粘贴一行，包含网址和用户名。',

      'error.network': '无法连接到 DSH，请重试。',
      'error.unauthorized': '当前 DSH 会话未登录，请重新加载 DSH 后重试。',
      'error.invalid-request': '请求未被接受，请刷新页面后重试。',
      'error.invalid-input': '请检查表单内容后重试。',
      'error.invalid-origin': '请输入有效的 http:// 或 https:// 网站地址。',
      'error.invalid-path': '请输入绝对文件夹路径，或以 ~/ 开头的路径。',
      'error.not-found': '这条密码已不存在，请刷新列表。',
      'error.conflict': '已存在相同的网站和用户名。',
      'error.target-has-vault': '所选文件夹中已包含密码库，请选择一个空文件夹。',
      'error.password-required': '请输入要保存的密码。',
      'error.key-missing': 'DSH 凭据存储中缺少密码库加密密钥。请恢复密钥记录以解锁此密码库。',
      'error.key-invalid': '已保存的密码库加密密钥无效。',
      'error.key-store-failed': '无法将密码库加密密钥保存到 DSH 凭据存储。',
      'error.vault-unreadable': '无法读取或解密密码库文件，它可能已损坏或使用了其他密钥。',
      'error.vault-io': '无法读写密码库文件夹，请检查路径和权限。',
      'error.vault-error': '密码库操作失败，请重试。',
      'error.vault-too-large': '密码库文件过大（上限为 8 MB）。请先删除一些已保存的密码，再继续添加。',
      'error.config-unavailable': '当前 DSH 配置无法保存插件设置。',
      'error.config-rejected': 'DSH 拒绝了设置更改，请检查插件配置后重试。',
      'error.script-unavailable': '自动填充脚本不可用，请重新安装插件。',
      'error.credentials-unavailable': 'DSH 凭据存储不可用，无法解锁密码库。',
      'error.import-format': '这不是有效的 Chrome 密码 CSV：首行必须包含 url 和 username 列（通常还有 password 列）。',
      'error.import-too-large': '导入文件过大（上限为 8 MB）。',
      'error.import-too-many-rows': 'CSV 或用户名列表行数过多（上限 20,000 行）。',
      'error.internal-error': '出现错误，请重试。',
    }

    const ERROR_KEYS = {
      network: 'network',
      unauthorized: 'unauthorized',
      'invalid-request': 'invalid-request',
      'invalid-input': 'invalid-input',
      'invalid-origin': 'invalid-origin',
      'invalid-path': 'invalid-path',
      'not-found': 'not-found',
      conflict: 'conflict',
      'target-has-vault': 'target-has-vault',
      'password-required': 'password-required',
      'key-missing': 'key-missing',
      'key-invalid': 'key-invalid',
      'key-store-failed': 'key-store-failed',
      'vault-unreadable': 'vault-unreadable',
      'vault-io': 'vault-io',
      'vault-error': 'vault-error',
      'vault-too-large': 'vault-too-large',
      'credentials-unavailable': 'credentials-unavailable',
      'config-unavailable': 'config-unavailable',
      'config-rejected': 'config-rejected',
      'script-unavailable': 'script-unavailable',
      'import-format': 'import-format',
      'import-too-large': 'import-too-large',
      'import-too-many-rows': 'import-too-many-rows',
      'internal-error': 'internal-error',
      'invalid-json': 'invalid-request',
      'invalid-body': 'invalid-request',
      'unsupported-media-type': 'invalid-request',
      'body-too-large': 'invalid-request',
      'method-not-allowed': 'invalid-request',
    }

    function format(template, values) {
      let text = template
      for (const [name, value] of Object.entries(values)) text = text.replaceAll(`{${name}}`, String(value))
      return text
    }

    function errorText(error, t) {
      const code = error && typeof error === 'object' ? error.code : undefined
      const known = typeof code === 'string' && Object.prototype.hasOwnProperty.call(ERROR_KEYS, code)
      if (known) return t(`error.${ERROR_KEYS[code]}`)
      if (typeof code === 'string') console.warn('[password-manager] unexpected error', code, error.message)
      return t('error.internal-error')
    }

    function makeError(code, message) {
      const error = new Error(message || code)
      error.code = code
      return error
    }

    // HMAC-SHA-256 is implemented locally (not through crypto.subtle) because
    // the injected guest helper must produce the same signature on plain HTTP
    // pages, where the Web Crypto API is unavailable. The enclosing guest
    // computes results; this side only verifies them.
    function pmUtf8Bytes(text) {
      const bytes = []
      for (let i = 0; i < text.length; i += 1) {
        let code = text.charCodeAt(i)
        if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
          const next = text.charCodeAt(i + 1)
          if (next >= 0xdc00 && next <= 0xdfff) {
            code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00)
            i += 1
          }
        }
        if (code < 0x80) bytes.push(code)
        else if (code < 0x800) bytes.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f))
        else if (code < 0x10000) bytes.push(0xe0 | (code >> 12), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f))
        else bytes.push(0xf0 | (code >> 18), 0x80 | ((code >> 12) & 0x3f), 0x80 | ((code >> 6) & 0x3f), 0x80 | (code & 0x3f))
      }
      return bytes
    }

    function pmRotr(value, bits) {
      return (value >>> bits) | (value << (32 - bits))
    }

    const PM_SHA256_K = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    function pmSha256(bytes) {
      const h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
      const padded = bytes.slice()
      const bitLength = bytes.length * 8
      padded.push(0x80)
      while (padded.length % 64 !== 56) padded.push(0)
      const high = Math.floor(bitLength / 0x100000000)
      const low = bitLength >>> 0
      padded.push((high >>> 24) & 0xff, (high >>> 16) & 0xff, (high >>> 8) & 0xff, high & 0xff)
      padded.push((low >>> 24) & 0xff, (low >>> 16) & 0xff, (low >>> 8) & 0xff, low & 0xff)
      for (let offset = 0; offset < padded.length; offset += 64) {
        const w = new Array(64)
        for (let i = 0; i < 16; i += 1) {
          w[i] = ((padded[offset + i * 4] << 24) | (padded[offset + i * 4 + 1] << 16)
            | (padded[offset + i * 4 + 2] << 8) | padded[offset + i * 4 + 3]) | 0
        }
        for (let i = 16; i < 64; i += 1) {
          const s0 = pmRotr(w[i - 15], 7) ^ pmRotr(w[i - 15], 18) ^ (w[i - 15] >>> 3)
          const s1 = pmRotr(w[i - 2], 17) ^ pmRotr(w[i - 2], 19) ^ (w[i - 2] >>> 10)
          w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0
        }
        let a = h[0]
        let b = h[1]
        let c = h[2]
        let d = h[3]
        let e = h[4]
        let f = h[5]
        let g = h[6]
        let hh = h[7]
        for (let i = 0; i < 64; i += 1) {
          const s1 = pmRotr(e, 6) ^ pmRotr(e, 11) ^ pmRotr(e, 25)
          const ch = (e & f) ^ (~e & g)
          const temp1 = (hh + s1 + ch + PM_SHA256_K[i] + w[i]) | 0
          const s0 = pmRotr(a, 2) ^ pmRotr(a, 13) ^ pmRotr(a, 22)
          const maj = (a & b) ^ (a & c) ^ (b & c)
          const temp2 = (s0 + maj) | 0
          hh = g
          g = f
          f = e
          e = (d + temp1) | 0
          d = c
          c = b
          b = a
          a = (temp1 + temp2) | 0
        }
        h[0] = (h[0] + a) | 0
        h[1] = (h[1] + b) | 0
        h[2] = (h[2] + c) | 0
        h[3] = (h[3] + d) | 0
        h[4] = (h[4] + e) | 0
        h[5] = (h[5] + f) | 0
        h[6] = (h[6] + g) | 0
        h[7] = (h[7] + hh) | 0
      }
      const out = []
      for (const value of h) out.push((value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff)
      return out
    }

    function pmToHex(bytes) {
      let out = ''
      for (const byte of bytes) out += (byte & 0xff).toString(16).padStart(2, '0')
      return out
    }

    function pmFromHex(hex) {
      const out = []
      for (let i = 0; i < hex.length; i += 2) out.push(parseInt(hex.slice(i, i + 2), 16))
      return out
    }

    function pmHmacHex(key, message) {
      const blockSize = 64
      let normalized = key.slice()
      if (normalized.length > blockSize) normalized = pmSha256(normalized)
      const padded = new Array(blockSize).fill(0)
      for (let i = 0; i < normalized.length; i += 1) padded[i] = normalized[i]
      const inner = []
      const outer = []
      for (let i = 0; i < blockSize; i += 1) {
        inner.push(padded[i] ^ 0x36)
        outer.push(padded[i] ^ 0x5c)
      }
      const innerHash = pmSha256(inner.concat(pmUtf8Bytes(message)))
      return pmToHex(pmSha256(outer.concat(innerHash)))
    }

    function pmCanonicalFields(fields) {
      let out = 'dsh-password-manager:v1'
      for (const field of fields) {
        const value = String(field)
        out += `|${value.length}:${value}`
      }
      return out
    }

    function verifySignedFields(secretHex, fields, signature) {
      if (typeof signature !== 'string' || typeof secretHex !== 'string') return false
      return pmHmacHex(pmFromHex(secretHex), pmCanonicalFields(fields)) === signature
    }

    function randomHex(byteLength) {
      const bytes = new Uint8Array(byteLength)
      try {
        if (globalThis.crypto && typeof globalThis.crypto.getRandomValues === 'function') {
          globalThis.crypto.getRandomValues(bytes)
          return pmToHex(Array.from(bytes))
        }
      } catch {}
      for (let i = 0; i < byteLength; i += 1) bytes[i] = Math.floor(Math.random() * 256)
      return pmToHex(Array.from(bytes))
    }

    function withTimeout(promise, ms) {
      return new Promise((resolve, reject) => {
        let settled = false
        const timer = setTimeout(() => {
          if (settled) return
          settled = true
          reject(makeError('timeout', 'The guest operation timed out'))
        }, ms)
        Promise.resolve(promise).then(
          (value) => {
            if (settled) return
            settled = true
            clearTimeout(timer)
            resolve(value)
          },
          (error) => {
            if (settled) return
            settled = true
            clearTimeout(timer)
            reject(error)
          },
        )
      })
    }

    function originOfUrl(value) {
      if (typeof value !== 'string') return undefined
      try {
        const url = new URL(value)
        if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
        return url.origin
      } catch {
        return undefined
      }
    }

    function delay(ms) {
      return new Promise((resolve) => setTimeout(resolve, ms))
    }

    function safeGetUrl(webview) {
      try {
        return typeof webview.getURL === 'function' ? webview.getURL() : ''
      } catch {
        return ''
      }
    }

    const vaultListeners = new Set()
    function onVaultChanged(listener) {
      vaultListeners.add(listener)
      return () => { vaultListeners.delete(listener) }
    }
    function emitVaultChanged() {
      for (const listener of [...vaultListeners]) {
        try { listener() } catch (error) {
          console.warn('[password-manager] vault listener failed', error instanceof Error ? error.message : String(error))
        }
      }
    }

    async function requestJson(path, options = {}) {
      const init = { method: options.method || 'GET', cache: 'no-store' }
      if (options.body !== undefined) {
        init.headers = { 'content-type': 'application/json' }
        init.body = JSON.stringify(options.body)
      }
      let response
      try {
        response = await fetch(API_BASE + path, init)
      } catch (error) {
        throw makeError('network', error instanceof Error ? error.message : 'Network request failed')
      }
      let payload = null
      try {
        payload = await response.json()
      } catch {}
      if (response.ok && payload && payload.ok === true) return payload
      const fallback = response.status === 401 || response.status === 403
        ? 'unauthorized'
        : response.status === 400 || response.status === 413 || response.status === 415
          ? 'invalid-request'
          : 'internal-error'
      const code = payload && typeof payload.code === 'string' ? payload.code : fallback
      throw makeError(code, payload && typeof payload.error === 'string' ? payload.error : `HTTP ${response.status}`)
    }

    async function fetchState() {
      const payload = await requestJson('/state')
      if (!payload.state || typeof payload.state !== 'object') throw makeError('internal-error', 'Missing vault state')
      return payload.state
    }

    async function fetchMatches(origin) {
      const payload = await requestJson(`/matches?origin=${encodeURIComponent(origin)}`)
      return Array.isArray(payload.matches) ? payload.matches : []
    }

    async function fetchCredential(origin, username) {
      const payload = await requestJson('/credential', { method: 'POST', body: { origin, username } })
      const credential = payload.credential
      if (!credential || typeof credential.password !== 'string') throw makeError('not-found', 'Credential not found')
      return credential
    }

    async function checkLogin(input) {
      return requestJson('/save-check', { method: 'POST', body: input })
    }

    async function saveLogin(input) {
      const payload = await requestJson('/save', { method: 'POST', body: input })
      emitVaultChanged()
      return payload
    }

    async function deleteLogin(id) {
      const payload = await requestJson('/delete', { method: 'POST', body: { id } })
      emitVaultChanged()
      return payload
    }

    async function importChromePasswords(input) {
      const payload = await requestJson('/import-chrome', { method: 'POST', body: input })
      emitVaultChanged()
      if (!payload.summary || typeof payload.summary !== 'object') throw makeError('internal-error', 'Missing import summary')
      return payload.summary
    }

    async function saveConfig(patch) {
      const payload = await requestJson('/config', { method: 'POST', body: patch })
      emitVaultChanged()
      if (!payload.state || typeof payload.state !== 'object') throw makeError('internal-error', 'Missing vault state')
      return payload.state
    }

    let contentScriptPromise = null
    function fetchContentScript() {
      if (contentScriptPromise !== null) return contentScriptPromise
      contentScriptPromise = (async () => {
        let response
        try {
          response = await fetch(`${API_BASE}/content.js`, { cache: 'no-store' })
        } catch (error) {
          throw makeError('network', error instanceof Error ? error.message : 'Network request failed')
        }
        if (!response.ok) {
          let payload = null
          try { payload = await response.json() } catch {}
          const fallback = response.status === 401 || response.status === 403
            ? 'unauthorized'
            : response.status === 404
              ? 'script-unavailable'
              : 'internal-error'
          throw makeError(payload && typeof payload.code === 'string' ? payload.code : fallback,
            payload && typeof payload.error === 'string' ? payload.error : `HTTP ${response.status}`)
        }
        const source = await response.text()
        if (typeof source !== 'string' || source.trim() === '') throw makeError('script-unavailable', 'Empty content script')
        return source
      })()
      contentScriptPromise.catch(() => { contentScriptPromise = null })
      return contentScriptPromise
    }

    class SavePromptStore {
      constructor() {
        this.prompts = []
        this.nextKey = 1
        this.listeners = new Set()
        this.subscribe = (listener) => {
          this.listeners.add(listener)
          return () => { this.listeners.delete(listener) }
        }
        this.getSnapshot = () => this.prompts
        this.emit = () => {
          for (const listener of [...this.listeners]) {
            try { listener() } catch (error) {
              console.warn('[password-manager] prompt listener failed', error instanceof Error ? error.message : String(error))
            }
          }
        }
        this.patch = (key, patch) => {
          this.prompts = this.prompts.map(prompt => prompt.key === key ? { ...prompt, ...patch } : prompt)
          this.emit()
        }
        this.enqueue = (input) => {
          const sameAccount = this.prompts.find(prompt => prompt.origin === input.origin && prompt.username === input.username)
          if (sameAccount) {
            this.prompts = this.prompts.map(prompt => prompt.key === sameAccount.key
              ? { ...prompt, ...input, key: prompt.key, saving: false, error: null }
              : prompt)
            this.emit()
            return
          }
          if (this.prompts.some(prompt => prompt.origin === input.origin
            && prompt.username === input.username && prompt.action === input.action)) return
          const key = `prompt-${this.nextKey++}`
          this.prompts = [...this.prompts, {
            key,
            ...input,
            action: input.action === 'update' ? 'update' : 'save',
            saving: false,
            error: null,
          }].slice(-8)
          this.emit()
        }
        this.dismiss = (key) => {
          this.prompts = this.prompts.filter(prompt => prompt.key !== key)
          this.emit()
        }
        this.save = async (key) => {
          const prompt = this.prompts.find(candidate => candidate.key === key)
          if (!prompt || prompt.saving) return
          this.patch(key, { saving: true, error: null })
          try {
            const body = { origin: prompt.origin, username: prompt.username, password: prompt.password }
            if (prompt.action === 'update' && prompt.existingId) body.id = prompt.existingId
            await saveLogin(body)
            this.prompts = this.prompts.filter(candidate => candidate.key !== key)
            this.emit()
          } catch (error) {
            this.patch(key, {
              saving: false,
              error: { code: error && error.code, message: error && error.message },
            })
          }
        }
      }
    }

    class AutofillController {
      constructor({ getContentLabels }) {
        this.getContentLabels = getContentLabels
        this.states = new Map()
        this.observer = null
        this.pruneTimer = null
        this.started = false
        this.sequence = 0
        this.unsubscribeVault = null
        this.warned = new Set()
      }

      warnOnce(key, message) {
        const text = typeof message === 'string' ? message : message instanceof Error ? message.name : 'error'
        const token = `${key}:${text}`
        if (this.warned.has(token)) return
        if (this.warned.size > 40) this.warned.clear()
        this.warned.add(token)
        console.warn(`[password-manager] ${key}: ${text}`)
      }

      start() {
        if (this.started) return
        this.started = true
        this.observer = new MutationObserver((records) => { this.handleMutations(records) })
        this.observer.observe(document.documentElement, {
          childList: true,
          subtree: true,
          attributes: true,
          attributeFilter: ['data-sidebar-browser-frame'],
        })
        this.scan()
        this.unsubscribeVault = onVaultChanged(() => { this.refreshAll() })
      }

      stop() {
        if (!this.started) return
        this.started = false
        if (this.unsubscribeVault !== null) {
          this.unsubscribeVault()
          this.unsubscribeVault = null
        }
        if (this.observer !== null) {
          this.observer.disconnect()
          this.observer = null
        }
        if (this.pruneTimer !== null) {
          clearTimeout(this.pruneTimer)
          this.pruneTimer = null
        }
        for (const state of [...this.states.values()]) {
          void this.disposeContent(state)
          this.disposeState(state)
        }
      }

      scan() {
        for (const webview of document.querySelectorAll(WEBVIEW_SELECTOR)) this.adopt(webview)
      }

      collectWebviews(node) {
        const found = []
        if (!(node instanceof Element)) return found
        if (node.matches(WEBVIEW_SELECTOR)) found.push(node)
        if (typeof node.querySelectorAll === 'function') {
          for (const webview of node.querySelectorAll(WEBVIEW_SELECTOR)) found.push(webview)
        }
        return found
      }

      handleMutations(records) {
        let removed = false
        for (const record of records) {
          if (record.type === 'childList') {
            for (const node of record.addedNodes) {
              for (const webview of this.collectWebviews(node)) this.adopt(webview)
            }
            if (record.removedNodes.length > 0) removed = true
          } else if (record.type === 'attributes') {
            if (record.target instanceof Element && record.target.matches(WEBVIEW_SELECTOR)) this.adopt(record.target)
          }
        }
        if (removed) this.schedulePrune()
      }

      schedulePrune() {
        if (this.pruneTimer !== null) return
        this.pruneTimer = setTimeout(() => {
          this.pruneTimer = null
          for (const state of [...this.states.values()]) {
            if (!state.webview.isConnected) {
              void this.disposeContent(state)
              this.disposeState(state)
            }
          }
        }, 1000)
      }

      adopt(webview) {
        if (!(webview instanceof HTMLElement) || this.states.has(webview)) return
        const state = {
          webview,
          generation: 0,
          disposed: false,
          abort: new AbortController(),
          refreshChain: Promise.resolve(),
          contentReady: false,
          guestName: undefined,
          guestSecret: undefined,
          contentEpoch: 0,
          origin: undefined,
          matchCount: 0,
          savePrompts: false,
          selectionPump: false,
          capturePump: false,
        }
        webview.addEventListener('dom-ready', () => {
          if (state.disposed) return
          state.generation += 1
          this.invalidateContent(state)
          this.enqueueRefresh(state)
        }, { signal: state.abort.signal })
        const gone = () => { this.disposeState(state) }
        webview.addEventListener('render-process-gone', gone, { signal: state.abort.signal })
        webview.addEventListener('destroyed', gone, { signal: state.abort.signal })
        this.states.set(webview, state)
        if (originOfUrl(safeGetUrl(webview)) !== undefined) this.enqueueRefresh(state)
      }

      disposeState(state) {
        if (state.disposed) return
        state.disposed = true
        state.abort.abort()
        this.states.delete(state.webview)
      }

      invalidateContent(state) {
        state.contentEpoch += 1
        state.contentReady = false
        state.guestName = undefined
        state.guestSecret = undefined
        state.selectionPump = false
        state.capturePump = false
        state.origin = undefined
        state.matchCount = 0
      }

      disposeContent(state) {
        const name = state.guestName
        const wasReady = state.contentReady
        this.invalidateContent(state)
        if (!wasReady || typeof name !== 'string') return Promise.resolve()
        const code = `(function(){var api=window[${JSON.stringify(name)}];if(typeof api==="function")api("dispose");})()`
        try {
          return Promise.resolve(state.webview.executeJavaScript(code)).catch(() => {})
        } catch {
          return Promise.resolve()
        }
      }

      enqueueRefresh(state) {
        const task = () => this.performRefresh(state)
        const next = state.refreshChain.then(task, task)
        state.refreshChain = next.then(() => undefined, () => undefined)
        return next
      }

      currentOrigin(state) {
        return originOfUrl(safeGetUrl(state.webview))
      }

      isCurrentContent(state, epoch) {
        return !state.disposed && state.contentReady && typeof state.guestName === 'string' && state.contentEpoch === epoch
      }

      refreshAll() {
        for (const state of [...this.states.values()]) {
          if (!state.disposed) this.enqueueRefresh(state)
        }
      }

      guestInvoke(state, method, args) {
        const name = state.guestName
        if (typeof name !== 'string') return Promise.resolve(undefined)
        const code = `(function(){var api=window[${JSON.stringify(name)}];if(typeof api!=="function")return undefined;return api(${JSON.stringify(method)},${JSON.stringify(args)});})()`
        return state.webview.executeJavaScript(code)
      }

      async installContent(state, origin, matches, snapshot, generation) {
        const oldName = state.guestName
        if (state.contentReady && typeof oldName === 'string') {
          try {
            void state.webview.executeJavaScript(`(function(){var api=window[${JSON.stringify(oldName)}];if(typeof api==="function")api("dispose");})()`).catch(() => {})
          } catch {}
        }
        this.invalidateContent(state)
        const name = `__dsh_pm_${randomHex(12)}`
        const secret = randomHex(32)
        const payload = {
          origin,
          name,
          secret,
          sequence: ++this.sequence,
          matches: matches.map(match => ({ username: match.username })),
          settings: { autoFillSingle: Boolean(snapshot.settings && snapshot.settings.autoFillSingle !== false) },
          labels: this.getContentLabels(),
        }
        let source
        try {
          source = await fetchContentScript()
        } catch {
          this.warnOnce('content script', 'content script unavailable')
          return false
        }
        if (state.disposed || state.generation !== generation) return false
        let result
        try {
          result = await state.webview.executeJavaScript(`(${source})(${JSON.stringify(payload)})`)
        } catch {
          this.warnOnce('content install', 'guest injection failed')
          return false
        }
        if (state.disposed || state.generation !== generation) return false
        if (result !== 'installed') {
          this.warnOnce('content install', 'guest rejected the injected helper')
          return false
        }
        state.guestName = name
        state.guestSecret = secret
        state.contentReady = true
        state.origin = origin
        state.matchCount = matches.length
        state.savePrompts = Boolean(snapshot.settings && snapshot.settings.savePrompts !== false)
        return true
      }

      async performRefresh(state) {
        const webview = state.webview
        if (state.disposed || !webview.isConnected) return
        const generation = state.generation
        const origin = this.currentOrigin(state)
        if (origin === undefined) return
        let snapshot
        try {
          snapshot = await fetchState()
        } catch {
          this.warnOnce('state', 'vault state unavailable')
          return
        }
        if (state.disposed || state.generation !== generation || !webview.isConnected) return
        state.savePrompts = Boolean(snapshot.settings && snapshot.settings.savePrompts !== false)
        if (snapshot.error) {
          await this.disposeContent(state)
          return
        }
        let matches = []
        if (snapshot.entryCount > 0) {
          try {
            matches = await fetchMatches(origin)
          } catch {
            this.warnOnce('matches', 'matching logins unavailable')
            return
          }
        }
        if (state.disposed || state.generation !== generation || !webview.isConnected) return
        if (this.currentOrigin(state) !== origin) return
        if (matches.length === 0 && !state.savePrompts) {
          await this.disposeContent(state)
          return
        }
        let success = false
        if (state.contentReady && state.origin === origin) {
          try {
            const result = await this.guestInvoke(state, 'update', {
              origin,
              sequence: ++this.sequence,
              matches: matches.map(match => ({ username: match.username })),
              settings: { autoFillSingle: Boolean(snapshot.settings && snapshot.settings.autoFillSingle !== false) },
              labels: this.getContentLabels(),
            })
            success = result !== undefined
          } catch {
            success = false
          }
          if (!success && (state.disposed || state.generation !== generation)) return
        }
        if (!success) {
          success = await this.installContent(state, origin, matches, snapshot, generation)
        }
        if (!success || state.disposed || state.generation !== generation) return
        state.origin = origin
        state.matchCount = matches.length
        state.savePrompts = Boolean(snapshot.settings && snapshot.settings.savePrompts !== false)
        this.syncPumps(state)
      }

      syncPumps(state) {
        if (state.disposed || !state.contentReady) return
        if (state.matchCount > 0 && !state.selectionPump) {
          state.selectionPump = true
          void this.pumpSelection(state, state.contentEpoch)
        }
        if (state.savePrompts && !state.capturePump) {
          state.capturePump = true
          void this.pumpCapture(state, state.contentEpoch)
        }
      }

      verifySelection(state, result, challenge) {
        if (!result || typeof result !== 'object' || result.type !== 'selection') return false
        if (result.challenge !== challenge || result.origin !== state.origin) return false
        if (typeof result.username !== 'string' || typeof result.nonce !== 'string' || typeof result.reason !== 'string') return false
        return verifySignedFields(state.guestSecret, ['selection', challenge, state.origin, result.username, result.nonce, result.reason], result.signature)
      }

      verifyCapture(state, result, challenge) {
        if (!result || typeof result !== 'object' || result.type !== 'capture') return false
        if (result.challenge !== challenge || result.origin !== state.origin) return false
        if (typeof result.username !== 'string' || typeof result.password !== 'string') return false
        return verifySignedFields(state.guestSecret, ['capture', challenge, state.origin, result.username, result.password], result.signature)
      }

      async pumpSelection(state, epoch) {
        let invalid = false
        while (this.isCurrentContent(state, epoch) && state.matchCount > 0) {
          const challenge = randomHex(16)
          let result
          try {
            result = await withTimeout(this.guestInvoke(state, 'waitSelection', { challenge, timeoutMs: 300000 }), 310000)
          } catch {
            result = undefined
          }
          if (!this.isCurrentContent(state, epoch)) break
          if (result && this.verifySelection(state, result, challenge)) {
            await this.handleSelection(state, result, epoch)
          } else if (result !== null) {
            invalid = true
            break
          }
        }
        if (state.contentEpoch === epoch) {
          state.selectionPump = false
          if (invalid && !state.disposed) {
            this.invalidateContent(state)
            setTimeout(() => { if (!state.disposed) this.enqueueRefresh(state) }, 1000)
          }
        }
      }

      async pumpCapture(state, epoch) {
        let invalid = false
        while (this.isCurrentContent(state, epoch) && state.savePrompts) {
          const challenge = randomHex(16)
          let result
          try {
            result = await withTimeout(this.guestInvoke(state, 'waitCapture', { challenge, timeoutMs: 300000 }), 310000)
          } catch {
            result = undefined
          }
          if (!this.isCurrentContent(state, epoch)) break
          if (result && this.verifyCapture(state, result, challenge)) {
            await this.handleCapture(state, result, epoch)
          } else if (result !== null) {
            invalid = true
            break
          }
        }
        if (state.contentEpoch === epoch) {
          state.capturePump = false
          if (invalid && !state.disposed) {
            this.invalidateContent(state)
            setTimeout(() => { if (!state.disposed) this.enqueueRefresh(state) }, 1000)
          }
        }
      }

      async handleSelection(state, selection, epoch) {
        if (this.currentOrigin(state) !== state.origin) return
        let credential
        try {
          credential = await fetchCredential(state.origin, selection.username)
        } catch {
          try { await this.guestInvoke(state, 'cancelSelection', { nonce: selection.nonce }) } catch {}
          return
        }
        if (!this.isCurrentContent(state, epoch) || this.currentOrigin(state) !== state.origin) return
        try {
          await this.guestInvoke(state, 'applySelection', {
            nonce: selection.nonce,
            username: selection.username,
            password: credential.password,
          })
        } catch {
          this.warnOnce('fill', 'guest fill call failed')
        }
      }

      async handleCapture(state, capture, epoch) {
        if (!state.savePrompts || this.currentOrigin(state) !== state.origin) return
        const username = capture.username.trim()
        const password = capture.password
        if (username.length > 512 || password.length === 0 || password.length > 8192) return
        let check
        try {
          check = await checkLogin({ origin: state.origin, username, password })
        } catch {
          this.warnOnce('save check', 'could not classify a submitted login')
          return
        }
        if (!this.isCurrentContent(state, epoch) || !state.savePrompts || this.currentOrigin(state) !== state.origin) return
        if (check.action === 'unchanged') return
        promptStore.enqueue({
          origin: state.origin,
          username,
          password,
          action: check.action === 'update' ? 'update' : 'save',
          existingId: check.action === 'update' && typeof check.id === 'string' ? check.id : undefined,
        })
      }
    }

    let promptStore = null

    function KeyIcon({ size = 16 }) {
      return h('svg', {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        'aria-hidden': 'true',
        focusable: 'false',
      },
        h('circle', { cx: 8.2, cy: 8.2, r: 4.2, stroke: 'currentColor', strokeWidth: 1.8 }),
        h('path', { d: 'M11.2 11.2 20 20m-4.1-4.1 1.6-1.6M18.2 18.2l1.6-1.6', stroke: 'currentColor', strokeWidth: 1.8, strokeLinecap: 'round' }),
        h('circle', { cx: 8.2, cy: 8.2, r: 1.1, fill: 'currentColor' }),
      )
    }

    function NavGlyph(props) {
      return h(KeyIcon, { size: props && typeof props.size === 'number' ? props.size : 18 })
    }

    function useStoreSnapshot(store) {
      const [snapshot, setSnapshot] = React.useState(() => store.getSnapshot())
      React.useEffect(() => store.subscribe(() => { setSnapshot(store.getSnapshot()) }), [store])
      return snapshot
    }

    const SETTINGS_CSS = `
.dpm-page { display: flex; flex-direction: column; gap: 24px; width: 100%; min-width: 0; padding: 8px 0 28px; color: var(--dsw-alias-label-primary); }
.dpm-title { margin: 0 0 -4px; font-size: 18px; line-height: 28px; font-weight: 500; }
.dpm-intro { margin: -4px 0 0; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-secondary); }
.dpm-group { display: flex; flex-direction: column; gap: 10px; min-width: 0; }
.dpm-group-head { display: flex; align-items: center; justify-content: space-between; gap: 12px; min-height: 22px; }
.dpm-group-actions { display: flex; align-items: center; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.dpm-group-title { margin: 0; font-size: 13px; line-height: 22px; font-weight: 500; color: var(--dsw-alias-label-primary); }
.dpm-card { min-width: 0; padding: 0 16px; border: 0.5px solid var(--dsw-alias-settings-card-stroke, var(--dsw-alias-border-l1)); border-radius: var(--dsw-radius-xl, 12px); background: var(--dsw-alias-settings-card-fill, var(--dsw-alias-bg-layer-1)); }
.dpm-row { display: flex; align-items: flex-start; justify-content: space-between; gap: 16px; min-width: 0; padding: 14px 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); }
.dpm-row:last-child { border-bottom: 0; }
.dpm-row-stack { align-items: stretch; flex-direction: column; gap: 10px; }
.dpm-row-copy { min-width: 0; flex: 1 1 auto; display: flex; flex-direction: column; gap: 3px; }
.dpm-row-title { margin: 0; font-size: 13px; line-height: 20px; font-weight: 500; }
.dpm-row-desc { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-secondary); }
.dpm-row-control { flex: none; padding-top: 1px; }
.dpm-hint { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-secondary); overflow-wrap: anywhere; }
.dpm-path { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; overflow-wrap: anywhere; }
.dpm-btn { font: inherit; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); background: transparent; border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 6px; padding: 4px 10px; cursor: pointer; white-space: nowrap; }
.dpm-btn:hover { background: var(--dsw-alias-bg-layer-2); }
.dpm-btn:disabled { opacity: 0.5; cursor: default; }
.dpm-btn-primary { color: var(--dsw-alias-bg-base); background: var(--dsw-alias-label-primary); border-color: var(--dsw-alias-label-primary); }
.dpm-btn-primary:hover { background: var(--dsw-alias-label-secondary); border-color: var(--dsw-alias-label-secondary); }
.dpm-btn-danger { color: var(--dsw-alias-state-error-primary); }
.dpm-btn-link { border-color: transparent; }
.dpm-btn:focus-visible, .dpm-switch:focus-visible, .dpm-input:focus-visible, .dpm-search:focus-visible { outline: 1px solid var(--dsw-alias-brand-primary); outline-offset: 1px; }
.dpm-switch { position: relative; flex: none; width: 38px; height: 22px; margin: 0; padding: 0; border: 1px solid var(--dsw-alias-border-l2); border-radius: 11px; background: var(--dsw-alias-bg-layer-2); cursor: pointer; }
.dpm-switch[aria-checked='true'] { background: var(--dsw-alias-brand-primary); border-color: var(--dsw-alias-brand-primary); }
.dpm-switch:disabled { opacity: 0.5; cursor: default; }
.dpm-switch-knob { position: absolute; top: 2px; left: 2px; width: 16px; height: 16px; border-radius: 50%; background: var(--dsw-alias-label-primary); transition: transform 120ms ease; }
.dpm-switch[aria-checked='true'] .dpm-switch-knob { transform: translateX(16px); background: var(--dsw-alias-bg-base); }
.dpm-input { width: 100%; box-sizing: border-box; margin: 0; padding: 6px 9px; font: inherit; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1); border-radius: 6px; color-scheme: light dark; }
.dpm-input::placeholder { color: var(--dsw-alias-label-secondary); opacity: 0.85; }
.dpm-textarea { width: 100%; box-sizing: border-box; min-height: 84px; resize: vertical; margin: 0; padding: 6px 9px; font: inherit; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1); border-radius: 6px; color-scheme: light dark; }
.dpm-textarea::placeholder { color: var(--dsw-alias-label-secondary); opacity: 0.85; }
.dpm-textarea:focus-visible { outline: 1px solid var(--dsw-alias-brand-primary); outline-offset: 1px; }
.dpm-search { width: 100%; box-sizing: border-box; margin: 0; padding: 7px 10px; font: inherit; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-primary); background: var(--dsw-alias-bg-layer-2); border: 1px solid var(--dsw-alias-border-l1); border-radius: 8px; color-scheme: light dark; }
.dpm-search::placeholder { color: var(--dsw-alias-label-secondary); opacity: 0.85; }
.dpm-form { display: flex; flex-direction: column; gap: 10px; padding: 14px 0; }
.dpm-form-title { margin: 0; font-size: 14px; line-height: 20px; font-weight: 500; }
.dpm-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.dpm-field-label { font-size: 12px; line-height: 18px; font-weight: 500; }
.dpm-required { color: var(--dsw-alias-state-error-primary); }
.dpm-form-actions { display: flex; justify-content: flex-end; align-items: center; gap: 8px; flex-wrap: wrap; }
.dpm-password-row { display: flex; align-items: center; gap: 6px; }
.dpm-password-row .dpm-input { flex: 1 1 auto; min-width: 0; }
.dpm-error { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-state-error-primary); overflow-wrap: anywhere; }
.dpm-notice { margin: -4px 0 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-state-success-primary); }
.dpm-warning { margin: -4px 0 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-state-warn-primary); }
.dpm-list { display: flex; flex-direction: column; }
.dpm-entry { display: flex; flex-direction: column; gap: 8px; padding: 12px 0; border-bottom: 0.5px solid var(--dsw-alias-border-l1); }
.dpm-entry:last-child { border-bottom: 0; }
.dpm-entry-main { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; min-width: 0; }
.dpm-entry-ident { display: flex; align-items: center; gap: 10px; flex: 1 1 220px; min-width: 0; }
.dpm-entry-icon { flex: none; width: 28px; height: 28px; display: inline-flex; align-items: center; justify-content: center; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-secondary); }
.dpm-entry-copy { min-width: 0; display: flex; flex-direction: column; gap: 1px; }
.dpm-entry-origin { font-size: 13px; line-height: 20px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dpm-entry-user { display: flex; align-items: center; gap: 6px; min-width: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-secondary); }
.dpm-entry-username { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dpm-badge { flex: none; display: inline-block; padding: 0 6px; border: 0.5px solid var(--dsw-alias-state-warn-primary); border-radius: 999px; color: var(--dsw-alias-state-warn-primary); font-size: 11px; line-height: 16px; white-space: nowrap; }
.dpm-entry-actions { display: flex; gap: 6px; flex: none; }
.dpm-confirm { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; padding: 9px 11px; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); }
.dpm-confirm-text { font-size: 12px; line-height: 18px; }
.dpm-empty { display: flex; flex-direction: column; align-items: center; gap: 6px; padding: 28px 0; text-align: center; }
.dpm-empty-icon { color: var(--dsw-alias-label-secondary); opacity: 0.75; }
.dpm-empty-title { margin: 0; font-size: 13px; line-height: 20px; font-weight: 500; }
.dpm-empty-hint { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-secondary); }
.dpm-folder-form { display: flex; flex-direction: column; gap: 8px; }
.dpm-folder-actions { display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 8px; }
.dpm-vault-secure { display: flex; align-items: flex-start; gap: 10px; }
.dpm-vault-icon { flex: none; width: 28px; height: 28px; display: inline-flex; align-items: center; justify-content: center; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-secondary); }
.dpm-spacer { flex: 1 1 auto; }
.dpm-import-panel { display: flex; flex-direction: column; gap: 10px; padding-top: 14px; padding-bottom: 14px; }
.dpm-import-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; }
.dpm-import-steps { display: flex; flex-direction: column; gap: 2px; margin: 0; padding-left: 19px; font-size: 12px; line-height: 19px; color: var(--dsw-alias-label-secondary); }
.dpm-import-field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.dpm-import-file { max-width: 100%; font: inherit; font-size: 12px; color: var(--dsw-alias-label-secondary); }
.dpm-check { display: flex; align-items: flex-start; gap: 7px; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); cursor: pointer; }
.dpm-check input { flex: none; margin: 3px 0 0; accent-color: var(--dsw-alias-brand-primary); }
.dpm-import-fallback { border-top: 0.5px solid var(--dsw-alias-border-l1); padding-top: 10px; }
.dpm-import-fallback > * + * { margin-top: 8px; }
.dpm-import-fallback summary { cursor: pointer; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); }
.dpm-import-result { display: flex; flex-direction: column; gap: 4px; padding: 10px 12px; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); }
.dpm-import-warning { margin: 0; }
`

    const OVERLAY_CSS = `
.dpmo-card { position: fixed; right: 24px; bottom: 24px; z-index: 1000; display: flex; flex-direction: column; gap: 12px; box-sizing: border-box; width: 380px; max-width: calc(100vw - 32px); padding: 16px; border: 0.5px solid var(--dsw-alias-border-l2); border-radius: var(--dsw-radius-xl, 12px); background: var(--dsw-alias-bg-overlay, var(--dsw-alias-bg-layer-1)); color: var(--dsw-alias-label-primary); box-shadow: var(--dsw-elevation-prominent); font-size: 13px; line-height: 20px; }
.dpmo-head { display: flex; align-items: flex-start; gap: 10px; }
.dpmo-icon { flex: none; width: 32px; height: 32px; display: inline-flex; align-items: center; justify-content: center; border-radius: 8px; background: var(--dsw-alias-bg-layer-2); color: var(--dsw-alias-label-secondary); }
.dpmo-copy { min-width: 0; display: flex; flex-direction: column; gap: 3px; }
.dpmo-title { margin: 0; font-size: 14px; line-height: 20px; font-weight: 600; }
.dpmo-body { margin: 0; font-size: 13px; line-height: 20px; color: var(--dsw-alias-label-secondary); }
.dpmo-meta { display: flex; flex-direction: column; gap: 1px; min-width: 0; font-size: 12px; line-height: 18px; }
.dpmo-origin { color: var(--dsw-alias-label-primary); overflow-wrap: anywhere; }
.dpmo-user { color: var(--dsw-alias-label-secondary); overflow-wrap: anywhere; }
.dpmo-insecure { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-state-warn-primary); }
.dpmo-actions { display: flex; justify-content: flex-end; gap: 8px; flex-wrap: wrap; }
.dpmo-btn { font: inherit; font-size: 12px; line-height: 18px; color: var(--dsw-alias-label-primary); background: transparent; border: 0.5px solid var(--dsw-alias-border-l2); border-radius: 6px; padding: 4px 10px; cursor: pointer; white-space: nowrap; }
.dpmo-btn:hover { background: var(--dsw-alias-bg-layer-2); }
.dpmo-btn:disabled { opacity: 0.5; cursor: default; }
.dpmo-btn-primary { color: var(--dsw-alias-bg-base); background: var(--dsw-alias-label-primary); border-color: var(--dsw-alias-label-primary); }
.dpmo-btn-primary:hover { background: var(--dsw-alias-label-secondary); border-color: var(--dsw-alias-label-secondary); }
.dpmo-btn:focus-visible { outline: 1px solid var(--dsw-alias-brand-primary); outline-offset: 1px; }
.dpmo-error { margin: 0; font-size: 12px; line-height: 18px; color: var(--dsw-alias-state-error-primary); overflow-wrap: anywhere; }
.dpmo-more { margin: 0; font-size: 11px; line-height: 16px; color: var(--dsw-alias-label-secondary); }
.dpmo-hint { margin: 0; font-size: 11px; line-height: 16px; color: var(--dsw-alias-label-secondary); }
`

    function SavePromptOverlay({ t }) {
      const prompts = useStoreSnapshot(promptStore)
      const prompt = prompts[0]
      const titleId = React.useId()
      const bodyId = React.useId()
      const primaryRef = React.useRef(null)
      const restoreRef = React.useRef(null)
      const promptKey = prompt ? prompt.key : null
      const saving = prompt ? prompt.saving : false

      React.useEffect(() => {
        if (promptKey === null) {
          const target = restoreRef.current
          restoreRef.current = null
          const active = document.activeElement
          if (target && target.isConnected && (active === null || active === undefined || active === document.body)) {
            try { target.focus({ preventScroll: true }) } catch {}
          }
          return
        }
        if (restoreRef.current === null) {
          const active = document.activeElement
          if (active !== null && active !== undefined && active !== document.body) restoreRef.current = active
        }
        if (!saving && primaryRef.current !== null) {
          try { primaryRef.current.focus({ preventScroll: true }) } catch {}
        }
      }, [promptKey, saving])

      if (!prompt) return null
      const update = prompt.action === 'update'
      const title = t(update ? 'prompt.updateTitle' : 'prompt.saveTitle')
      return h(React.Fragment, null,
        h('style', null, OVERLAY_CSS),
        h('section', {
          className: 'dpmo-card',
          role: 'alertdialog',
          'aria-modal': 'false',
          'aria-labelledby': titleId,
          'aria-describedby': bodyId,
          onKeyDown: (event) => {
            if (event.key !== 'Escape' || prompt.saving) return
            event.preventDefault()
            event.stopPropagation()
            promptStore.dismiss(prompt.key)
          },
        },
          h('div', { className: 'dpmo-head' },
            h('span', { className: 'dpmo-icon' }, h(KeyIcon, { size: 18 })),
            h('div', { className: 'dpmo-copy' },
              h('p', { className: 'dpmo-title', id: titleId }, title),
              h('p', { className: 'dpmo-body', id: bodyId }, t(update ? 'prompt.updateBody' : 'prompt.saveBody')),
              h('div', { className: 'dpmo-meta' },
                h('span', { className: 'dpmo-origin' }, prompt.origin),
                h('span', { className: 'dpmo-user' }, prompt.username || t('saved.noUsername')),
              ),
              prompt.origin.startsWith('http://')
                ? h('p', { className: 'dpmo-insecure' }, t('prompt.insecure'))
                : null,
              h('p', { className: 'dpmo-hint' }, t('content.manageHint')),
            ),
          ),
          prompt.error !== null && prompt.error !== undefined
            ? h('p', { className: 'dpmo-error', role: 'alert' }, errorText(prompt.error, t))
            : null,
          h('div', { className: 'dpmo-actions' },
            h('button', {
              type: 'button',
              className: 'dpmo-btn',
              disabled: prompt.saving,
              onClick: () => { promptStore.dismiss(prompt.key) },
            }, t('prompt.dismiss')),
            h('button', {
              type: 'button',
              className: 'dpmo-btn dpmo-btn-primary',
              ref: primaryRef,
              disabled: prompt.saving,
              onClick: () => { void promptStore.save(prompt.key) },
            }, prompt.saving ? t('prompt.saving') : t(update ? 'prompt.update' : 'prompt.save')),
          ),
          prompts.length > 1
            ? h('p', { className: 'dpmo-more' }, format(t('prompt.more'), { count: prompts.length - 1 }))
            : null,
        ),
      )
    }

    function SettingsPage({ t }) {
      const [snapshot, setSnapshot] = React.useState(null)
      const [loadError, setLoadError] = React.useState(null)
      const [search, setSearch] = React.useState('')
      const [form, setForm] = React.useState(null)
      const [formBusy, setFormBusy] = React.useState(false)
      const [formError, setFormError] = React.useState(null)
      const [deleteTarget, setDeleteTarget] = React.useState(null)
      const [deleteBusy, setDeleteBusy] = React.useState(false)
      const [actionError, setActionError] = React.useState(null)
      const [toggleError, setToggleError] = React.useState(null)
      const [noticeKey, setNoticeKey] = React.useState(null)
      const [configBusy, setConfigBusy] = React.useState(null)
      const [folderEditing, setFolderEditing] = React.useState(false)
      const [folderDraft, setFolderDraft] = React.useState('')
      const [folderBusy, setFolderBusy] = React.useState(false)
      const [folderError, setFolderError] = React.useState(null)
      const [importOpen, setImportOpen] = React.useState(false)
      const [importBusy, setImportBusy] = React.useState(false)
      const [importError, setImportError] = React.useState(null)
      const [importNotice, setImportNotice] = React.useState(null)
      const [importOverwrite, setImportOverwrite] = React.useState(false)
      const [importOnlyUsernames, setImportOnlyUsernames] = React.useState(false)
      const [importUsernameDraft, setImportUsernameDraft] = React.useState('')
      const alive = React.useRef(true)
      const loadSeq = React.useRef(0)

      const load = React.useCallback(async (silent) => {
        const seq = ++loadSeq.current
        try {
          const next = await fetchState()
          if (!alive.current || seq !== loadSeq.current) return
          setSnapshot(next)
          setLoadError(null)
        } catch (error) {
          if (!alive.current || seq !== loadSeq.current) return
          setLoadError({ code: error && error.code, message: error && error.message })
        }
      }, [])

      React.useEffect(() => {
        alive.current = true
        void load(false)
        const unsubscribe = onVaultChanged(() => { void load(true) })
        const onFocus = () => { void load(true) }
        window.addEventListener('focus', onFocus)
        return () => {
          alive.current = false
          loadSeq.current += 1
          unsubscribe()
          window.removeEventListener('focus', onFocus)
        }
      }, [load])

      React.useEffect(() => {
        if (noticeKey === null) return undefined
        const timer = setTimeout(() => { setNoticeKey(null) }, 3200)
        return () => clearTimeout(timer)
      }, [noticeKey])

      const isDesktop = typeof navigator !== 'undefined'
        && (/Electron/i.test(navigator.userAgent) || Boolean(window.dshDesktop && window.dshDesktop.protocolVersion === 1))

      const startAdd = () => {
        setImportOpen(false)
        setImportError(null)
        setImportNotice(null)
        setForm({ origin: '', username: '', password: '', showPassword: false })
        setFormError(null)
        setDeleteTarget(null)
        setActionError(null)
        setNoticeKey(null)
      }

      const startEdit = (entry) => {
        setImportOpen(false)
        setImportError(null)
        setImportNotice(null)
        setForm({
          id: entry.id,
          origin: entry.origin,
          username: entry.username,
          password: '',
          showPassword: false,
          hasPassword: entry.hasPassword !== false,
        })
        setFormError(null)
        setDeleteTarget(null)
        setActionError(null)
        setNoticeKey(null)
      }

      const cancelForm = () => {
        if (formBusy) return
        setForm(null)
        setFormError(null)
      }

      const submitForm = async (event) => {
        event.preventDefault()
        if (!form || formBusy) return
        if (form.origin.trim() === '') {
          setFormError(t('form.requiredSite'))
          return
        }
        if (!form.id && form.password === '') {
          setFormError(t('form.requiredPassword'))
          return
        }
        setFormBusy(true)
        setFormError(null)
        setActionError(null)
        try {
          const body = { origin: form.origin, username: form.username }
          if (form.id) body.id = form.id
          if (form.password !== '') body.password = form.password
          const wasNew = !form.id
          await saveLogin(body)
          setForm(null)
          setFormBusy(false)
          if (wasNew) setSearch('')
          setNoticeKey('saved.updated')
          void load(true)
        } catch (error) {
          setFormBusy(false)
          setFormError(errorText(error, t))
        }
      }

      const openImport = () => {
        if (formBusy || importBusy) return
        setForm(null)
        setFormError(null)
        setDeleteTarget(null)
        setActionError(null)
        setNoticeKey(null)
        setImportError(null)
        setImportNotice(null)
        setImportOverwrite(false)
        setImportOnlyUsernames(false)
        setImportUsernameDraft('')
        setImportOpen(true)
      }

      const closeImport = () => {
        if (importBusy) return
        setImportOpen(false)
        setImportError(null)
        setImportNotice(null)
      }

      const runChromeImport = async (body, source) => {
        if (importBusy) return false
        setImportBusy(true)
        setImportError(null)
        setImportNotice(null)
        setNoticeKey(null)
        try {
          const summary = await importChromePasswords(body)
          setImportNotice({ ...summary, source })
          setSearch('')
          setForm(null)
          setDeleteTarget(null)
          setActionError(null)
          void load(true)
          return true
        } catch (error) {
          setImportError(errorText(error, t))
          return false
        } finally {
          setImportBusy(false)
        }
      }

      const importFromFile = async (event) => {
        const input = event.currentTarget
        const file = input.files && input.files[0]
        try { input.value = '' } catch {}
        if (!file || importBusy) return
        if (file.size > MAX_IMPORT_FILE_BYTES) {
          setImportNotice(null)
          setImportError(t('error.import-too-large'))
          return
        }
        let text
        try {
          text = await file.text()
        } catch {
          setImportNotice(null)
          setImportError(t('error.internal-error'))
          return
        }
        await runChromeImport({
          csv: text,
          overwriteExisting: importOverwrite,
          onlyUsernames: importOnlyUsernames,
        }, file.name || 'CSV')
      }

      const importUsernames = async () => {
        if (importBusy) return
        if (importUsernameDraft.trim() === '') {
          setImportNotice(null)
          setImportError(t('import.fallbackEmpty'))
          return
        }
        const ok = await runChromeImport({ usernameLines: importUsernameDraft }, '')
        if (ok) setImportUsernameDraft('')
      }

      const confirmDelete = async (entry) => {
        if (deleteBusy) return
        setDeleteBusy(true)
        setActionError(null)
        setDeleteTarget(entry.id)
        try {
          await deleteLogin(entry.id)
          setDeleteBusy(false)
          setDeleteTarget(null)
          setNoticeKey('saved.deleted')
          void load(true)
        } catch (error) {
          setDeleteBusy(false)
          setActionError(errorText(error, t))
        }
      }

      const toggleSetting = async (key) => {
        if (!snapshot || configBusy !== null || !snapshot.configWritable) return
        const currentValue = snapshot.settings && snapshot.settings[key] !== false
        setConfigBusy(key)
        setToggleError(null)
        setNoticeKey(null)
        try {
          const next = await saveConfig({ [key]: !currentValue })
          setSnapshot(next)
          setLoadError(null)
        } catch (error) {
          setToggleError(errorText(error, t))
        } finally {
          setConfigBusy(null)
        }
      }

      const startFolderEdit = () => {
        if (!snapshot || !snapshot.configWritable) return
        setFolderDraft(snapshot.vaultDir)
        setFolderError(null)
        setFolderEditing(true)
        setNoticeKey(null)
      }

      const cancelFolderEdit = () => {
        if (folderBusy) return
        setFolderEditing(false)
        setFolderError(null)
      }

      const saveFolder = async () => {
        if (!snapshot || folderBusy || !snapshot.configWritable) return
        setFolderBusy(true)
        setFolderError(null)
        setNoticeKey(null)
        try {
          const next = await saveConfig({ vaultDir: folderDraft })
          setSnapshot(next)
          setLoadError(null)
          setFolderEditing(false)
          setFolderBusy(false)
          setNoticeKey('vault.saved')
          void load(true)
        } catch (error) {
          setFolderBusy(false)
          setFolderError(errorText(error, t))
        }
      }

      const renderImportPanel = () => h('div', {
        className: 'dpm-card dpm-import-panel',
        'aria-busy': importBusy ? 'true' : 'false',
      },
        h('div', { className: 'dpm-import-head' },
          h('h4', { className: 'dpm-form-title' }, t('import.title')),
          h('button', { type: 'button', className: 'dpm-btn', disabled: importBusy, onClick: closeImport }, t('import.close')),
        ),
        h('ol', { className: 'dpm-import-steps' },
          h('li', null, t('import.step1')),
          h('li', null, t('import.step2')),
          h('li', null, t('import.step3')),
        ),
        h('p', { className: 'dpm-hint' }, t('import.securityHint')),
        h('div', { className: 'dpm-import-field' },
          h('label', { className: 'dpm-field-label', htmlFor: 'dpm-import-file' }, t('import.chooseFile')),
          h('input', {
            id: 'dpm-import-file',
            className: 'dpm-import-file',
            type: 'file',
            accept: '.csv,text/csv,text/plain',
            disabled: importBusy,
            onChange: importFromFile,
          }),
        ),
        h('label', { className: 'dpm-check' },
          h('input', {
            type: 'checkbox',
            checked: importOnlyUsernames,
            disabled: importBusy,
            onChange: (event) => { setImportOnlyUsernames(event.currentTarget.checked) },
          }),
          h('span', null, t('import.onlyUsernames')),
        ),
        h('label', { className: 'dpm-check' },
          h('input', {
            type: 'checkbox',
            checked: importOverwrite,
            disabled: importBusy,
            onChange: (event) => { setImportOverwrite(event.currentTarget.checked) },
          }),
          h('span', null, t('import.overwrite')),
        ),
        h('details', { className: 'dpm-import-fallback' },
          h('summary', null, t('import.fallbackSummary')),
          h('p', { className: 'dpm-hint' }, t('import.fallbackHint')),
          h('textarea', {
            className: 'dpm-textarea',
            rows: 4,
            value: importUsernameDraft,
            disabled: importBusy,
            placeholder: t('import.fallbackPlaceholder'),
            'aria-label': t('import.fallbackHint'),
            spellCheck: false,
            onChange: (event) => { setImportUsernameDraft(event.currentTarget.value) },
          }),
          h('div', { className: 'dpm-form-actions' },
            h('button', { type: 'button', className: 'dpm-btn', disabled: importBusy, onClick: () => { void importUsernames() } }, t('import.fallbackButton')),
          ),
        ),
        importError !== null ? h('p', { className: 'dpm-error', role: 'alert' }, importError) : null,
        importBusy ? h('p', { className: 'dpm-hint', role: 'status' }, t('import.busy')) : null,
        importNotice !== null
          ? h('div', { className: 'dpm-import-result', role: 'status', 'aria-live': 'polite' },
              h('p', { className: 'dpm-row-title' }, t('import.resultTitle')),
              importNotice.source
                ? h('p', { className: 'dpm-hint' }, format(t('import.source'), { name: importNotice.source }))
                : null,
              h('p', { className: 'dpm-hint' }, format(t('import.summary'), {
                totalRows: importNotice.totalRows || 0,
                created: importNotice.created || 0,
                updated: importNotice.updated || 0,
                unchanged: importNotice.unchanged || 0,
                skippedExisting: importNotice.skippedExisting || 0,
                invalid: importNotice.invalid || 0,
                duplicates: importNotice.duplicates || 0,
              })),
              importNotice.passwordless > 0
                ? h('p', { className: 'dpm-warning dpm-import-warning' },
                    format(t('import.passwordlessWarning'), { count: importNotice.passwordless }),
                  )
                : null,
            )
          : null,
      )

      const style = h('style', null, SETTINGS_CSS)
      const title = h('h2', { className: 'dpm-title' }, t('title'))
      const intro = h('p', { className: 'dpm-intro' }, t('intro'))

      if (snapshot === null && loadError === null) {
        return h('div', { className: 'dpm-page' },
          style,
          title,
          intro,
          h('p', { className: 'dpm-hint' }, t('saved.loading')),
        )
      }

      if (snapshot === null) {
        return h('div', { className: 'dpm-page' },
          style,
          title,
          intro,
          h('div', { className: 'dpm-card' },
            h('div', { className: 'dpm-row dpm-row-stack' },
              h('p', { className: 'dpm-error', role: 'alert' }, errorText(loadError, t)),
              h('div', { className: 'dpm-form-actions' },
                h('button', { type: 'button', className: 'dpm-btn', onClick: () => { void load(false) } }, t('saved.retry')),
              ),
            ),
          ),
        )
      }

      const entries = Array.isArray(snapshot.entries) ? snapshot.entries : []
      const query = search.trim().toLowerCase()
      const filtered = query === ''
        ? entries
        : entries.filter(entry => entry.origin.toLowerCase().includes(query) || entry.username.toLowerCase().includes(query))
      const configWritable = snapshot.configWritable === true
      const busy = configBusy !== null
      const settings = snapshot.settings || { autoFillSingle: true, savePrompts: true }
      const entryById = new Map(entries.map(entry => [entry.id, entry]))

      return h('div', { className: 'dpm-page' },
        style,
        title,
        intro,
        snapshot.warning ? h('p', { className: 'dpm-warning', role: 'status' }, t('vault.pathWarning')) : null,
        loadError !== null
          ? h('div', { className: 'dpm-card' },
              h('div', { className: 'dpm-row dpm-row-stack' },
                h('p', { className: 'dpm-error', role: 'alert' }, errorText(loadError, t)),
                h('div', { className: 'dpm-form-actions' },
                  h('button', { type: 'button', className: 'dpm-btn', onClick: () => { void load(true) } }, t('saved.retry')),
                ),
              ),
            )
          : null,
        noticeKey !== null ? h('p', { className: 'dpm-notice', role: 'status' }, t(noticeKey)) : null,

        // Saved logins -------------------------------------------------------
        h('section', { className: 'dpm-group' },
          h('div', { className: 'dpm-group-head' },
            h('h3', { className: 'dpm-group-title' }, t('saved.title')),
            h('div', { className: 'dpm-group-actions' },
              h('button', {
                type: 'button',
                className: 'dpm-btn',
                disabled: Boolean(form) || importBusy || (snapshot.error !== null && snapshot.error !== undefined),
                onClick: openImport,
              }, t('saved.import')),
              h('button', {
                type: 'button',
                className: 'dpm-btn dpm-btn-primary',
                disabled: Boolean(form) || importBusy || (snapshot.error !== null && snapshot.error !== undefined),
                onClick: startAdd,
              }, t('saved.add')),
            ),
          ),
          importOpen ? renderImportPanel() : null,
          snapshot.error === null || snapshot.error === undefined
            ? h('input', {
                className: 'dpm-search',
                type: 'search',
                value: search,
                placeholder: t('saved.search'),
                'aria-label': t('saved.search'),
                spellCheck: false,
                autoComplete: 'off',
                onChange: (event) => { setSearch(event.currentTarget.value) },
              })
            : null,
          form !== null
            ? h('div', { className: 'dpm-card' },
                h('form', { className: 'dpm-form', onSubmit: submitForm, noValidate: true },
                  h('h4', { className: 'dpm-form-title' }, t(form.id ? 'saved.editTitle' : 'saved.addTitle')),
                  h('div', { className: 'dpm-field' },
                    h('label', { className: 'dpm-field-label', htmlFor: 'dpm-form-site' },
                      t('form.site'),
                      h('span', { className: 'dpm-required', 'aria-hidden': 'true' }, ' *'),
                    ),
                    h('input', {
                      id: 'dpm-form-site',
                      className: 'dpm-input',
                      type: 'text',
                      value: form.origin,
                      placeholder: t('form.sitePlaceholder'),
                      spellCheck: false,
                      autoComplete: 'off',
                      maxLength: 4096,
                      disabled: formBusy,
                      autoFocus: true,
                      'aria-required': true,
                      'aria-invalid': formError !== null,
                      'aria-describedby': formError !== null ? 'dpm-form-site-hint dpm-form-error' : 'dpm-form-site-hint',
                      onChange: (event) => { setForm({ ...form, origin: event.currentTarget.value }) },
                    }),
                    h('p', { id: 'dpm-form-site-hint', className: 'dpm-hint' }, t('form.siteHint')),
                  ),
                  h('div', { className: 'dpm-field' },
                    h('label', { className: 'dpm-field-label', htmlFor: 'dpm-form-username' }, t('form.username')),
                    h('input', {
                      id: 'dpm-form-username',
                      className: 'dpm-input',
                      type: 'text',
                      value: form.username,
                      placeholder: t('form.usernamePlaceholder'),
                      spellCheck: false,
                      autoComplete: 'off',
                      maxLength: 512,
                      disabled: formBusy,
                      onChange: (event) => { setForm({ ...form, username: event.currentTarget.value }) },
                    }),
                  ),
                  h('div', { className: 'dpm-field' },
                    h('label', { className: 'dpm-field-label', htmlFor: 'dpm-form-password' },
                      t('form.password'),
                      form.id ? null : h('span', { className: 'dpm-required', 'aria-hidden': 'true' }, ' *'),
                    ),
                    h('div', { className: 'dpm-password-row' },
                      h('input', {
                        id: 'dpm-form-password',
                        className: 'dpm-input',
                        type: form.showPassword ? 'text' : 'password',
                        value: form.password,
                        placeholder: t(form.id
                          ? (form.hasPassword === false ? 'form.passwordPlaceholderUnset' : 'form.passwordPlaceholderEdit')
                          : 'form.passwordPlaceholderNew'),
                        spellCheck: false,
                        autoComplete: form.id ? 'off' : 'new-password',
                        maxLength: 8192,
                        disabled: formBusy,
                        'aria-required': !form.id,
                        'aria-invalid': formError !== null,
                        'aria-describedby': formError !== null ? 'dpm-form-error' : undefined,
                        onChange: (event) => { setForm({ ...form, password: event.currentTarget.value }) },
                      }),
                      h('button', {
                        type: 'button',
                        className: 'dpm-btn',
                        disabled: formBusy,
                        'aria-label': t(form.showPassword ? 'form.hidePassword' : 'form.showPassword'),
                        onClick: () => { setForm({ ...form, showPassword: !form.showPassword }) },
                      }, t(form.showPassword ? 'form.hidePassword' : 'form.showPassword')),
                    ),
                  ),
                  form.id && form.hasPassword === false
                    ? h('p', { className: 'dpm-hint' }, t('form.passwordUnsetHint'))
                    : null,
                  formError !== null ? h('p', { id: 'dpm-form-error', className: 'dpm-error', role: 'alert' }, formError) : null,
                  h('div', { className: 'dpm-form-actions' },
                    h('button', { type: 'button', className: 'dpm-btn', disabled: formBusy, onClick: cancelForm }, t('form.cancel')),
                    h('button', { type: 'submit', className: 'dpm-btn dpm-btn-primary', disabled: formBusy }, formBusy ? t('form.saving') : t(form.id ? 'form.saveEdit' : 'form.save')),
                  ),
                ),
              )
            : null,
          actionError !== null ? h('p', { className: 'dpm-error', role: 'alert' }, actionError) : null,
          snapshot.error !== null && snapshot.error !== undefined
            ? h('div', { className: 'dpm-card' },
                h('div', { className: 'dpm-row dpm-row-stack' },
                  h('p', { className: 'dpm-error', role: 'alert' }, errorText(snapshot.error, t)),
                  h('div', { className: 'dpm-form-actions' },
                    h('button', { type: 'button', className: 'dpm-btn', onClick: () => { void load(true) } }, t('saved.retry')),
                  ),
                ),
              )
            : entries.length === 0
              ? h('div', { className: 'dpm-card' },
                  h('div', { className: 'dpm-empty' },
                    h('span', { className: 'dpm-empty-icon' }, h(KeyIcon, { size: 22 })),
                    h('p', { className: 'dpm-empty-title' }, t('saved.empty')),
                    h('p', { className: 'dpm-empty-hint' }, t('saved.emptyHint')),
                  ),
                )
              : filtered.length === 0
                ? h('div', { className: 'dpm-card' },
                    h('div', { className: 'dpm-empty' },
                      h('p', { className: 'dpm-empty-hint' }, t('saved.noMatch')),
                    ),
                  )
                : h('div', { className: 'dpm-card' },
                    h('div', { className: 'dpm-list' },
                      filtered.map(entry => h('div', { className: 'dpm-entry', key: entry.id },
                        h('div', { className: 'dpm-entry-main' },
                          h('div', { className: 'dpm-entry-ident' },
                            h('span', { className: 'dpm-entry-icon' }, h(KeyIcon, { size: 15 })),
                            h('span', { className: 'dpm-entry-copy' },
                              h('span', { className: 'dpm-entry-origin', title: entry.origin }, entry.origin),
                              h('span', { className: 'dpm-entry-user' },
                                h('span', { className: 'dpm-entry-username' }, entry.username || t('saved.noUsername')),
                                entry.hasPassword === false
                                  ? h('span', { className: 'dpm-badge' }, t('saved.noPassword'))
                                  : null,
                              ),
                            ),
                          ),
                          deleteTarget === entry.id
                            ? null
                            : h('div', { className: 'dpm-entry-actions' },
                                h('button', { type: 'button', className: 'dpm-btn', onClick: () => { startEdit(entry) } }, t('saved.edit')),
                                h('button', { type: 'button', className: 'dpm-btn dpm-btn-danger', onClick: () => { setDeleteTarget(entry.id); setActionError(null) } }, t('saved.delete')),
                              ),
                        ),
                        deleteTarget === entry.id
                          ? h('div', { className: 'dpm-confirm' },
                              h('span', { className: 'dpm-confirm-text' }, t('saved.deleteConfirm')),
                              h('div', { className: 'dpm-entry-actions' },
                                h('button', { type: 'button', className: 'dpm-btn', disabled: deleteBusy, autoFocus: true, onClick: () => { setDeleteTarget(null) } }, t('saved.cancel')),
                                h('button', { type: 'button', className: 'dpm-btn dpm-btn-danger', disabled: deleteBusy, onClick: () => { void confirmDelete(entry) } }, t('saved.deleteButton')),
                              ),
                            )
                          : null,
                      )),
                    ),
                  ),
        ),

        // Autofill options ---------------------------------------------------
        h('section', { className: 'dpm-group' },
          h('div', { className: 'dpm-group-head' },
            h('h3', { className: 'dpm-group-title' }, t('autofill.title')),
          ),
          h('div', { className: 'dpm-card' },
            h('div', { className: 'dpm-row' },
              h('div', { className: 'dpm-row-copy' },
                h('p', { className: 'dpm-row-title' }, t('autofill.autoFillSingle.title')),
                h('p', { className: 'dpm-row-desc' }, t('autofill.autoFillSingle.description')),
              ),
              h('div', { className: 'dpm-row-control' },
                h('button', {
                  type: 'button',
                  className: 'dpm-switch',
                  role: 'switch',
                  'aria-checked': settings.autoFillSingle !== false,
                  'aria-label': t('autofill.autoFillSingle.title'),
                  disabled: !configWritable || busy,
                  onClick: () => { void toggleSetting('autoFillSingle') },
                }, h('span', { className: 'dpm-switch-knob' })),
              ),
            ),
            h('div', { className: 'dpm-row' },
              h('div', { className: 'dpm-row-copy' },
                h('p', { className: 'dpm-row-title' }, t('autofill.savePrompts.title')),
                h('p', { className: 'dpm-row-desc' }, t('autofill.savePrompts.description')),
              ),
              h('div', { className: 'dpm-row-control' },
                h('button', {
                  type: 'button',
                  className: 'dpm-switch',
                  role: 'switch',
                  'aria-checked': settings.savePrompts !== false,
                  'aria-label': t('autofill.savePrompts.title'),
                  disabled: !configWritable || busy,
                  onClick: () => { void toggleSetting('savePrompts') },
                }, h('span', { className: 'dpm-switch-knob' })),
              ),
            ),
            toggleError !== null
              ? h('div', { className: 'dpm-row dpm-row-stack' },
                  h('p', { className: 'dpm-error', role: 'alert' }, toggleError),
                )
              : null,
            h('div', { className: 'dpm-row dpm-row-stack' },
              h('p', { className: 'dpm-hint' }, t(isDesktop ? 'autofill.available' : 'autofill.unavailable')),
            ),
          ),
        ),


        // Vault settings -----------------------------------------------------
        h('section', { className: 'dpm-group' },
          h('div', { className: 'dpm-group-head' },
            h('h3', { className: 'dpm-group-title' }, t('vault.title')),
          ),
          h('div', { className: 'dpm-card' },
            h('div', { className: 'dpm-row' },
              h('div', { className: 'dpm-row-copy' },
                h('div', { className: 'dpm-vault-secure' },
                  h('span', { className: 'dpm-vault-icon' }, h(KeyIcon, { size: 16 })),
                  h('div', { className: 'dpm-row-copy' },
                    h('p', { className: 'dpm-row-desc' }, t('vault.body')),
                    h('p', { className: 'dpm-hint' }, format(t('vault.count'), { count: snapshot.entryCount })),
                  ),
                ),
              ),
            ),
            folderEditing
              ? h('div', { className: 'dpm-row dpm-row-stack' },
                  h('p', { className: 'dpm-row-title' }, t('vault.folder')),
                  h('div', { className: 'dpm-folder-form' },
                    h('label', { className: 'dpm-field-label', htmlFor: 'dpm-vault-folder-input' }, t('vault.pathLabel')),
                    h('input', {
                      id: 'dpm-vault-folder-input',
                      className: 'dpm-input',
                      type: 'text',
                      value: folderDraft,
                      placeholder: t('vault.pathPlaceholder'),
                      spellCheck: false,
                      autoComplete: 'off',
                      disabled: folderBusy,
                      onChange: (event) => { setFolderDraft(event.currentTarget.value) },
                    }),
                    h('p', { className: 'dpm-hint' }, t('vault.pathHint')),
                    snapshot.defaultVaultDir !== snapshot.vaultDir
                      ? h('p', { className: 'dpm-hint' }, format(t('vault.defaultAt'), { path: snapshot.defaultVaultDir }))
                      : null,
                    folderError !== null ? h('p', { className: 'dpm-error', role: 'alert' }, folderError) : null,
                    h('div', { className: 'dpm-folder-actions' },
                      h('button', { type: 'button', className: 'dpm-btn dpm-btn-link', disabled: folderBusy, onClick: () => { setFolderDraft('') } }, t('vault.useDefault')),
                      h('span', { className: 'dpm-spacer' }),
                      h('button', { type: 'button', className: 'dpm-btn', disabled: folderBusy, onClick: cancelFolderEdit }, t('vault.cancel')),
                      h('button', { type: 'button', className: 'dpm-btn dpm-btn-primary', disabled: folderBusy, onClick: () => { void saveFolder() } }, folderBusy ? t('vault.savingFolder') : t('vault.saveFolder')),
                    ),
                  )
                )
              : h('div', { className: 'dpm-row' },
                  h('div', { className: 'dpm-row-copy' },
                    h('p', { className: 'dpm-row-title' }, t('vault.folder')),
                    h('p', { className: 'dpm-path' }, snapshot.vaultDir),
                    snapshot.defaultVaultDir !== snapshot.vaultDir
                      ? h('p', { className: 'dpm-hint' }, format(t('vault.defaultAt'), { path: snapshot.defaultVaultDir }))
                      : null,
                    h('p', { className: 'dpm-hint' }, t('vault.pathHint')),
                  ),
                  h('div', { className: 'dpm-row-control' },
                    h('button', { type: 'button', className: 'dpm-btn', disabled: !configWritable, onClick: startFolderEdit }, t('vault.change')),
                  ),
                ),
            !configWritable
              ? h('div', { className: 'dpm-row dpm-row-stack' },
                  h('p', { className: 'dpm-hint' }, t('error.config-unavailable')),
                )
              : null,
          ),
        ),

      )
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        ctx.effect(() => ctx.locale.register(NS, { en, zh }), 'password-manager: dictionaries')
        const t = ctx.locale.bind(NS)
        promptStore = new SavePromptStore()

        const contentLabels = () => ({
          title: t('content.title'),
          noUsername: t('content.noUsername'),
          manageHint: t('content.manageHint'),
          keyButton: t('content.keyButton'),
        })
        const controller = new AutofillController({ getContentLabels: contentLabels })

        ctx.effect(() => {
          controller.start()
          return () => { controller.stop() }
        }, 'password-manager: autofill')

        ctx.effect(() => ctx.locale.subscribe(() => { controller.refreshAll() }), 'password-manager: locale refresh')

        ctx.effect(() => ctx.slots.inject('shell.overlay', () => ctx.slots.register({
          name: 'shell.overlay',
          id: 'password-manager.prompts',
          order: 20,
          locale: NS,
        }, () => h(SavePromptOverlay, { t }))), 'password-manager: save prompts')

        ctx.effect(() => ctx.slots.inject('settings.section', () => ctx.slots.register({
          name: 'settings.section',
          id: NS,
          order: 8,
          label: () => t('nav'),
          locale: NS,
        }, () => h(SettingsPage, { t }))), 'password-manager: settings page')

        ctx.effect(() => ctx.slots.inject('settings.section.icon', () => ctx.slots.register({
          name: 'settings.section.icon',
          id: NS,
          order: 8,
          locale: NS,
        }, NavGlyph)), 'password-manager: settings icon')
      },
    }
  },
})
