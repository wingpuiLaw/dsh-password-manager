/*
 * Injected into a DSH Sidebar Browser guest page on `dom-ready`.
 *
 * This file intentionally contains no credentials. It receives only the
 * usernames saved for the page's exact origin, plus a random name/secret pair.
 * A parent call to `waitSelection` or `waitCapture` receives a signed result
 * only after a trusted page event. Passwords come back from the parent only
 * through `applySelection`, after a trusted user selection, and are never part
 * of the initial payload or of a page-readable global.
 *
 * The function is evaluated by Electron's webview.executeJavaScript as
 * `(<this file>)(payload)`. The page does see the random function, but the
 * secret stays in closure; a result signed with it cannot be forged by page
 * script without first subverting the page's own JavaScript primitives.
 */
(function installDshPasswordManager(payload) {
  'use strict'

  if (!payload || typeof payload !== 'object') return 'invalid-payload'
  if (typeof payload.origin !== 'string' || window.location.origin !== payload.origin) return 'origin-mismatch'
  if (typeof payload.name !== 'string' || !/^[A-Za-z_$][A-Za-z0-9_$]{7,199}$/.test(payload.name)) return 'invalid-payload'
  if (typeof payload.secret !== 'string' || !/^[0-9a-f]{64}$/i.test(payload.secret)) return 'invalid-payload'

  const ORIGIN = payload.origin
  const NAME = payload.name
  const SECRET_BYTES = pmFromHex(payload.secret)
  const DEFAULT_LABELS = {
    title: 'Saved logins',
    noUsername: 'No username',
    manageHint: 'Manage in Settings → Passwords',
    keyButton: 'Show saved logins',
  }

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

  function signFields(fields) {
    return pmHmacHex(SECRET_BYTES, pmCanonicalFields(fields))
  }

  function normalizeMatches(value) {
    if (!Array.isArray(value)) return []
    const result = []
    for (const item of value) {
      if (!item || typeof item !== 'object') continue
      if (typeof item.username !== 'string') continue
      result.push({ username: item.username })
    }
    return result
  }

  function normalizeLabels(source) {
    const result = { ...DEFAULT_LABELS }
    if (source && typeof source === 'object') {
      for (const key of Object.keys(DEFAULT_LABELS)) {
        if (typeof source[key] === 'string' && source[key].length > 0) result[key] = source[key]
      }
    }
    return result
  }

  const initialSequence = Number(payload.sequence)
  let payloadSequence = Number.isFinite(initialSequence) ? initialSequence : 0
  let disposed = false
  let matches = normalizeMatches(payload.matches)
  let settings = { autoFillSingle: !(payload.settings && payload.settings.autoFillSingle === false) }
  let labels = normalizeLabels(payload.labels)
  let activeInput = null
  let activeKind = null
  let popupOpen = false
  let highlighted = 0
  let positionTimer = null
  let gestureInput = null
  let selectionWaiter = null
  let captureWaiter = null
  let queuedSelection = null
  let inflightSelection = null
  let selectionCounter = 0

  const abort = new AbortController()
  const addedListeners = []

  function listen(target, type, listener, options) {
    target.addEventListener(type, listener, options)
    addedListeners.push([target, type, listener, options])
  }

  // This is a fresh document install. Do not call a pre-existing global with
  // the payload; only remove stale visual hosts from an earlier injection.
  try {
    for (const node of document.querySelectorAll('[data-dsh-password-manager="ui"]')) node.remove()
  } catch {}

  const host = document.createElement('div')
  host.setAttribute('data-dsh-password-manager', 'ui')
  host.setAttribute('aria-hidden', 'false')
  for (const [property, value] of [
    ['all', 'initial'], ['position', 'fixed'], ['inset', '0'], ['display', 'block'],
    ['width', 'auto'], ['height', 'auto'], ['margin', '0'], ['padding', '0'], ['border', '0'],
    ['background', 'transparent'], ['pointer-events', 'none'], ['z-index', '2147483647'],
    ['visibility', 'visible'], ['opacity', '1'], ['transform', 'none'], ['overflow', 'visible'],
  ]) {
    host.style.setProperty(property, value, 'important')
  }
  const shadow = host.attachShadow({ mode: 'open' })

  const CSS = `
:host { all: initial; position: fixed; inset: 0; z-index: 2147483647; pointer-events: none; display: block; }
*, *::before, *::after { box-sizing: border-box; }
[hidden] { display: none !important; }
.dpm-stage { position: fixed; inset: 0; pointer-events: none; }
.dpm-key {
  position: fixed; width: 24px; height: 24px; display: inline-flex; align-items: center; justify-content: center;
  margin: 0; padding: 0; border: 1px solid rgba(17, 24, 39, 0.16); border-radius: 5px;
  background: rgba(255, 255, 255, 0.94); color: #374151; box-shadow: 0 1px 4px rgba(17, 24, 39, 0.18);
  cursor: pointer; pointer-events: auto; line-height: 0; font: inherit;
}
.dpm-key:hover { background: rgba(243, 244, 246, 0.98); }
.dpm-key:focus-visible { outline: 2px solid #2563eb; outline-offset: 1px; }
.dpm-key svg { width: 17px; height: 17px; display: block; }
.dpm-popup {
  position: fixed; width: 300px; max-width: calc(100vw - 16px); padding: 6px 6px 4px;
  border: 1px solid rgba(17, 24, 39, 0.14); border-radius: 12px; background: #ffffff; color: #111827;
  box-shadow: 0 10px 32px rgba(17, 24, 39, 0.18), 0 1px 3px rgba(17, 24, 39, 0.12);
  font: 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei UI", "Microsoft YaHei", sans-serif;
  pointer-events: auto; overflow: hidden; text-align: left;
}
.dpm-popup-head { padding: 5px 8px 5px; font-size: 11px; font-weight: 600; color: #6b7280; letter-spacing: 0.02em; }
.dpm-popup-list { display: flex; flex-direction: column; gap: 2px; max-height: 246px; overflow-y: auto; scrollbar-width: thin; }
.dpm-item {
  display: flex; align-items: center; gap: 8px; width: 100%; min-height: 34px; margin: 0; padding: 6px 8px;
  border: 0; border-radius: 7px; background: transparent; color: inherit; font: inherit; text-align: left;
  cursor: pointer; line-height: 1.35;
}
.dpm-item:hover, .dpm-item[data-highlighted="true"] { background: rgba(37, 99, 235, 0.10); }
.dpm-item:focus-visible { outline: 2px solid #2563eb; outline-offset: -2px; }
.dpm-item-icon { flex: none; width: 16px; height: 16px; color: #6b7280; }
.dpm-item-icon svg { width: 16px; height: 16px; display: block; }
.dpm-item-user { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.dpm-popup-foot { padding: 5px 8px 2px; font-size: 11px; color: #6b7280; }
@media (prefers-color-scheme: dark) {
  .dpm-key { color: #e5e7eb; background: rgba(36, 36, 36, 0.94); border-color: rgba(255, 255, 255, 0.2); box-shadow: 0 1px 4px rgba(0, 0, 0, 0.4); }
  .dpm-key:hover { background: rgba(54, 54, 54, 0.98); }
  .dpm-popup { background: #242424; color: #f3f4f6; border-color: rgba(255, 255, 255, 0.16); box-shadow: 0 10px 32px rgba(0, 0, 0, 0.5), 0 1px 3px rgba(0, 0, 0, 0.4); }
  .dpm-popup-head, .dpm-popup-foot, .dpm-item-icon { color: #a3a3a3; }
  .dpm-item:hover, .dpm-item[data-highlighted="true"] { background: rgba(96, 165, 250, 0.18); }
}
`

  function installStyles() {
    try {
      const sheet = new CSSStyleSheet()
      sheet.replaceSync(CSS)
      shadow.adoptedStyleSheets = [sheet]
      return
    } catch {}
    const style = document.createElement('style')
    style.textContent = CSS
    shadow.appendChild(style)
  }
  installStyles()

  const KEY_SVG = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="8.2" cy="8.2" r="4.2" stroke="currentColor" stroke-width="1.8"/><path d="M11.2 11.2 20 20m-4.1-4.1 1.6-1.6M18.2 18.2l1.6-1.6" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/><circle cx="8.2" cy="8.2" r="1.1" fill="currentColor"/></svg>'
  const ITEM_SVG = '<svg viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="12" cy="8" r="3.5" stroke="currentColor" stroke-width="1.7"/><path d="M5.5 20c.5-4 2.9-6.1 6.5-6.1s6 2.1 6.5 6.1" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/></svg>'

  const stage = document.createElement('div')
  stage.className = 'dpm-stage'
  const keyButton = document.createElement('button')
  keyButton.type = 'button'
  keyButton.className = 'dpm-key'
  keyButton.tabIndex = -1
  keyButton.hidden = true
  keyButton.setAttribute('aria-haspopup', 'listbox')
  keyButton.setAttribute('aria-expanded', 'false')
  keyButton.innerHTML = KEY_SVG
  const popup = document.createElement('div')
  popup.className = 'dpm-popup'
  popup.hidden = true
  const popupHead = document.createElement('div')
  popupHead.className = 'dpm-popup-head'
  const popupList = document.createElement('div')
  popupList.className = 'dpm-popup-list'
  popupList.setAttribute('role', 'listbox')
  const popupFoot = document.createElement('div')
  popupFoot.className = 'dpm-popup-foot'
  popup.append(popupHead, popupList, popupFoot)
  stage.append(keyButton, popup)
  shadow.append(stage)
  document.documentElement.append(host)

  function refreshLabels() {
    popupHead.textContent = labels.title
    popupList.setAttribute('aria-label', labels.title)
    popupFoot.textContent = labels.manageHint
    keyButton.setAttribute('aria-label', labels.keyButton)
    keyButton.title = labels.keyButton
  }
  refreshLabels()

  function isVisibleInput(input) {
    if (!(input instanceof HTMLInputElement)) return false
    if (input.disabled || input.readOnly) return false
    if (!input.isConnected) return false
    const style = getComputedStyle(input)
    if (style.display === 'none' || style.visibility === 'hidden' || style.visibility === 'collapse'
      || (style.opacity !== '' && Number(style.opacity) === 0)) return false
    const rect = input.getBoundingClientRect()
    return rect.width > 0 && rect.height > 0
  }

  function autocompleteTokens(input) {
    const raw = input.getAttribute('autocomplete')
    return raw ? raw.toLowerCase().split(/\s+/).filter(Boolean) : []
  }

  function hintText(input) {
    return [
      input.getAttribute('name'),
      input.getAttribute('id'),
      input.getAttribute('placeholder'),
      input.getAttribute('aria-label'),
      input.getAttribute('title'),
    ].filter(Boolean).join(' ').toLowerCase()
  }

  const LOGIN_USER_HINT = /(?:user(?:name)?|email|e-mail|login|account|identifier|用户名|邮箱|账号|帐号)/i

  function passwordFields(scope) {
    if (!scope || typeof scope.querySelectorAll !== 'function') return []
    const result = []
    for (const input of scope.querySelectorAll('input')) {
      if (input.type === 'password' && isVisibleInput(input)) result.push(input)
    }
    return result
  }

  function nearestPasswordContainer(element) {
    let node = element
    for (let depth = 0; depth < 6 && node; depth += 1) {
      if (node.querySelectorAll) {
        const fields = passwordFields(node)
        if (fields.length > 0) return { container: node, fields }
      }
      node = node.parentElement
    }
    return null
  }

  function isTextLikeInput(input) {
    if (!(input instanceof HTMLInputElement) || !isVisibleInput(input)) return false
    if (input.type === 'search' || input.type === 'hidden' || input.type === 'checkbox' || input.type === 'radio') return false
    return ['text', 'email', 'tel', 'password'].includes(input.type)
  }

  function passwordContainerForInput(input) {
    const form = input.form || input.closest('form')
    if (form && passwordFields(form).length > 0) return form
    return nearestPasswordContainer(input)?.container ?? null
  }

  function findPasswordFieldNear(input) {
    const container = passwordContainerForInput(input)
    if (!container) return null
    return passwordFields(container)[0] ?? null
  }

  function isLikelyUsernameInput(input) {
    if (!isTextLikeInput(input) || input.type === 'password') return false
    const tokens = autocompleteTokens(input)
    if (tokens.includes('one-time-code')) return false
    if (tokens.includes('username') || tokens.includes('email')) return true
    const hint = hintText(input)
    if (!hint) return false
    if (!(LOGIN_USER_HINT.test(hint) || input.type === 'email')) return false
    return passwordContainerForInput(input) !== null
  }

  function classifyInput(input) {
    if (!(input instanceof HTMLInputElement) || !isVisibleInput(input)) return null
    if (input.type === 'password') return 'password'
    if (isLikelyUsernameInput(input)) return 'username'
    return null
  }

  function findUsernameField(passwordInput) {
    const scope = passwordInput.form || passwordInput.closest('form') || nearestPasswordContainer(passwordInput)?.container
      || (passwordInput.getRootNode && passwordInput.getRootNode().querySelectorAll ? passwordInput.getRootNode() : null)
    if (!scope) return null
    const all = Array.from(scope.querySelectorAll('input'))
    const passwordIndex = all.indexOf(passwordInput)
    const candidates = []
    for (let index = 0; index < all.length; index += 1) {
      const input = all[index]
      if (input === passwordInput || !isTextLikeInput(input) || input.type === 'password') continue
      if (autocompleteTokens(input).includes('one-time-code')) continue
      let score = 0
      const tokens = autocompleteTokens(input)
      if (tokens.includes('username')) score += 100
      if (tokens.includes('email')) score += 80
      if (input.type === 'email') score += 30
      if (LOGIN_USER_HINT.test(hintText(input))) score += 40
      if (passwordIndex !== -1 && index < passwordIndex) score += 10
      candidates.push({ input, score, index })
    }
    if (candidates.length === 0) return null
    const strong = candidates.filter(candidate => candidate.score >= 40)
    if (strong.length > 0) {
      strong.sort((a, b) => b.score - a.score || Math.abs(a.index - passwordIndex) - Math.abs(b.index - passwordIndex))
      return strong[0].input
    }
    const before = candidates.filter(candidate => passwordIndex === -1 || candidate.index < passwordIndex)
    if (before.length > 0) return before[before.length - 1].input
    return candidates.length === 1 ? candidates[0].input : null
  }

  function deepActiveElement() {
    let active = document.activeElement
    while (active && active.shadowRoot && active.shadowRoot.activeElement) active = active.shadowRoot.activeElement
    return active
  }

  function isFocused(input) {
    return deepActiveElement() === input
  }

  function findInputInPath(event) {
    for (const node of event.composedPath()) {
      if (node instanceof HTMLInputElement) return node
    }
    return event.target instanceof HTMLInputElement ? event.target : null
  }

  function fieldValue(field) {
    return field && typeof field.value === 'string' ? field.value : ''
  }

  function setFieldValue(field, value) {
    if (!field || !isVisibleInput(field)) return false
    if (fieldValue(field) === value) return false
    const prototype = field instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype
    const descriptor = Object.getOwnPropertyDescriptor(prototype, 'value')
    try {
      if (descriptor && typeof descriptor.set === 'function') descriptor.set.call(field, value)
      else field.value = value
    } catch {
      try { field.value = value } catch { return false }
    }
    try {
      field.dispatchEvent(new Event('input', { bubbles: true, composed: true }))
      field.dispatchEvent(new Event('change', { bubbles: true, composed: true }))
    } catch {}
    return true
  }

  function applyCredential(credential, sourceInput, sourceKind, overwrite) {
    if (!credential) return false
    const passwordInput = sourceKind === 'password'
      ? sourceInput
      : findPasswordFieldNear(sourceInput)
    const usernameInput = sourceKind === 'username'
      ? sourceInput
      : (findUsernameField(sourceInput) || null)
    let changed = false
    if (usernameInput && credential.username.length > 0) {
      if (overwrite || fieldValue(usernameInput) === '') {
        if (setFieldValue(usernameInput, credential.username)) changed = true
      }
    }
    if (passwordInput) {
      if (overwrite || fieldValue(passwordInput) === '') {
        if (setFieldValue(passwordInput, credential.password)) changed = true
      }
    }
    return changed
  }

  function autoFillStillValid(selection) {
    if (selection.kind === 'username') return fieldValue(selection.input) === ''
    if (!selection.input || !selection.input.isConnected || fieldValue(selection.input) !== '') return false
    const usernameInput = findUsernameField(selection.input)
    const typed = usernameInput ? fieldValue(usernameInput).trim() : ''
    return typed === '' || typed === selection.username
  }

  function maybeAutoFill(input) {
    if (disposed || !settings.autoFillSingle || matches.length !== 1 || inflightSelection !== null) return
    if (queuedSelection !== null) return
    if (!isFocused(input)) return
    const kind = classifyInput(input)
    if (!kind) return
    const username = matches[0].username
    if (kind === 'username') {
      if (fieldValue(input) !== '') return
      if (username.length === 0) return
      requestSelection(input, kind, username, 'autofill', false)
      return
    }
    const usernameInput = findUsernameField(input)
    const typedUsername = usernameInput ? fieldValue(usernameInput).trim() : ''
    if (typedUsername !== '' && typedUsername !== username) return
    requestSelection(input, kind, username, 'autofill', false)
  }

  function positionKey() {
    if (!activeInput || matches.length === 0) {
      keyButton.hidden = true
      return
    }
    if (!activeInput.isConnected || !isVisibleInput(activeInput) || !isFocused(activeInput)) {
      clearActive()
      return
    }
    const rect = activeInput.getBoundingClientRect()
    const visible = rect.bottom > 0 && rect.top < window.innerHeight && rect.right > 0 && rect.left < window.innerWidth
    if (!visible) {
      keyButton.hidden = true
      return
    }
    const size = 24
    let left = rect.right - 30 - size
    left = Math.max(rect.left + 4, Math.min(left, rect.right - size - 4))
    const top = rect.top + (rect.height - size) / 2
    keyButton.hidden = false
    keyButton.style.left = `${Math.round(left)}px`
    keyButton.style.top = `${Math.round(top)}px`
  }

  function positionPopup() {
    if (!popupOpen || !activeInput) return
    const rect = activeInput.getBoundingClientRect()
    const width = popup.offsetWidth || 300
    const height = popup.offsetHeight || 0
    const left = Math.min(Math.max(8, rect.left), Math.max(8, window.innerWidth - width - 8))
    let top = rect.bottom + 6
    if (top + height > window.innerHeight - 8 && rect.top - height - 6 >= 8) top = rect.top - height - 6
    top = Math.max(8, Math.min(top, Math.max(8, window.innerHeight - height - 8)))
    popup.style.left = `${Math.round(left)}px`
    popup.style.top = `${Math.round(top)}px`
  }

  function highlightOption(index) {
    if (matches.length === 0) {
      highlighted = 0
      return
    }
    highlighted = ((index % matches.length) + matches.length) % matches.length
    const items = popupList.children
    for (let i = 0; i < items.length; i += 1) {
      if (i === highlighted) items[i].setAttribute('data-highlighted', 'true')
      else items[i].removeAttribute('data-highlighted')
    }
    const current = items[highlighted]
    if (current && typeof current.scrollIntoView === 'function') {
      try { current.scrollIntoView({ block: 'nearest' }) } catch {}
    }
  }

  function renderPopup() {
    popupList.textContent = ''
    matches.forEach((match, index) => {
      const item = document.createElement('button')
      item.type = 'button'
      item.className = 'dpm-item'
      item.tabIndex = -1
      item.setAttribute('role', 'option')
      item.setAttribute('aria-selected', index === highlighted ? 'true' : 'false')
      const icon = document.createElement('span')
      icon.className = 'dpm-item-icon'
      icon.innerHTML = ITEM_SVG
      const user = document.createElement('span')
      user.className = 'dpm-item-user'
      user.textContent = match.username.length > 0 ? match.username : labels.noUsername
      item.append(icon, user)
      item.addEventListener('click', (event) => {
        if (!event.isTrusted || disposed) return
        event.preventDefault()
        event.stopPropagation()
        chooseMatch(index)
      })
      item.addEventListener('mouseenter', () => { highlightOption(index) })
      item.addEventListener('mousedown', (event) => { event.preventDefault() })
      popupList.append(item)
    })
    highlightOption(highlighted)
  }

  function openPopup(index) {
    if (disposed || !activeInput || matches.length === 0) return
    highlighted = index
    renderPopup()
    popupOpen = true
    popup.hidden = false
    keyButton.setAttribute('aria-expanded', 'true')
    positionPopup()
  }

  function closePopup() {
    if (!popupOpen) return
    popupOpen = false
    popup.hidden = true
    popupList.textContent = ''
    highlighted = 0
    keyButton.setAttribute('aria-expanded', 'false')
  }

  function chooseMatch(index) {
    if (!activeInput || inflightSelection !== null) return
    const match = matches[index]
    if (!match) return
    if (!requestSelection(activeInput, activeKind, match.username, 'manual', true)) return
    closePopup()
  }

  function stopPositionTimer() {
    if (positionTimer !== null) {
      clearInterval(positionTimer)
      positionTimer = null
    }
  }

  function setActive(input, kind) {
    activeInput = input
    activeKind = kind
    if (positionTimer === null) {
      positionTimer = setInterval(() => {
        if (disposed) return
        if (activeInput) {
          positionKey()
          if (popupOpen) positionPopup()
        }
      }, 400)
    }
  }

  function clearActive() {
    activeInput = null
    activeKind = null
    closePopup()
    keyButton.hidden = true
    stopPositionTimer()
  }

  function refreshActiveUI() {
    if (!activeInput) return
    if (matches.length === 0) {
      closePopup()
      keyButton.hidden = true
      return
    }
    positionKey()
    if (popupOpen) {
      renderPopup()
      positionPopup()
    }
  }

  function handleFocusIn(event) {
    if (disposed || !event.isTrusted || event.composedPath().includes(host)) return
    const input = findInputInPath(event)
    const kind = input ? classifyInput(input) : null
    if (!input || !kind) {
      clearActive()
      return
    }
    closePopup()
    setActive(input, kind)
    refreshActiveUI()
  }

  function handleFocusOut() {
    if (disposed || !activeInput) return
    setTimeout(() => {
      if (disposed || !activeInput) return
      if (isFocused(activeInput)) return
      if (shadow.activeElement) return
      clearActive()
    }, 0)
  }

  function handlePointerDown(event) {
    if (disposed || !event.isTrusted) return
    if (event.composedPath().includes(host)) return
    const input = findInputInPath(event)
    if (input && classifyInput(input)) {
      closePopup()
      gestureInput = input
      setTimeout(() => {
        if (disposed || gestureInput !== input) return
        gestureInput = null
        if (isFocused(input)) maybeAutoFill(input)
      }, 0)
    } else {
      setTimeout(() => {
        if (disposed || !activeInput) return
        if (!isFocused(activeInput)) clearActive()
      }, 0)
    }
  }

  function handleKeyDown(event) {
    if (disposed || !event.isTrusted) return
    if (event.composedPath().includes(host)) return
    if (event.isComposing) return
    if (!activeInput) return
    if (!event.composedPath().includes(activeInput)) return
    if (event.key === 'ArrowDown') {
      if (matches.length === 0) return
      event.preventDefault()
      event.stopImmediatePropagation()
      if (!popupOpen) openPopup(0)
      else highlightOption(highlighted + 1)
      return
    }
    if (!popupOpen) return
    if (event.key === 'ArrowUp') {
      event.preventDefault()
      event.stopImmediatePropagation()
      highlightOption(highlighted - 1)
    } else if (event.key === 'Enter') {
      event.preventDefault()
      event.stopImmediatePropagation()
      chooseMatch(highlighted)
    } else if (event.key === 'Escape') {
      event.preventDefault()
      event.stopImmediatePropagation()
      closePopup()
    }
  }

  function handleViewportChange() {
    if (disposed || !activeInput) return
    positionKey()
    if (popupOpen) positionPopup()
  }

  function extractCredentialFrom(scope, passwordInput) {
    let target = passwordInput
    if (!target) {
      const fields = scope && typeof scope.querySelectorAll === 'function' ? passwordFields(scope) : []
      if (fields.length === 0) return null
      target = fields.find(field => field.value !== '') || null
    }
    if (!target || target.value === '') return null
    const usernameInput = findUsernameField(target)
    return {
      origin: window.location.origin,
      username: usernameInput ? usernameInput.value : '',
      password: target.value,
    }
  }

  function activationControl(event) {
    const path = event.composedPath()
    for (const node of path) {
      if (!(node instanceof Element)) continue
      if (node.matches('button, input[type="submit"], input[type="image"], input[type="button"], [role="button"], a')) return node
      if (node === document.documentElement) break
    }
    return null
  }

  function looksLikeLoginControl(control) {
    if (!control) return false
    const tag = control.tagName
    if (tag === 'INPUT') {
      const type = control.type.toLowerCase()
      if (type === 'submit' || type === 'image') return true
      const text = `${control.value || ''} ${control.getAttribute('aria-label') || ''}`
      return /(log\s*in|sign\s*in|signin|login|continue|next|submit|登录|登陆|继续|下一步|提交|确定)/i.test(text)
    }
    if (tag === 'BUTTON' && control.type === 'submit') return true
    const text = `${control.getAttribute('aria-label') || ''} ${control.textContent || ''}`
    return /(log\s*in|sign\s*in|signin|login|continue|next|submit|登录|登陆|继续|下一步|提交|确定)/i.test(text)
  }

  function clearWaiter(kind) {
    if (kind === 'selection') {
      if (selectionWaiter !== null) {
        clearTimeout(selectionWaiter.timer)
        const waiter = selectionWaiter
        selectionWaiter = null
        waiter.resolve(null)
      }
      return
    }
    if (captureWaiter !== null) {
      clearTimeout(captureWaiter.timer)
      const waiter = captureWaiter
      captureWaiter = null
      waiter.resolve(null)
    }
  }

  function signedSelection(challenge, selection) {
    return {
      type: 'selection',
      challenge,
      origin: selection.origin,
      username: selection.username,
      nonce: selection.nonce,
      reason: selection.reason,
      signature: signFields(['selection', challenge, selection.origin, selection.username, selection.nonce, selection.reason]),
    }
  }

  function signedCapture(challenge, capture) {
    return {
      type: 'capture',
      challenge,
      origin: capture.origin,
      username: capture.username,
      password: capture.password,
      signature: signFields(['capture', challenge, capture.origin, capture.username, capture.password]),
    }
  }

  function deliverSelection(selection) {
    if (selectionWaiter !== null) {
      const waiter = selectionWaiter
      selectionWaiter = null
      clearTimeout(waiter.timer)
      waiter.resolve(signedSelection(waiter.challenge, selection))
    } else if (queuedSelection === null) {
      queuedSelection = selection
    }
  }

  function deliverCapture(capture) {
    if (captureWaiter === null) return
    const waiter = captureWaiter
    captureWaiter = null
    clearTimeout(waiter.timer)
    waiter.resolve(signedCapture(waiter.challenge, capture))
  }

  function waitSelection(args) {
    if (disposed) return Promise.resolve(null)
    const challenge = args && typeof args.challenge === 'string' ? args.challenge : ''
    if (challenge.length < 8 || challenge.length > 256) return Promise.resolve(null)
    const timeoutMs = args && Number.isFinite(Number(args.timeoutMs))
      ? Math.max(1000, Math.min(30 * 60 * 1000, Number(args.timeoutMs)))
      : 5 * 60 * 1000
    clearWaiter('selection')
    return new Promise((resolve) => {
      if (queuedSelection !== null) {
        const queued = queuedSelection
        queuedSelection = null
        resolve(signedSelection(challenge, queued))
        return
      }
      const timer = setTimeout(() => {
        if (selectionWaiter && selectionWaiter.timer === timer) {
          selectionWaiter = null
          resolve(null)
        }
      }, timeoutMs)
      selectionWaiter = { challenge, resolve, timer }
    })
  }

  function waitCapture(args) {
    if (disposed) return Promise.resolve(null)
    const challenge = args && typeof args.challenge === 'string' ? args.challenge : ''
    if (challenge.length < 8 || challenge.length > 256) return Promise.resolve(null)
    const timeoutMs = args && Number.isFinite(Number(args.timeoutMs))
      ? Math.max(1000, Math.min(30 * 60 * 1000, Number(args.timeoutMs)))
      : 5 * 60 * 1000
    clearWaiter('capture')
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (captureWaiter && captureWaiter.timer === timer) {
          captureWaiter = null
          resolve(null)
        }
      }, timeoutMs)
      captureWaiter = { challenge, resolve, timer }
    })
  }

  function clearInflight(nonce) {
    if (inflightSelection === null) return
    if (nonce !== undefined && inflightSelection.nonce !== nonce) return
    clearTimeout(inflightSelection.timer)
    inflightSelection = null
  }

  function newNonce() {
    selectionCounter += 1
    let random = ''
    try {
      if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
        const bytes = new Uint8Array(8)
        crypto.getRandomValues(bytes)
        for (const byte of bytes) random += byte.toString(16).padStart(2, '0')
      }
    } catch {}
    return `${Date.now().toString(36)}-${selectionCounter}-${random || Math.random().toString(36).slice(2)}`
  }

  function requestSelection(input, kind, username, reason, overwrite) {
    if (disposed || inflightSelection !== null || queuedSelection !== null) return false
    if (!matches.some(match => match.username === username)) return false
    if (!input || !input.isConnected) return false
    const nonce = newNonce()
    const timer = setTimeout(() => { clearInflight(nonce) }, 8000)
    inflightSelection = { nonce, username, input, kind, reason, overwrite, timer }
    deliverSelection({ origin: ORIGIN, username, nonce, reason })
    return true
  }

  function applySelection(args) {
    if (disposed) return { ok: false, error: 'disposed' }
    const inflight = inflightSelection
    if (inflight === null) return { ok: false, error: 'missing-selection' }
    if (!args || args.nonce !== inflight.nonce || args.username !== inflight.username
      || typeof args.password !== 'string' || args.password.length === 0) {
      return { ok: false, error: 'invalid-selection' }
    }
    if (window.location.origin !== ORIGIN) {
      clearInflight(inflight.nonce)
      return { ok: false, error: 'origin-mismatch' }
    }
    if (!inflight.input || !inflight.input.isConnected || !isVisibleInput(inflight.input)) {
      clearInflight(inflight.nonce)
      return { ok: false, error: 'target-missing' }
    }
    if (inflight.reason === 'autofill') {
      if (!isFocused(inflight.input) || !autoFillStillValid(inflight)) {
        clearInflight(inflight.nonce)
        return { ok: false, error: 'target-changed' }
      }
    }
    const credential = { username: inflight.username, password: args.password }
    applyCredential(credential, inflight.input, inflight.kind, inflight.overwrite)
    clearInflight(inflight.nonce)
    refreshActiveUI()
    return { ok: true }
  }

  function cancelSelection(args) {
    if (inflightSelection !== null && args && args.nonce === inflightSelection.nonce) clearInflight(args.nonce)
    return { ok: true }
  }

  function handleUpdate(args) {
    if (!args || typeof args !== 'object' || args.origin !== ORIGIN) return { ok: false, error: 'origin-mismatch' }
    const incomingSequence = Number(args.sequence)
    if (Number.isFinite(incomingSequence)) {
      if (incomingSequence < payloadSequence) return { ok: false, error: 'stale' }
      payloadSequence = incomingSequence
    }
    if (Array.isArray(args.matches)) matches = normalizeMatches(args.matches)
    if (args.settings && typeof args.settings === 'object') {
      settings.autoFillSingle = !(args.settings.autoFillSingle === false)
    }
    if (args.labels && typeof args.labels === 'object') {
      labels = normalizeLabels(args.labels)
      refreshLabels()
    }
    if (matches.length === 0) {
      closePopup()
      keyButton.hidden = true
    } else {
      refreshActiveUI()
    }
    return { ok: true }
  }

  // Capture is driven only by a trusted click on a login control or a trusted
  // Enter keystroke inside a form. The submit event is deliberately not used:
  // form.requestSubmit() can fire it from page script without a user action.
  function onClickCapture(event) {
    if (!event.isTrusted || event.composedPath().includes(host)) return
    const control = activationControl(event)
    if (!looksLikeLoginControl(control)) return
    if (control && typeof control.closest === 'function') {
      const form = control.closest('form')
      if (form) {
        const credential = extractCredentialFrom(form)
        if (credential) {
          deliverCapture(credential)
          return
        }
      }
    }
    const near = control ? nearestPasswordContainer(control) : null
    const credential = extractCredentialFrom(near ? near.container : control)
    if (credential) deliverCapture(credential)
  }

  function onKeyDownCapture(event) {
    if (!event.isTrusted || event.isComposing) return
    if (event.key !== 'Enter') return
    if (event.composedPath().includes(host)) return
    const input = findInputInPath(event)
    if (!input) return
    const scope = input.form || input.closest('form') || nearestPasswordContainer(input)?.container || null
    if (!scope) return
    setTimeout(() => {
      if (disposed) return
      const credential = extractCredentialFrom(scope, null)
      if (credential) deliverCapture(credential)
    }, 0)
  }

  keyButton.addEventListener('mousedown', (event) => { event.preventDefault(); event.stopPropagation() })
  keyButton.addEventListener('pointerdown', (event) => { event.stopPropagation() })
  keyButton.addEventListener('click', (event) => {
    if (!event.isTrusted || disposed) return
    event.preventDefault()
    event.stopPropagation()
    if (popupOpen) closePopup()
    else openPopup(highlighted)
  })
  popup.addEventListener('mousedown', (event) => { event.preventDefault(); event.stopPropagation() })
  popup.addEventListener('pointerdown', (event) => { event.stopPropagation() })

  listen(document, 'focusin', handleFocusIn, true)
  listen(document, 'focusout', handleFocusOut, true)
  listen(document, 'pointerdown', handlePointerDown, { capture: true, passive: true })
  listen(document, 'keydown', handleKeyDown, true)
  listen(document, 'click', onClickCapture, { capture: true })
  listen(document, 'keydown', onKeyDownCapture, { capture: true })
  listen(document, 'scroll', handleViewportChange, { capture: true, passive: true })
  listen(window, 'resize', handleViewportChange, { passive: true })

  function api(method, args) {
    if (method === 'dispose') {
      dispose()
      return true
    }
    if (disposed) return undefined
    if (method === 'update') return handleUpdate(args)
    if (method === 'waitSelection') return waitSelection(args)
    if (method === 'waitCapture') return waitCapture(args)
    if (method === 'applySelection') return applySelection(args)
    if (method === 'cancelSelection') return cancelSelection(args)
    return undefined
  }

  function dispose() {
    if (disposed) return
    disposed = true
    abort.abort()
    clearWaiter('selection')
    clearWaiter('capture')
    clearInflight()
    queuedSelection = null
    stopPositionTimer()
    closePopup()
    for (const [target, type, listener, options] of addedListeners) {
      try { target.removeEventListener(type, listener, options) } catch {}
    }
    addedListeners.length = 0
    try { host.remove() } catch {}
    if (window[NAME] === api) {
      try { delete window[NAME] } catch { window[NAME] = undefined }
    }
  }

  try {
    window[NAME] = api
  } catch {
    dispose()
    return 'install-failed'
  }
  if (window[NAME] !== api) {
    dispose()
    return 'install-failed'
  }

  return 'installed'
})
