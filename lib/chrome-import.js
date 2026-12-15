/**
 * Chrome password CSV import.
 *
 * Chrome exports an authenticated CSV from its password manager. The format is
 * normally `name,url,username,password,note` (newer builds may add date
 * columns). Column order is not assumed: headers are matched by name and
 * unknown columns are ignored. Only HTTP(S) origins are imported because those
 * are the only pages this plugin can fill.
 */
import { MAX_ORIGIN_LENGTH, normalizeOrigin, SiteInputError } from './sites.js'
import { MAX_PASSWORD, MAX_USERNAME, VaultError, VaultInputError } from './vault.js'

/** Largest CSV text accepted by the Host (UTF-8 bytes). */
export const MAX_CHROME_CSV_BYTES = 8 * 1024 * 1024
/** Maximum data rows in one import. */
export const MAX_IMPORT_ROWS = 20000

const HEADER_ALIASES = {
  url: new Set(['url', 'origin_url', 'origin', 'site', 'website', 'login_uri', '网址', '网站']),
  username: new Set(['username', 'user', 'user name', 'login', 'login_username', '用户名', '账号', '帐号']),
  password: new Set(['password', 'pass', 'login_password', '密码']),
}

function formatError(message) {
  return new VaultInputError(message, 'import-format')
}

function normalizeHeader(value) {
  return value.replace(/^\uFEFF/, '').trim().toLowerCase().replace(/\s+/g, ' ')
}

function isBlankRow(row) {
  return row.every(cell => cell.trim() === '')
}

/**
 * Parse RFC-4180-style CSV including quoted fields and embedded newlines.
 * Chrome's exporter writes UTF-8, usually with CRLF line endings.
 *
 * @param {string} text - CSV content.
 * @param {number} maxRows - maximum physical rows.
 * @returns {string[][]} rows of cells.
 */
function parseCsvRows(text, maxRows) {
  const rows = []
  let row = []
  let field = ''
  let quoted = false
  let index = text.charCodeAt(0) === 0xfeff ? 1 : 0

  for (; index < text.length; index += 1) {
    const character = text[index]
    if (quoted) {
      if (character === '"') {
        if (text[index + 1] === '"') {
          field += '"'
          index += 1
        } else {
          quoted = false
        }
      } else {
        field += character
      }
      continue
    }
    if (character === '"' && field === '') {
      quoted = true
      continue
    }
    if (character === ',') {
      row.push(field)
      field = ''
      continue
    }
    if (character === '\r' || character === '\n') {
      if (character === '\r' && text[index + 1] === '\n') index += 1
      row.push(field)
      if (!isBlankRow(row)) {
        rows.push(row)
        if (rows.length > maxRows) {
          throw new VaultInputError(`The CSV contains too many rows (limit: ${MAX_IMPORT_ROWS}).`, 'import-too-many-rows')
        }
      }
      row = []
      field = ''
      continue
    }
    field += character
  }
  if (quoted) throw formatError('The CSV has an unterminated quoted field.')
  if (row.length > 0 || field !== '') {
    row.push(field)
    if (!isBlankRow(row)) {
      rows.push(row)
      if (rows.length > maxRows) {
        throw new VaultInputError(`The CSV contains too many rows (limit: ${MAX_IMPORT_ROWS}).`, 'import-too-many-rows')
      }
    }
  }
  return rows
}

function findColumn(header, aliases) {
  for (let index = 0; index < header.length; index += 1) {
    if (aliases.has(normalizeHeader(header[index]))) return index
  }
  return -1
}

function cell(row, index) {
  return index >= 0 && index < row.length ? row[index] : ''
}

/**
 * Validate one candidate row. Returns undefined for an unsupported or invalid
 * row (the caller counts it) and a normalized credential otherwise.
 */
function normalizeImportedRow(url, usernameValue, passwordValue, onlyUsernames) {
  if (typeof url !== 'string' || typeof usernameValue !== 'string' || typeof passwordValue !== 'string') return undefined
  let origin
  try {
    origin = normalizeOrigin(url)
  } catch (error) {
    if (error instanceof SiteInputError) return undefined
    throw error
  }
  if (origin.length > MAX_ORIGIN_LENGTH) return undefined
  const username = usernameValue.trim()
  if (username.length > MAX_USERNAME) return undefined
  const password = onlyUsernames ? '' : passwordValue
  if (password.length > MAX_PASSWORD) return undefined
  if (username.length === 0 && (onlyUsernames || password.length === 0)) return undefined
  return { origin, username, password }
}

function createResult() {
  return { entries: [], totalRows: 0, invalidRows: 0, duplicateRows: 0 }
}

function mergeRow(result, map, entry) {
  const key = JSON.stringify([entry.origin, entry.username])
  const existing = map.get(key)
  if (existing !== undefined) {
    result.duplicateRows += 1
    // If a user has several Chrome rows for the same origin and username,
    // keep the last non-empty password. Never let an empty row erase one.
    if (entry.password !== '') existing.password = entry.password
    return
  }
  map.set(key, entry)
  result.entries.push(entry)
}

/**
 * Parse a Chrome (or Chrome-compatible) password CSV.
 *
 * @param {string} text - CSV file content.
 * @param {{onlyUsernames?: boolean}} [options] - discard password values.
 * @returns {{entries: Array<{origin: string, username: string, password: string}>,
 *   totalRows: number, invalidRows: number, duplicateRows: number}} normalized entries.
 */
export function parseChromeCsv(text, options = {}) {
  if (typeof text !== 'string') throw formatError('The CSV content must be text.')
  if (Buffer.byteLength(text, 'utf8') > MAX_CHROME_CSV_BYTES) {
    throw new VaultError('The CSV file is too large (limit: 8 MB).', { status: 413, code: 'import-too-large' })
  }
  const rawRows = parseCsvRows(text, MAX_IMPORT_ROWS + 2)
  const rows = rawRows.filter(row => !isBlankRow(row))
  if (rows.length === 0) throw formatError('The CSV file is empty.')
  const header = rows[0]
  const urlColumn = findColumn(header, HEADER_ALIASES.url)
  const usernameColumn = findColumn(header, HEADER_ALIASES.username)
  const passwordColumn = findColumn(header, HEADER_ALIASES.password)
  if (urlColumn < 0 || usernameColumn < 0) {
    throw formatError('The CSV header must include url and username columns.')
  }
  const onlyUsernames = options.onlyUsernames === true
  const result = createResult()
  const map = new Map()
  const dataRows = rows.slice(1)
  if (dataRows.length > MAX_IMPORT_ROWS) {
    throw new VaultInputError(`The CSV contains too many rows (limit: ${MAX_IMPORT_ROWS}).`, 'import-too-many-rows')
  }
  for (const row of dataRows) {
    result.totalRows += 1
    const entry = normalizeImportedRow(
      cell(row, urlColumn),
      cell(row, usernameColumn),
      passwordColumn < 0 ? '' : cell(row, passwordColumn),
      onlyUsernames,
    )
    if (entry === undefined) {
      result.invalidRows += 1
      continue
    }
    mergeRow(result, map, entry)
  }
  return result
}

/**
 * Parse the manual fallback. Each non-empty line is `website username`, with
 * the username starting after the first space or tab. These entries never
 * include a password.
 *
 * @param {string} text - pasted lines.
 * @returns {{entries: Array<{origin: string, username: string, password: string}>,
 *   totalRows: number, invalidRows: number, duplicateRows: number}} normalized entries.
 */
export function parseUsernameLines(text) {
  if (typeof text !== 'string') throw formatError('The username list must be text.')
  if (Buffer.byteLength(text, 'utf8') > MAX_CHROME_CSV_BYTES) {
    throw new VaultError('The username list is too large (limit: 8 MB).', { status: 413, code: 'import-too-large' })
  }
  const lines = text.split(/\r?\n/)
  const result = createResult()
  const map = new Map()
  let seen = 0
  for (const rawLine of lines) {
    const line = rawLine.trim()
    if (line === '') continue
    seen += 1
    if (seen > MAX_IMPORT_ROWS) {
      throw new VaultInputError(`The list contains too many rows (limit: ${MAX_IMPORT_ROWS}).`, 'import-too-many-rows')
    }
    result.totalRows += 1
    const match = line.match(/^(\S+)[\t ]+(.+)$/)
    if (match === null) {
      result.invalidRows += 1
      continue
    }
    const entry = normalizeImportedRow(match[1], match[2], '', true)
    if (entry === undefined) {
      result.invalidRows += 1
      continue
    }
    mergeRow(result, map, entry)
  }
  return result
}
