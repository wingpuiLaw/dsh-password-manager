/**
 * Encrypted local vault for saved website logins.
 *
 * The vault holds one AES-256-GCM encrypted JSON document. Its 32-byte key is
 * stored separately in the DSH credential store under the record key
 * `dsh-password-manager/master-key`, so copying the vault folder alone does not
 * reveal any password. Reads authenticate before parsing; writes are serialized
 * and atomically replace the file. No previous-generation copy is retained.
 *
 * No module here registers routes or UI. The Host entry point owns policy; this
 * file is deliberately testable with an in-memory credentials double.
 */
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import { access, mkdir, open, readFile, rename, rm, stat } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'
import { MAX_ORIGIN_LENGTH, SiteInputError, isHttpOrigin, normalizeOrigin } from './sites.js'

/** File name inside the configured vault folder. */
export const VAULT_FILE = 'vault.json'
/** Marker identifying this plugin's vault documents. */
export const VAULT_FORMAT = 'dsh-password-manager'
/** Current vault document version. */
export const VAULT_VERSION = 1
/** Credential record that owns the vault encryption key. */
export const CREDENTIAL_KEY = 'dsh-password-manager/master-key'

const AAD = Buffer.from('dsh-password-manager:vault:v1', 'utf8')
export const MAX_USERNAME = 512
export const MAX_PASSWORD = 8192
const MAX_ID = 128
const MAX_VAULT_BYTES = 8 * 1024 * 1024

/** Base error carrying an HTTP-friendly status and stable client-facing code. */
export class VaultError extends Error {
  /**
   * @param {string} message - diagnostic for logs; clients map known codes.
   * @param {{status?: number, code?: string}} [options] - HTTP status and code.
   */
  constructor(message, options = {}) {
    super(message)
    this.name = this.constructor.name
    this.status = Number.isInteger(options.status) ? options.status : 500
    this.code = typeof options.code === 'string' ? options.code : 'vault-error'
  }
}

/** A request field the user can correct. */
export class VaultInputError extends VaultError {
  /**
   * @param {string} message - what the user must change.
   * @param {string} [code] - stable code.
   */
  constructor(message, code = 'invalid-input') {
    super(message, { status: 400, code })
  }
}

/** A requested saved login does not exist. */
export class VaultNotFoundError extends VaultError {
  /** @param {string} message - diagnostic. */
  constructor(message = 'That saved login no longer exists.') {
    super(message, { status: 404, code: 'not-found' })
  }
}

/** The request conflicts with vault state, such as a duplicate or occupied folder. */
export class VaultConflictError extends VaultError {
  /**
   * @param {string} message - diagnostic.
   * @param {string} [code] - stable code.
   */
  constructor(message, code = 'conflict') {
    super(message, { status: 409, code })
  }
}

/** Default folder: `<DSH_HOME>/password-manager` or `~/.dsh/password-manager`. */
export function defaultVaultDirectory(env = process.env) {
  const home = typeof env.DSH_HOME === 'string' && env.DSH_HOME.trim() !== ''
    ? env.DSH_HOME.trim()
    : join(homedir(), '.dsh')
  return resolve(home, 'password-manager')
}

/**
 * Validate and resolve a user-supplied vault folder.
 *
 * An empty value selects the default folder. Surrounding quotes and a leading
 * `~/` are accepted because those are common ways users paste Windows and macOS
 * paths. The value must otherwise be absolute.
 *
 * @param {unknown} input - configured or typed folder.
 * @param {string} [fallback] - absolute default folder.
 * @returns {string} absolute folder path.
 * @throws {VaultInputError} for a relative, empty-path, or malformed value.
 */
export function resolveVaultDirectory(input, fallback = defaultVaultDirectory()) {
  if (input === undefined || input === null) return resolve(fallback)
  if (typeof input !== 'string') {
    throw new VaultInputError('Enter a folder path, or leave it empty for the default folder.', 'invalid-path')
  }
  let value = input.trim()
  if (value === '') return resolve(fallback)
  if (value.length > 4096 || value.includes('\0')) {
    throw new VaultInputError('Enter a valid folder path.', 'invalid-path')
  }
  if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
    value = value.slice(1, -1).trim()
  }
  if (value === '~') value = homedir()
  else if (value.startsWith('~/') || value.startsWith('~\\')) value = join(homedir(), value.slice(2))
  if (!isAbsolute(value)) {
    throw new VaultInputError('Enter an absolute folder path, or a path starting with ~/.', 'invalid-path')
  }
  return resolve(value)
}

/** Case-insensitive path comparison on Windows; exact elsewhere. */
export function sameDirectory(a, b) {
  const left = resolve(a)
  const right = resolve(b)
  return process.platform === 'win32'
    ? left.toLowerCase() === right.toLowerCase()
    : left === right
}

async function fileExists(path) {
  try {
    await access(path)
    return true
  } catch (error) {
    if (error && typeof error === 'object' && error.code === 'ENOENT') return false
    throw new VaultError(`Could not check the password vault file (${error?.code ?? 'error'}).`, {
      status: 500,
      code: 'vault-io',
    })
  }
}

function parseStoredEntry(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new VaultError('The password vault contains an invalid entry.', { code: 'vault-unreadable' })
  }
  const { id, origin, username, password, createdAt, updatedAt } = value
  if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID
    || !isHttpOrigin(origin)
    || typeof username !== 'string' || username.length > MAX_USERNAME
    || typeof password !== 'string' || password.length > MAX_PASSWORD
    || typeof createdAt !== 'string' || typeof updatedAt !== 'string') {
    throw new VaultError('The password vault contains an invalid entry.', { code: 'vault-unreadable' })
  }
  return { id, origin, username, password, createdAt, updatedAt }
}

function publicEntry(entry) {
  return {
    id: entry.id,
    origin: entry.origin,
    username: entry.username,
    hasPassword: entry.password.length > 0,
    createdAt: entry.createdAt,
    updatedAt: entry.updatedAt,
  }
}

function parseKeyRecord(record) {
  if (record === null || record === undefined) return undefined
  if (record.kind !== 'grant' || record.payload === null || typeof record.payload !== 'object' || Array.isArray(record.payload)) {
    throw new VaultError('The vault encryption key stored by DSH is invalid.', { status: 500, code: 'key-invalid' })
  }
  const payload = record.payload
  if (payload.version !== 1 || payload.algorithm !== 'aes-256-gcm' || typeof payload.key !== 'string') {
    throw new VaultError('The vault encryption key stored by DSH is invalid.', { status: 500, code: 'key-invalid' })
  }
  const key = Buffer.from(payload.key, 'base64')
  if (key.length !== 32) {
    throw new VaultError('The vault encryption key stored by DSH is invalid.', { status: 500, code: 'key-invalid' })
  }
  return key
}

function validateCredentialInput(input) {
  if (input === null || typeof input !== 'object' || Array.isArray(input)) {
    throw new VaultInputError('The login details are incomplete.', 'invalid-input')
  }
  let origin
  try {
    origin = normalizeOrigin(input.origin)
  } catch (error) {
    if (error instanceof SiteInputError) throw new VaultInputError(error.message, error.code)
    throw error
  }
  if (origin.length > MAX_ORIGIN_LENGTH) {
    throw new VaultInputError('The website origin is too long.', 'invalid-origin')
  }
  if (input.username !== undefined && input.username !== null && typeof input.username !== 'string') {
    throw new VaultInputError('Username must be text.', 'invalid-input')
  }
  const username = typeof input.username === 'string' ? input.username.trim() : ''
  if (username.length > MAX_USERNAME) {
    throw new VaultInputError('The username is too long.', 'invalid-input')
  }
  if (input.password !== undefined && input.password !== null && typeof input.password !== 'string') {
    throw new VaultInputError('Password must be text.', 'invalid-input')
  }
  const password = typeof input.password === 'string' && input.password.length > 0 ? input.password : undefined
  if (password !== undefined && password.length > MAX_PASSWORD) {
    throw new VaultInputError('The password is too long.', 'invalid-input')
  }
  let id
  if (input.id !== undefined && input.id !== null && input.id !== '') {
    if (typeof input.id !== 'string' || input.id.length > MAX_ID) {
      throw new VaultInputError('The saved login identifier is invalid.', 'invalid-input')
    }
    id = input.id
  }
  return { id, origin, username, password }
}

/** Serialized vault operations over one configured folder. */
export class VaultStore {
  /**
   * @param {{directory: string, credentials: {readRecord: Function, modifyRecord: Function},
   *   keyName?: string, now?: () => Date}} options - folder, credential store, and clock.
   */
  constructor({ directory, credentials, keyName = CREDENTIAL_KEY, now = () => new Date() }) {
    if (!credentials || typeof credentials.readRecord !== 'function' || typeof credentials.modifyRecord !== 'function') {
      throw new VaultError('The DSH credential store is unavailable.', { status: 503, code: 'credentials-unavailable' })
    }
    this.directory = resolve(directory)
    this.filePath = join(this.directory, VAULT_FILE)
    this.credentials = credentials
    this.keyName = keyName
    this.now = now
    this.sequence = Promise.resolve()
    this.revision = 0
  }

  /** Current folder. */
  get folder() {
    return this.directory
  }

  /** Whether a vault document currently exists in the configured folder. */
  async exists() {
    return fileExists(this.filePath)
  }

  /** Serialize an operation with other vault reads and writes. */
  runExclusive(task) {
    const result = this.sequence.then(task, task)
    this.sequence = result.then(() => undefined, () => undefined)
    return result
  }

  /**
   * Ensure the encryption key exists when a write needs it.
   *
   * A missing key is never replaced while a vault document exists: writing a
   * fresh key would permanently lose the old passwords, so that case surfaces
   * a clear error instead.
   *
   * @param {boolean} createIfMissing - create a key for a new vault.
   * @returns {Promise<Buffer | undefined>} the key, or undefined when read-only
   *   access finds neither a vault nor a key.
   */
  async ensureKey(createIfMissing) {
    const current = await this.credentials.readRecord(this.keyName)
    if (current !== undefined) return parseKeyRecord(current)
    if (await fileExists(this.filePath)) {
      throw new VaultError(
        'A password vault exists in the configured folder, but its encryption key is missing from the DSH credential store.',
        { status: 500, code: 'key-missing' },
      )
    }
    if (!createIfMissing) return undefined

    const generated = randomBytes(32)
    const stored = await this.credentials.modifyRecord(this.keyName, async (record) => {
      if (record !== undefined) return undefined
      return {
        kind: 'grant',
        payload: {
          version: 1,
          algorithm: 'aes-256-gcm',
          key: generated.toString('base64'),
        },
      }
    })
    if (stored === undefined) {
      throw new VaultError('Could not store the vault encryption key in the DSH credential store.', {
        status: 500,
        code: 'key-store-failed',
      })
    }
    return parseKeyRecord(stored)
  }

  async readDocument(filePath) {
    try {
      const info = await stat(filePath)
      if (!info.isFile()) {
        throw new VaultError('The password vault path is not a file.', { status: 500, code: 'vault-unreadable' })
      }
      if (info.size > MAX_VAULT_BYTES) {
        throw new VaultError('The password vault is too large (limit: 8 MB).', { status: 413, code: 'vault-too-large' })
      }
    } catch (error) {
      if (error instanceof VaultError) throw error
      if (error && typeof error === 'object' && error.code === 'ENOENT') return undefined
      throw new VaultError(`Could not inspect the password vault file (${error?.code ?? 'error'}).`, {
        status: 500,
        code: 'vault-io',
      })
    }
    let text
    try {
      text = await readFile(filePath, 'utf8')
    } catch (error) {
      if (error && typeof error === 'object' && error.code === 'ENOENT') return undefined
      throw new VaultError(`Could not read the password vault file (${error?.code ?? 'error'}).`, {
        status: 500,
        code: 'vault-io',
      })
    }
    let document
    try {
      document = JSON.parse(text)
    } catch {
      throw new VaultError('The password vault file is not valid JSON.', { status: 500, code: 'vault-unreadable' })
    }
    if (document === null || typeof document !== 'object' || Array.isArray(document)
      || document.format !== VAULT_FORMAT || document.version !== VAULT_VERSION
      || document.cipher !== 'aes-256-gcm'
      || typeof document.iv !== 'string' || typeof document.tag !== 'string' || typeof document.data !== 'string') {
      throw new VaultError('The password vault file has an unsupported format.', { status: 500, code: 'vault-unreadable' })
    }
    let iv
    let tag
    let data
    try {
      iv = Buffer.from(document.iv, 'base64')
      tag = Buffer.from(document.tag, 'base64')
      data = Buffer.from(document.data, 'base64')
    } catch {
      throw new VaultError('The password vault file is damaged.', { status: 500, code: 'vault-unreadable' })
    }
    if (iv.length !== 12 || tag.length !== 16) {
      throw new VaultError('The password vault file is damaged.', { status: 500, code: 'vault-unreadable' })
    }
    const key = await this.ensureKey(false)
    if (key === undefined) {
      throw new VaultError('The password vault encryption key is unavailable.', { status: 500, code: 'key-missing' })
    }
    let plaintext
    try {
      const decipher = createDecipheriv('aes-256-gcm', key, iv)
      decipher.setAAD(AAD)
      decipher.setAuthTag(tag)
      plaintext = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8')
    } catch {
      throw new VaultError(
        'The password vault could not be decrypted. It may be damaged or encrypted with a different key.',
        { status: 500, code: 'vault-unreadable' },
      )
    }
    let parsed
    try {
      parsed = JSON.parse(plaintext)
    } catch {
      throw new VaultError('The password vault contents are damaged.', { status: 500, code: 'vault-unreadable' })
    }
    if (parsed === null || typeof parsed !== 'object' || parsed.version !== VAULT_VERSION || !Array.isArray(parsed.entries)) {
      throw new VaultError('The password vault contents are damaged.', { status: 500, code: 'vault-unreadable' })
    }
    return parsed.entries.map(parseStoredEntry)
  }

  async readEntries(filePath = this.filePath) {
    const entries = await this.readDocument(filePath)
    return entries ?? []
  }

  serialize(entries, key) {
    const plaintext = Buffer.from(JSON.stringify({ version: VAULT_VERSION, entries }), 'utf8')
    const iv = randomBytes(12)
    const cipher = createCipheriv('aes-256-gcm', key, iv)
    cipher.setAAD(AAD)
    const data = Buffer.concat([cipher.update(plaintext), cipher.final()])
    const tag = cipher.getAuthTag()
    return `${JSON.stringify({
      format: VAULT_FORMAT,
      version: VAULT_VERSION,
      cipher: 'aes-256-gcm',
      iv: iv.toString('base64'),
      tag: tag.toString('base64'),
      data: data.toString('base64'),
      updatedAt: this.now().toISOString(),
    }, null, 2)}\n`
  }

  /**
   * Encrypt and atomically replace one vault document.
   *
   * @param {string} filePath - destination.
   * @param {object[]} entries - entries to encrypt.
   */
  async writeDocument(filePath, entries) {
    const key = await this.ensureKey(true)
    const serialized = this.serialize(entries, key)
    if (Buffer.byteLength(serialized, 'utf8') > MAX_VAULT_BYTES) {
      throw new VaultError('The password vault is too large (limit: 8 MB).', { status: 413, code: 'vault-too-large' })
    }
    const folder = dirname(filePath)
    try {
      await mkdir(folder, { recursive: true, mode: 0o700 })
    } catch (error) {
      throw new VaultError(`Could not create the password vault folder (${error?.code ?? 'error'}).`, {
        status: 500,
        code: 'vault-io',
      })
    }
    const temporary = join(folder, `.vault-${process.pid}-${randomBytes(6).toString('hex')}.tmp`)
    let handle
    try {
      handle = await open(temporary, 'w', 0o600)
      await handle.writeFile(serialized, 'utf8')
      await handle.sync()
      await handle.close()
      handle = undefined
      await rename(temporary, filePath)
    } catch (error) {
      if (handle !== undefined) await handle.close().catch(() => {})
      await rm(temporary, { force: true }).catch(() => {})
      throw new VaultError(`Could not write the password vault file (${error?.code ?? 'error'}).`, {
        status: 500,
        code: 'vault-io',
      })
    }
  }

  /** Metadata for every saved login, newest first; passwords never leave the Host here. */
  async listMetadata() {
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      return entries
        .map(publicEntry)
        .sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0))
    })
  }

  /**
   * Metadata (never passwords) for fillable logins matching exactly one origin.
   * Username-only entries are omitted until a password is set for them.
   *
   * @param {string} origin - canonical HTTP(S) origin.
   * @returns {Promise<Array<{id: string, username: string}>>} matching account identities.
   */
  async matchesForOrigin(origin) {
    if (!isHttpOrigin(origin)) {
      throw new VaultInputError('The website origin is invalid.', 'invalid-origin')
    }
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      return entries
        .filter(entry => entry.origin === origin && entry.password.length > 0)
        .sort((a, b) => (a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0))
        .map(entry => ({ id: entry.id, username: entry.username }))
    })
  }

  /**
   * Look up the single password for one exact origin and username.
   *
   * The Host calls this only after a trusted user selection, to hand the page
   * one chosen credential for filling. No list endpoint returns passwords.
   *
   * @param {unknown} origin - canonical HTTP(S) origin.
   * @param {unknown} username - stored username; trimmed on lookup.
   * @returns {Promise<{origin: string, username: string, password: string} | undefined>} credential.
   */
  async credentialForOriginUsername(origin, username) {
    if (!isHttpOrigin(origin)) {
      throw new VaultInputError('The website origin is invalid.', 'invalid-origin')
    }
    if (typeof username !== 'string' || username.length > MAX_USERNAME) {
      throw new VaultInputError('The username is invalid.', 'invalid-input')
    }
    const wanted = username.trim()
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      const entry = entries.find(candidate => candidate.origin === origin && candidate.username === wanted)
      if (entry === undefined) return undefined
      return { origin: entry.origin, username: entry.username, password: entry.password }
    })
  }

  /**
   * Compare a submitted login with the vault without returning any stored secret.
   *
   * @param {{origin: unknown, username: unknown, password: unknown}} input - submitted login fields.
   * @returns {Promise<{action: 'save' | 'update' | 'unchanged', id?: string}>} prompt decision.
   */
  async checkCredential(input) {
    if (input === null || typeof input !== 'object' || Array.isArray(input)) {
      throw new VaultInputError('The login details are incomplete.', 'invalid-input')
    }
    let origin
    try {
      origin = normalizeOrigin(input.origin)
    } catch (error) {
      if (error instanceof SiteInputError) throw new VaultInputError(error.message, error.code)
      throw error
    }
    if (typeof input.username !== 'string' || input.username.length > MAX_USERNAME) {
      throw new VaultInputError('The username is invalid.', 'invalid-input')
    }
    if (typeof input.password !== 'string' || input.password.length === 0 || input.password.length > MAX_PASSWORD) {
      throw new VaultInputError('Enter a password to save this login.', 'password-required')
    }
    const username = input.username.trim()
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      const existing = entries.find(entry => entry.origin === origin && entry.username === username)
      if (existing === undefined) return { action: 'save' }
      return { action: existing.password === input.password ? 'unchanged' : 'update', id: existing.id }
    })
  }

  /**
   * Create or update one login.
   *
   * Without an `id`, an existing (origin, username) pair is updated and a new
   * pair is created. With an `id`, that saved login is edited. A blank password
   * keeps the stored secret on edit and is refused when creating a login.
   *
   * @param {{id?: string, origin: string, username?: string, password?: string}} input - login details.
   * @returns {Promise<{entry: object, action: 'created' | 'updated' | 'unchanged'}>} result.
   */
  async saveCredential(input) {
    return this.runExclusive(async () => {
      const { id, origin, username, password } = validateCredentialInput(input)
      const entries = await this.readEntries()
      const timestamp = this.now().toISOString()

      if (id !== undefined) {
        const index = entries.findIndex(entry => entry.id === id)
        if (index === -1) throw new VaultNotFoundError()
        const duplicate = entries.find(entry => entry.id !== id && entry.origin === origin && entry.username === username)
        if (duplicate !== undefined) {
          throw new VaultConflictError('A saved login for this username already exists on this site.')
        }
        const existing = entries[index]
        const next = { ...existing, origin, username, password: password ?? existing.password, updatedAt: timestamp }
        if (next.origin === existing.origin && next.username === existing.username && next.password === existing.password) {
          return { entry: publicEntry(existing), action: 'unchanged' }
        }
        entries[index] = next
        await this.writeDocument(this.filePath, entries)
        this.revision += 1
        return { entry: publicEntry(next), action: 'updated' }
      }

      const index = entries.findIndex(entry => entry.origin === origin && entry.username === username)
      if (index !== -1) {
        const existing = entries[index]
        if (password === undefined || password === existing.password) {
          return { entry: publicEntry(existing), action: 'unchanged' }
        }
        const next = { ...existing, password, updatedAt: timestamp }
        entries[index] = next
        await this.writeDocument(this.filePath, entries)
        this.revision += 1
        return { entry: publicEntry(next), action: 'updated' }
      }

      if (password === undefined) {
        throw new VaultInputError('Enter a password to save this login.', 'password-required')
      }
      const next = {
        id: randomUUID(),
        origin,
        username,
        password,
        createdAt: timestamp,
        updatedAt: timestamp,
      }
      entries.push(next)
      await this.writeDocument(this.filePath, entries)
      this.revision += 1
      return { entry: publicEntry(next), action: 'created' }
    })
  }

  /**
   * Merge imported credentials into the vault in one write.
   *
   * A missing/empty imported password creates a username-only entry. Such an
   * entry is kept out of autofill matches until a password is set manually.
   * Existing non-empty passwords are only replaced when overwriteExisting is
   * true; an empty imported password never erases an existing password.
   *
   * @param {Array<{origin: string, username: string, password?: string}>} inputs - imported logins.
   * @param {{overwriteExisting?: boolean}} [options] - conflict policy.
   * @returns {Promise<{created: number, updated: number, unchanged: number, skippedExisting: number,
   *   passwordless: number, invalid: number, entryCount: number, revision: number}>} summary.
   */
  async importCredentials(inputs, options = {}) {
    if (!Array.isArray(inputs)) throw new VaultInputError('The imported password list is invalid.', 'invalid-input')
    const overwriteExisting = options.overwriteExisting === true
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      const timestamp = this.now().toISOString()
      const counts = { created: 0, updated: 0, unchanged: 0, skippedExisting: 0, passwordless: 0, invalid: 0 }
      const indexByKey = new Map(entries.map((entry, index) => [JSON.stringify([entry.origin, entry.username]), index]))

      for (const raw of inputs) {
        if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
          counts.invalid += 1
          continue
        }
        let origin
        try {
          origin = normalizeOrigin(raw.origin)
        } catch (error) {
          if (error instanceof SiteInputError) {
            counts.invalid += 1
            continue
          }
          throw error
        }
        if (origin.length > MAX_ORIGIN_LENGTH
          || (raw.username !== undefined && typeof raw.username !== 'string')
          || (raw.password !== undefined && typeof raw.password !== 'string')) {
          counts.invalid += 1
          continue
        }
        const username = typeof raw.username === 'string' ? raw.username.trim() : ''
        const password = typeof raw.password === 'string' ? raw.password : ''
        if (username.length > MAX_USERNAME || password.length > MAX_PASSWORD || (username.length === 0 && password.length === 0)) {
          counts.invalid += 1
          continue
        }

        const key = JSON.stringify([origin, username])
        const index = indexByKey.get(key)
        if (index !== undefined) {
          const existing = entries[index]
          if (existing.password === password) {
            counts.unchanged += 1
            if (password === '') counts.passwordless += 1
            continue
          }
          if (password === '') {
            counts.skippedExisting += 1
            continue
          }
          if (existing.password.length > 0 && !overwriteExisting) {
            counts.skippedExisting += 1
            continue
          }
          entries[index] = { ...existing, password, updatedAt: timestamp }
          counts.updated += 1
          continue
        }

        entries.push({
          id: randomUUID(),
          origin,
          username,
          password,
          createdAt: timestamp,
          updatedAt: timestamp,
        })
        indexByKey.set(key, entries.length - 1)
        counts.created += 1
        if (password === '') counts.passwordless += 1
      }

      if (counts.created + counts.updated > 0) {
        await this.writeDocument(this.filePath, entries)
        this.revision += 1
      }
      return { ...counts, entryCount: entries.length, revision: this.revision }
    })
  }

  /**
   * Remove one login by id. Missing ids are a no-op for idempotent UI actions.
   *
   * @param {string} id - saved login identifier.
   * @returns {Promise<boolean>} whether an entry was removed.
   */
  async deleteCredential(id) {
    if (typeof id !== 'string' || id.length === 0 || id.length > MAX_ID) {
      throw new VaultInputError('The saved login identifier is invalid.', 'invalid-input')
    }
    return this.runExclusive(async () => {
      const entries = await this.readEntries()
      const index = entries.findIndex(entry => entry.id === id)
      if (index === -1) return false
      entries.splice(index, 1)
      await this.writeDocument(this.filePath, entries)
      this.revision += 1
      return true
    })
  }

  /**
   * Switch the folder, moving an existing vault into an empty target.
   *
   * The caller's `persist` callback runs inside the vault lock while the target
   * is ready but before the old file is removed. If persisting the setting
   * fails, a newly written target is removed and the old location stays active.
   * A target that already holds a vault is adopted only when this store has no
   * vault of its own; when both exist the operation is refused rather than
   * guessing which copy to discard.
   *
   * @param {string} targetDirectory - absolute destination folder.
   * @param {(target: string) => Promise<void>} persist - write the config change.
   * @returns {Promise<{target: string, changed: boolean, warnings: string[]}>} result.
   */
  async changeDirectory(targetDirectory, persist) {
    if (typeof targetDirectory !== 'string' || !isAbsolute(targetDirectory)) {
      throw new VaultInputError('Enter an absolute folder path, or a path starting with ~/.', 'invalid-path')
    }
    const target = resolve(targetDirectory)
    return this.runExclusive(async () => {
      const currentFile = this.filePath
      const targetFile = join(target, VAULT_FILE)

      if (sameDirectory(target, this.directory)) {
        await persist(this.directory)
        return { target: this.directory, changed: false, warnings: [] }
      }

      try {
        await mkdir(target, { recursive: true, mode: 0o700 })
      } catch (error) {
        throw new VaultError(`Could not create the target folder (${error?.code ?? 'error'}).`, {
          status: 400,
          code: 'invalid-path',
        })
      }

      const [currentExists, targetExists] = await Promise.all([fileExists(currentFile), fileExists(targetFile)])
      let kind
      let wroteTarget = false
      if (targetExists) {
        if (currentExists) {
          throw new VaultConflictError('The chosen folder already contains a password vault.', 'target-has-vault')
        }
        // Confirm the adopted file belongs to this key before pointing at it.
        await this.readDocument(targetFile)
        kind = 'adopt'
      } else if (currentExists) {
        const entries = await this.readEntries(currentFile)
        await this.writeDocument(targetFile, entries)
        wroteTarget = true
        kind = 'move'
      } else {
        kind = 'switch'
      }

      try {
        await persist(target)
      } catch (error) {
        if (wroteTarget) await rm(targetFile, { force: true }).catch(() => {})
        throw error
      }

      this.directory = target
      this.filePath = targetFile
      this.revision += 1
      const warnings = []
      if (kind === 'move') {
        const removals = await Promise.allSettled([rm(currentFile, { force: true })])
        if (removals.some(result => result.status === 'rejected')) {
          warnings.push('The old vault file could not be removed. Delete it manually if it is no longer needed.')
        }
      }
      return { target, changed: true, warnings }
    })
  }
}
