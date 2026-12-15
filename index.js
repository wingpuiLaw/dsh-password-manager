/**
 * Host half of the DSH password manager.
 *
 * Owns the encrypted vault, the local authenticated HTTP surface used by the
 * Client half, and the dynamic browser content script. It never exposes the
 * vault through agent tools: only the user-facing settings page and the
 * in-app browser injection call these endpoints.
 */
import { readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  VaultError,
  VaultInputError,
  VaultNotFoundError,
  VaultStore,
  defaultVaultDirectory,
  resolveVaultDirectory,
} from './lib/vault.js'
import { SiteInputError } from './lib/sites.js'
import { parseChromeCsv, parseUsernameLines } from './lib/chrome-import.js'

/** Diagnostic name of this Host plugin. */
export const name = 'password-manager'

/** The credential service owns the record that holds the vault encryption key. */
export const inject = ['credentials']

const HERE = dirname(fileURLToPath(import.meta.url))
const CONTENT_SCRIPT = join(HERE, 'content.js')
const ROUTE_PREFIX = '/password-manager'
const IMPORT_BODY_LIMIT = 32 * 1024 * 1024

let Schema = null
try {
  const module = await import('@deepseek-ai/schemastery')
  Schema = module?.default ?? module
} catch {
  Schema = null
}

/**
 * Live Config schema when schemastery resolves from the installed Host.
 * Every field the UI changes is volatile, so saving it never restarts the
 * plugin. The vault key itself is read from the credential store per operation
 * and is never cached in this process.
 */
export const Config = Schema?.object({
  vaultDir: Schema.string().default('').volatile(),
  autoFillSingle: Schema.boolean().default(true).volatile(),
  savePrompts: Schema.boolean().default(true).volatile(),
})

let cachedScript

async function contentScriptSource() {
  if (cachedScript !== undefined) return cachedScript
  try {
    cachedScript = await readFile(CONTENT_SCRIPT, 'utf8')
  } catch (error) {
    throw new VaultError(`The browser content script could not be read (${error?.code ?? 'error'}).`, {
      status: 500,
      code: 'script-unavailable',
    })
  }
  return cachedScript
}

function readLive(rawConfig, field, fallback) {
  const value = rawConfig !== null && typeof rawConfig === 'object' ? rawConfig[field] : undefined
  if (value !== null && value !== undefined && typeof value.get === 'function') {
    const current = value.get()
    return current === undefined || current === null ? fallback : current
  }
  return value === undefined || value === null ? fallback : value
}

function booleanOr(value, fallback) {
  return typeof value === 'boolean' ? value : fallback
}

function isRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function errorDescriptor(error, unknownCode = 'internal-error') {
  if (error instanceof SiteInputError) {
    return { status: error.status ?? 400, code: error.code ?? 'invalid-origin', message: error.message }
  }
  if (error instanceof VaultError) {
    return { status: error.status, code: error.code, message: error.message }
  }
  if (isRecord(error) && Number.isInteger(error.status) && typeof error.code === 'string'
    && typeof error.message === 'string') {
    return { status: error.status, code: error.code, message: error.message }
  }
  return {
    status: 500,
    code: unknownCode,
    message: error instanceof Error ? error.message : 'Unexpected password manager error.',
  }
}

function publicError(error, unknownCode) {
  const info = errorDescriptor(error, unknownCode)
  return info
}

async function readJsonBody(req, limit = 64 * 1024) {
  const chunks = []
  let size = 0
  for await (const chunk of req) {
    size += chunk.length
    if (size > limit) {
      throw new VaultError('The request body is too large.', { status: 413, code: 'body-too-large' })
    }
    chunks.push(chunk)
  }
  if (size === 0) return {}
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'))
  } catch {
    throw new VaultError('The request body must be valid JSON.', { status: 400, code: 'invalid-json' })
  }
}

function requireJsonContentType(req) {
  const header = req.headers?.['content-type']
  const value = Array.isArray(header) ? header[0] : header
  const type = typeof value === 'string' ? value.split(';', 1)[0].trim().toLowerCase() : ''
  if (type !== 'application/json') {
    throw new VaultError('Content-Type must be application/json.', { status: 415, code: 'unsupported-media-type' })
  }
}

/**
 * Host plugin body.
 *
 * @param {object} ctx - Host plugin context.
 * @param {object | undefined} rawConfig - live row config (volatile accessors when schema-backed).
 */
export function apply(ctx, rawConfig) {
  const credentials = ctx.credentials
  if (credentials === undefined) {
    throw new Error('The password manager requires the DSH credential store.')
  }

  const defaultDirectory = defaultVaultDirectory()
  let directory = defaultDirectory
  let warning = null
  try {
    directory = resolveVaultDirectory(readLive(rawConfig, 'vaultDir', ''), defaultDirectory)
  } catch (error) {
    warning = error instanceof Error ? error.message : 'The configured vault folder is invalid.'
    directory = defaultDirectory
  }

  const settings = {
    autoFillSingle: booleanOr(readLive(rawConfig, 'autoFillSingle', true), true),
    savePrompts: booleanOr(readLive(rawConfig, 'savePrompts', true), true),
  }

  const vault = new VaultStore({ directory, credentials })

  const service = (serviceName) => {
    try {
      return ctx.get?.(serviceName)
    } catch {
      return undefined
    }
  }

  const configWritable = () => {
    const editor = service('configEditor')
    const entry = ctx.fiber?.entry
    return editor !== undefined && entry !== undefined
  }

  const persistConfig = async (patch) => {
    const editor = service('configEditor')
    const entry = ctx.fiber?.entry
    if (editor === undefined || entry === undefined) {
      throw new VaultError('This profile cannot save plugin settings (the config editor is unavailable).', {
        status: 503,
        code: 'config-unavailable',
      })
    }
    try {
      await editor.edit(entry, current => ({ ...current, ...patch }))
    } catch (error) {
      throw new VaultError(
        error instanceof Error ? error.message : 'The plugin settings could not be saved.',
        { status: 409, code: 'config-rejected' },
      )
    }
  }

  const state = async () => {
    const snapshot = {
      vaultDir: vault.folder,
      defaultVaultDir: defaultDirectory,
      settings: { ...settings },
      configWritable: configWritable(),
      entries: [],
      entryCount: 0,
      hasVaultFile: false,
      revision: vault.revision,
      platform: process.platform,
      error: null,
      warning,
    }
    try {
      snapshot.hasVaultFile = await vault.exists()
    } catch (error) {
      snapshot.error = publicError(error, 'vault-io')
    }
    try {
      const entries = await vault.listMetadata()
      snapshot.entries = entries
      snapshot.entryCount = entries.length
      snapshot.revision = vault.revision
    } catch (error) {
      snapshot.error = publicError(error, 'vault-error')
    }
    return snapshot
  }

  const registerRoutes = (webServer) => {
    const disposers = []

    const add = (route) => {
      disposers.push(webServer.register(route))
    }

    const jsonRoute = (path, method, handler, options = {}) => {
      add({
        kind: 'exact',
        path,
        auth: 'required',
        handler: async (req, res) => {
          const respond = (status, payload, extraHeaders = {}) => {
            if (res.headersSent) return
            res.statusCode = status
            res.setHeader('content-type', 'application/json; charset=utf-8')
            res.setHeader('cache-control', 'no-store')
            res.setHeader('x-content-type-options', 'nosniff')
            for (const [name, value] of Object.entries(extraHeaders)) res.setHeader(name, value)
            res.end(JSON.stringify(payload))
          }
          const actual = (req.method ?? 'GET').toUpperCase()
          try {
            if (actual !== method) {
              res.setHeader('allow', method)
              throw new VaultError(`Use ${method} for this endpoint.`, { status: 405, code: 'method-not-allowed' })
            }
            let body = {}
            if (method === 'POST') {
              requireJsonContentType(req)
              body = await readJsonBody(req, options.bodyLimit)
              if (!isRecord(body)) {
                throw new VaultInputError('The request body must be a JSON object.', 'invalid-body')
              }
            }
            const payload = await handler({ req, body, url: new URL(req.url ?? path, 'http://localhost') })
            respond(200, { ok: true, ...payload })
          } catch (error) {
            const info = errorDescriptor(error)
            if (info.status >= 500) {
              console.error(`[password-manager] ${path} failed: ${info.message}`)
            }
            respond(info.status, { ok: false, error: info.message, code: info.code })
          }
        },
      })
    }

    add({
      kind: 'exact',
      path: `${ROUTE_PREFIX}/content.js`,
      auth: 'required',
      handler: async (req, res) => {
        const respond = (status, body) => {
          if (res.headersSent) return
          res.statusCode = status
          res.setHeader('content-type', 'text/javascript; charset=utf-8')
          res.setHeader('cache-control', 'no-store')
          res.setHeader('x-content-type-options', 'nosniff')
          res.end(body)
        }
        const actual = (req.method ?? 'GET').toUpperCase()
        try {
          if (actual !== 'GET') {
            res.setHeader('allow', 'GET')
            throw new VaultError('Use GET for this endpoint.', { status: 405, code: 'method-not-allowed' })
          }
          respond(200, await contentScriptSource())
        } catch (error) {
          const info = errorDescriptor(error)
          respond(info.status, JSON.stringify({ ok: false, error: info.message, code: info.code }))
        }
      },
    })

    jsonRoute(`${ROUTE_PREFIX}/state`, 'GET', async () => ({ state: await state() }))

    jsonRoute(`${ROUTE_PREFIX}/matches`, 'GET', async ({ url }) => {
      return { matches: await vault.matchesForOrigin(url.searchParams.get('origin')) }
    })

    jsonRoute(`${ROUTE_PREFIX}/credential`, 'POST', async ({ body }) => {
      const credential = await vault.credentialForOriginUsername(body.origin, body.username)
      if (credential === undefined) throw new VaultNotFoundError()
      return { credential }
    })

    jsonRoute(`${ROUTE_PREFIX}/save-check`, 'POST', async ({ body }) => {
      return vault.checkCredential({
        origin: body.origin,
        username: body.username,
        password: body.password,
      })
    })

    jsonRoute(`${ROUTE_PREFIX}/import-chrome`, 'POST', async ({ body }) => {
      let parsed
      if (typeof body.csv === 'string') {
        parsed = parseChromeCsv(body.csv, { onlyUsernames: body.onlyUsernames === true })
      } else if (typeof body.usernameLines === 'string') {
        parsed = parseUsernameLines(body.usernameLines)
      } else {
        throw new VaultInputError('Choose a Chrome password CSV file first.', 'import-format')
      }
      if (body.overwriteExisting !== undefined && typeof body.overwriteExisting !== 'boolean') {
        throw new VaultInputError('overwriteExisting must be true or false.', 'invalid-input')
      }
      const result = await vault.importCredentials(parsed.entries, { overwriteExisting: body.overwriteExisting === true })
      return {
        summary: {
          totalRows: parsed.totalRows,
          created: result.created,
          updated: result.updated,
          unchanged: result.unchanged,
          skippedExisting: result.skippedExisting,
          invalid: parsed.invalidRows + result.invalid,
          duplicates: parsed.duplicateRows,
          passwordless: result.passwordless,
          entryCount: result.entryCount,
        },
      }
    }, { bodyLimit: IMPORT_BODY_LIMIT })

    jsonRoute(`${ROUTE_PREFIX}/save`, 'POST', async ({ body }) => {
      const result = await vault.saveCredential({
        id: body.id,
        origin: body.origin,
        username: body.username,
        password: body.password,
      })
      return { action: result.action, entry: result.entry, revision: vault.revision }
    })

    jsonRoute(`${ROUTE_PREFIX}/delete`, 'POST', async ({ body }) => {
      if (typeof body.id !== 'string') {
        throw new VaultInputError('The saved login identifier is required.', 'invalid-input')
      }
      const deleted = await vault.deleteCredential(body.id)
      return { deleted, revision: vault.revision }
    })

    jsonRoute(`${ROUTE_PREFIX}/config`, 'POST', async ({ body }) => {
      const next = { ...settings }
      if (body.autoFillSingle !== undefined) {
        if (typeof body.autoFillSingle !== 'boolean') {
          throw new VaultInputError('autoFillSingle must be true or false.', 'invalid-input')
        }
        next.autoFillSingle = body.autoFillSingle
      }
      if (body.savePrompts !== undefined) {
        if (typeof body.savePrompts !== 'boolean') {
          throw new VaultInputError('savePrompts must be true or false.', 'invalid-input')
        }
        next.savePrompts = body.savePrompts
      }
      const hasDirectory = Object.prototype.hasOwnProperty.call(body, 'vaultDir')
      const patch = { autoFillSingle: next.autoFillSingle, savePrompts: next.savePrompts }
      // Repair an invalid configured folder the first time anything is saved.
      if (!hasDirectory && warning !== null) patch.vaultDir = vault.folder
      if (hasDirectory) {
        if (typeof body.vaultDir !== 'string') {
          throw new VaultInputError('Enter a folder path, or leave it empty for the default folder.', 'invalid-path')
        }
        const target = resolveVaultDirectory(body.vaultDir, defaultDirectory)
        patch.vaultDir = body.vaultDir.trim() === '' ? '' : target
        await vault.changeDirectory(target, async () => { await persistConfig(patch) })
        settings.autoFillSingle = next.autoFillSingle
        settings.savePrompts = next.savePrompts
        warning = null
      } else {
        await persistConfig(patch)
        settings.autoFillSingle = next.autoFillSingle
        settings.savePrompts = next.savePrompts
        warning = null
      }
      return { state: await state() }
    })

    return () => {
      for (const dispose of disposers.reverse()) {
        try {
          dispose()
        } catch (error) {
          console.error('[password-manager] route cleanup failed:', error instanceof Error ? error.message : String(error))
        }
      }
      disposers.length = 0
    }
  }

  ctx.inject(['webServer'], (child) => {
    child.effect(() => registerRoutes(child.webServer), 'password-manager: routes')
  })
}
