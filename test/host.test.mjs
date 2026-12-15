import test from 'node:test'
import assert from 'node:assert/strict'
import { access, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { apply } from '../index.js'

function memoryCredentials() {
  const records = new Map()
  return {
    records,
    async readRecord(key) { return records.get(key) },
    async modifyRecord(key, mutate) {
      const next = await mutate(records.get(key))
      if (next !== undefined) records.set(key, next)
      return records.get(key)
    },
  }
}

function makeHost(rawConfig) {
  const credentials = memoryCredentials()
  const routes = new Map()
  const cleanups = []
  const configHolder = { value: { ...rawConfig }, fail: false }
  const editor = {
    async edit(_entry, change) {
      if (configHolder.fail) throw new Error('higher layer overrides this value')
      configHolder.value = change({ ...configHolder.value })
    },
  }
  const webServer = {
    register(route) {
      if (routes.has(route.path)) throw new Error(`duplicate route ${route.path}`)
      routes.set(route.path, route)
      return () => { routes.delete(route.path) }
    },
  }
  const child = {
    webServer,
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') cleanups.push(dispose)
    },
  }
  const ctx = {
    credentials,
    fiber: { entry: {} },
    get(name) {
      if (name === 'configEditor') return editor
      if (name === 'webServer') return webServer
      return undefined
    },
    inject(names, callback) {
      if (names.includes('webServer')) callback(child)
    },
  }
  apply(ctx, rawConfig)
  return {
    routes,
    credentials,
    configHolder,
    dispose() {
      for (const cleanup of cleanups) cleanup()
    },
  }
}

async function request(route, method, { body, query, contentType = 'application/json' } = {}) {
  const chunks = body === undefined ? [] : [Buffer.from(JSON.stringify(body))]
  const req = {
    method,
    headers: { 'content-type': contentType },
    url: route.path + (query === undefined ? '' : `?${query}`),
    async *[Symbol.asyncIterator]() {
      for (const chunk of chunks) yield chunk
    },
  }
  let payload = ''
  const headers = {}
  const res = {
    statusCode: 0,
    headersSent: false,
    setHeader(name, value) { headers[name.toLowerCase()] = value },
    end(value = '') {
      this.headersSent = true
      payload += value
    },
  }
  await route.handler(req, res)
  return { status: res.statusCode, headers, payload }
}

async function json(result) {
  return { ...result, body: JSON.parse(result.payload) }
}

async function exists(path) {
  return access(path).then(() => true, () => false)
}

test('host routes expose authenticated state, CRUD, config, and the content script', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'dsh-pm-host-'))
  const moved = await mkdtemp(join(tmpdir(), 'dsh-pm-host-moved-'))
  const occupied = await mkdtemp(join(tmpdir(), 'dsh-pm-host-occupied-'))
  const failedTarget = await mkdtemp(join(tmpdir(), 'dsh-pm-host-failed-'))
  const host = makeHost({ vaultDir: folder, autoFillSingle: true, savePrompts: true })
  try {
    const stateRoute = host.routes.get('/password-manager/state')
    assert.equal(stateRoute.auth, 'required')
    const initialState = await json(await request(stateRoute, 'GET'))
    assert.equal(initialState.status, 200)
    assert.equal(initialState.body.ok, true)
    assert.equal(initialState.body.state.vaultDir, folder)
    assert.equal(initialState.body.state.entryCount, 0)
    assert.equal(initialState.body.state.configWritable, true)
    assert.equal(initialState.body.state.settings.autoFillSingle, true)

    const saveRoute = host.routes.get('/password-manager/save')
    const created = await json(await request(saveRoute, 'POST', {
      body: { origin: 'https://example.com/login', username: ' alice ', password: 'secret-1' },
    }))
    assert.equal(created.status, 200)
    assert.equal(created.body.action, 'created')
    assert.equal(created.body.entry.origin, 'https://example.com')
    assert.equal(created.body.entry.username, 'alice')
    assert.equal('password' in created.body.entry, false)

    const raw = await readFile(join(folder, 'vault.json'), 'utf8')
    assert.equal(raw.includes('secret-1'), false)
    assert.equal(raw.includes('alice'), false)

    assert.equal(host.routes.get('/password-manager/credentials'), undefined, 'the all-passwords route must not exist')
    const matchesRoute = host.routes.get('/password-manager/matches')
    const credentialRoute = host.routes.get('/password-manager/credential')
    const saveCheckRoute = host.routes.get('/password-manager/save-check')
    assert.equal(matchesRoute.auth, 'required')
    assert.equal(credentialRoute.auth, 'required')
    assert.equal(saveCheckRoute.auth, 'required')
    const matches = await json(await request(matchesRoute, 'GET', { query: 'origin=https%3A%2F%2Fexample.com' }))
    assert.equal(matches.status, 200)
    assert.deepEqual(matches.body.matches.map(entry => entry.username), ['alice'])
    assert.equal('password' in matches.body.matches[0], false)
    const noMatches = await json(await request(matchesRoute, 'GET', { query: 'origin=https%3A%2F%2Fother.example' }))
    assert.deepEqual(noMatches.body.matches, [])
    const badOrigin = await json(await request(matchesRoute, 'GET', { query: 'origin=https%3A%2F%2Fexample.com%2Fpath' }))
    assert.equal(badOrigin.status, 400)
    assert.equal(badOrigin.body.code, 'invalid-origin')
    const one = await json(await request(credentialRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice' },
    }))
    assert.equal(one.status, 200)
    assert.deepEqual([one.body.credential.username, one.body.credential.password], ['alice', 'secret-1'])
    const missingCredential = await json(await request(credentialRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'nobody' },
    }))
    assert.equal(missingCredential.status, 404)
    assert.equal(missingCredential.body.code, 'not-found')
    const unchanged = await json(await request(saveCheckRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice', password: 'secret-1' },
    }))
    assert.equal(unchanged.status, 200)
    assert.equal(unchanged.body.action, 'unchanged')
    assert.equal(typeof unchanged.body.id, 'string')
    const updateCheck = await json(await request(saveCheckRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice', password: 'secret-2' },
    }))
    assert.equal(updateCheck.body.action, 'update')
    const saveCheck = await json(await request(saveCheckRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'bob', password: 'secret-2' },
    }))
    assert.equal(saveCheck.body.action, 'save')
    assert.equal('password' in updateCheck.body, false)
    assert.equal('password' in saveCheck.body, false)

    const updated = await json(await request(saveRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice', password: 'secret-2' },
    }))
    assert.equal(updated.body.action, 'updated')
    const afterUpdate = await json(await request(credentialRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice' },
    }))
    assert.equal(afterUpdate.body.credential.password, 'secret-2')

    const configRoute = host.routes.get('/password-manager/config')
    const toggled = await json(await request(configRoute, 'POST', { body: { autoFillSingle: false, savePrompts: false } }))
    assert.equal(toggled.status, 200)
    assert.equal(toggled.body.state.settings.autoFillSingle, false)
    assert.equal(toggled.body.state.settings.savePrompts, false)
    assert.equal(host.configHolder.value.autoFillSingle, false)
    assert.equal(host.configHolder.value.savePrompts, false)

    const movedResult = await json(await request(configRoute, 'POST', { body: { vaultDir: moved } }))
    assert.equal(movedResult.status, 200)
    assert.equal(movedResult.body.state.vaultDir, moved)
    assert.equal(host.configHolder.value.vaultDir, moved)
    assert.deepEqual(await readdir(folder), [])
    assert.equal((await readFile(join(moved, 'vault.json'), 'utf8')).includes('secret-2'), false)
    assert.deepEqual(await readdir(moved), ['vault.json'])
    const afterMove = await json(await request(credentialRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'alice' },
    }))
    assert.equal(afterMove.body.credential.password, 'secret-2')

    // An occupied target is refused before any data is touched.
    await writeFile(join(occupied, 'vault.json'), '{}', 'utf8')
    const conflict = await json(await request(configRoute, 'POST', { body: { vaultDir: occupied } }))
    assert.equal(conflict.status, 409)
    assert.equal(conflict.body.code, 'target-has-vault')
    const stateAfterConflict = await json(await request(stateRoute, 'GET'))
    assert.equal(stateAfterConflict.body.state.vaultDir, moved)

    // A rejected configuration write removes the freshly written target copy.
    host.configHolder.fail = true
    const failed = await json(await request(configRoute, 'POST', { body: { vaultDir: failedTarget } }))
    assert.equal(failed.status, 409)
    assert.equal(failed.body.code, 'config-rejected')
    const stateAfterFail = await json(await request(stateRoute, 'GET'))
    assert.equal(stateAfterFail.body.state.vaultDir, moved)
    assert.deepEqual(await readdir(failedTarget), [])

    const deleteRoute = host.routes.get('/password-manager/delete')
    const currentState = await json(await request(stateRoute, 'GET'))
    const id = currentState.body.state.entries[0].id
    const deleted = await json(await request(deleteRoute, 'POST', { body: { id } }))
    assert.equal(deleted.body.deleted, true)
    const afterDelete = await json(await request(stateRoute, 'GET'))
    assert.equal(afterDelete.body.state.entryCount, 0)

    const contentRoute = host.routes.get('/password-manager/content.js')
    const content = await request(contentRoute, 'GET')
    assert.equal(content.status, 200)
    assert.match(content.payload, /installDshPasswordManager/)
    assert.equal(content.headers['cache-control'], 'no-store')

    const invalidOrigin = await json(await request(saveRoute, 'POST', {
      body: { origin: 'javascript:alert(1)', username: 'x', password: 'y' },
    }))
    assert.equal(invalidOrigin.status, 400)
    assert.equal(invalidOrigin.body.code, 'invalid-origin')
    const wrongType = await json(await request(saveRoute, 'POST', {
      body: { origin: 'https://example.com', username: 'x', password: 'y' },
      contentType: 'text/plain',
    }))
    assert.equal(wrongType.status, 415)
    assert.equal(wrongType.body.code, 'unsupported-media-type')

    host.dispose()
    assert.equal(await exists(join(moved, 'vault.json')), true)
    assert.equal(await exists(join(folder, 'vault.json')), false)
  } finally {
    host.dispose()
    await rm(folder, { recursive: true, force: true })
    await rm(moved, { recursive: true, force: true })
    await rm(occupied, { recursive: true, force: true })
    await rm(failedTarget, { recursive: true, force: true })
  }
})

test('an empty current vault can adopt a populated target', async () => {
  const seed = await mkdtemp(join(tmpdir(), 'dsh-pm-adopt-seed-'))
  const empty = await mkdtemp(join(tmpdir(), 'dsh-pm-adopt-empty-'))
  const hostSeed = makeHost({ vaultDir: seed, autoFillSingle: true, savePrompts: true })
  try {
    await json(await request(hostSeed.routes.get('/password-manager/save'), 'POST', {
      body: { origin: 'https://adopt.example', username: 'seed', password: 'seed-password' },
    }))
    const credentials = hostSeed.credentials
    const emptyHost = makeHostWithCredentials(empty, credentials)
    const result = await json(await request(emptyHost.routes.get('/password-manager/config'), 'POST', {
      body: { vaultDir: seed },
    }))
    assert.equal(result.status, 200)
    assert.equal(result.body.state.vaultDir, seed)
    const creds = await json(await request(emptyHost.routes.get('/password-manager/credential'), 'POST', {
      body: { origin: 'https://adopt.example', username: 'seed' },
    }))
    assert.equal(creds.body.credential.password, 'seed-password')
    emptyHost.dispose()
  } finally {
    hostSeed.dispose()
    await rm(seed, { recursive: true, force: true })
    await rm(empty, { recursive: true, force: true })
  }
})

test('import-chrome imports passwords and username-only placeholders with a merge policy', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'dsh-pm-import-'))
  const host = makeHost({ vaultDir: folder, autoFillSingle: true, savePrompts: true })
  try {
    const importRoute = host.routes.get('/password-manager/import-chrome')
    assert.equal(importRoute.auth, 'required')
    const csv = 'name,url,username,password,note\r\n'
      + 'Example,https://import.example/login,imported,secret-1,first\r\n'
      + 'Placeholder,https://import.example,placeholder,,no password yet\r\n'
      + 'Duplicate,https://import.example,imported,secret-2,last\r\n'
    const first = await json(await request(importRoute, 'POST', { body: { csv } }))
    assert.equal(first.status, 200)
    assert.deepEqual(first.body.summary, {
      totalRows: 3, created: 2, updated: 0, unchanged: 0, skippedExisting: 0,
      invalid: 0, duplicates: 1, passwordless: 1, entryCount: 2,
    })
    const state = await json(await request(host.routes.get('/password-manager/state'), 'GET'))
    const byName = Object.fromEntries(state.body.state.entries.map(entry => [entry.username, entry]))
    assert.equal(byName.imported.hasPassword, true)
    assert.equal(byName.placeholder.hasPassword, false)
    assert.equal('password' in byName.placeholder, false)

    const matches = await json(await request(host.routes.get('/password-manager/matches'), 'GET', {
      query: 'origin=https%3A%2F%2Fimport.example',
    }))
    assert.deepEqual(matches.body.matches.map(entry => entry.username), ['imported'])
    const firstCredential = await json(await request(host.routes.get('/password-manager/credential'), 'POST', {
      body: { origin: 'https://import.example', username: 'imported' },
    }))
    assert.equal(firstCredential.body.credential.password, 'secret-2')

    const secondCsv = 'url,username,password\n'
      + 'https://import.example,imported,changed\n'
      + 'https://import.example,placeholder,placeholder-pass\n'
      + 'https://import.example,new-user,\n'
    const second = await json(await request(importRoute, 'POST', { body: { csv: secondCsv } }))
    assert.equal(second.status, 200)
    assert.deepEqual(second.body.summary, {
      totalRows: 3, created: 1, updated: 1, unchanged: 0, skippedExisting: 1,
      invalid: 0, duplicates: 0, passwordless: 1, entryCount: 3,
    })
    const stillOld = await json(await request(host.routes.get('/password-manager/credential'), 'POST', {
      body: { origin: 'https://import.example', username: 'imported' },
    }))
    assert.equal(stillOld.body.credential.password, 'secret-2')
    const placeholder = await json(await request(host.routes.get('/password-manager/credential'), 'POST', {
      body: { origin: 'https://import.example', username: 'placeholder' },
    }))
    assert.equal(placeholder.body.credential.password, 'placeholder-pass')
    const matchesAfterFill = await json(await request(host.routes.get('/password-manager/matches'), 'GET', {
      query: 'origin=https%3A%2F%2Fimport.example',
    }))
    assert.deepEqual(matchesAfterFill.body.matches.map(entry => entry.username).sort(), ['imported', 'placeholder'])

    const overwrite = await json(await request(importRoute, 'POST', {
      body: { csv: secondCsv, overwriteExisting: true },
    }))
    assert.equal(overwrite.status, 200)
    assert.equal(overwrite.body.summary.updated, 1)
    assert.equal(overwrite.body.summary.unchanged, 2)
    assert.equal(overwrite.body.summary.passwordless, 1)
    const overwritten = await json(await request(host.routes.get('/password-manager/credential'), 'POST', {
      body: { origin: 'https://import.example', username: 'imported' },
    }))
    assert.equal(overwritten.body.credential.password, 'changed')

    const manual = await json(await request(importRoute, 'POST', {
      body: { usernameLines: 'https://manual.example alice\nnot-a-line\n' },
    }))
    assert.equal(manual.status, 200)
    assert.deepEqual(manual.body.summary, {
      totalRows: 2, created: 1, updated: 0, unchanged: 0, skippedExisting: 0,
      invalid: 1, duplicates: 0, passwordless: 1, entryCount: 4,
    })
    const noManualMatches = await json(await request(host.routes.get('/password-manager/matches'), 'GET', {
      query: 'origin=https%3A%2F%2Fmanual.example',
    }))
    assert.deepEqual(noManualMatches.body.matches, [])

    const badFormat = await json(await request(importRoute, 'POST', { body: { csv: 'foo\nbar' } }))
    assert.equal(badFormat.status, 400)
    assert.equal(badFormat.body.code, 'import-format')
    const badBoolean = await json(await request(importRoute, 'POST', {
      body: { csv: secondCsv, overwriteExisting: 'yes' },
    }))
    assert.equal(badBoolean.status, 400)
    assert.equal(badBoolean.body.code, 'invalid-input')
  } finally {
    host.dispose()
    await rm(folder, { recursive: true, force: true })
  }
})

test('import-chrome accepts a body larger than the normal 64 KiB JSON limit', async () => {
  const folder = await mkdtemp(join(tmpdir(), 'dsh-pm-import-big-'))
  const host = makeHost({ vaultDir: folder, autoFillSingle: true, savePrompts: true })
  try {
    const lines = Array.from({ length: 2000 }, () => 'https://bulk.example,user,secret,' + 'x'.repeat(40))
    const csv = `url,username,password,note\r\n${lines.join('\r\n')}\r\n`
    assert.ok(Buffer.byteLength(JSON.stringify({ csv })) > 64 * 1024)
    const imported = await json(await request(host.routes.get('/password-manager/import-chrome'), 'POST', {
      body: { csv },
    }))
    assert.equal(imported.status, 200)
    assert.equal(imported.body.summary.created, 1)
    assert.equal(imported.body.summary.duplicates, 1999)
    assert.equal(imported.body.summary.entryCount, 1)
  } finally {
    host.dispose()
    await rm(folder, { recursive: true, force: true })
  }
})

function makeHostWithCredentials(vaultDir, credentials) {
  // Reuse makeHost but swap the credential store with the shared one.
  const routes = new Map()
  const cleanups = []
  const webServer = {
    register(route) {
      routes.set(route.path, route)
      return () => { routes.delete(route.path) }
    },
  }
  const configHolder = { value: { vaultDir, autoFillSingle: true, savePrompts: true }, fail: false }
  const editor = {
    async edit(_entry, change) {
      if (configHolder.fail) throw new Error('rejected')
      configHolder.value = change({ ...configHolder.value })
    },
  }
  const child = {
    webServer,
    effect(fn) {
      const dispose = fn()
      if (typeof dispose === 'function') cleanups.push(dispose)
    },
  }
  const ctx = {
    credentials,
    fiber: { entry: {} },
    get(name) {
      if (name === 'configEditor') return editor
      if (name === 'webServer') return webServer
      return undefined
    },
    inject(names, callback) {
      if (names.includes('webServer')) callback(child)
    },
  }
  apply(ctx, configHolder.value)
  return { routes, dispose() { for (const cleanup of cleanups) cleanup() } }
}
