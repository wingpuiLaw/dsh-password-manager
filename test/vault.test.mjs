import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import {
  CREDENTIAL_KEY,
  VAULT_FILE,
  VaultConflictError,
  VaultError,
  VaultInputError,
  VaultStore,
  defaultVaultDirectory,
  resolveVaultDirectory,
} from '../lib/vault.js'

function memoryCredentials(initial = {}) {
  const records = new Map(Object.entries(initial))
  return {
    records,
    async readRecord(key) {
      return records.get(key)
    },
    async modifyRecord(key, mutate) {
      const next = await mutate(records.get(key))
      if (next !== undefined) records.set(key, next)
      return records.get(key)
    },
  }
}

async function makeFolder() {
  return mkdtemp(join(tmpdir(), 'dsh-password-manager-test-'))
}

async function createStore(directory, credentials = memoryCredentials()) {
  return { store: new VaultStore({ directory, credentials }), credentials }
}

async function credential(store, origin, username) {
  return store.credentialForOriginUsername(origin, username)
}

async function usernames(store, origin) {
  return (await store.matchesForOrigin(origin)).map(entry => entry.username)
}

test('saves an encrypted login, hides passwords in metadata, and reloads it', async () => {
  const directory = await makeFolder()
  try {
    const { store, credentials } = await createStore(directory)
    const result = await store.saveCredential({
      origin: 'https://example.com/login',
      username: ' alice ',
      password: 'correct horse battery staple',
    })
    assert.equal(result.action, 'created')
    assert.equal(result.entry.origin, 'https://example.com')
    assert.equal(result.entry.username, 'alice')
    assert.equal('password' in result.entry, false)

    const metadata = await store.listMetadata()
    assert.equal(metadata.length, 1)
    assert.equal('password' in metadata[0], false)

    const raw = await readFile(join(directory, VAULT_FILE), 'utf8')
    assert.equal(raw.includes('correct horse'), false)
    assert.equal(raw.includes('alice'), false)
    assert.equal(raw.includes('example.com'), false)

    const second = new VaultStore({ directory, credentials })
    const matches = await second.matchesForOrigin('https://example.com')
    assert.deepEqual(matches.map(entry => entry.username), ['alice'])
    assert.equal('password' in matches[0], false)
    const loaded = await credential(second, 'https://example.com', 'alice')
    assert.deepEqual([loaded.username, loaded.password], ['alice', 'correct horse battery staple'])
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('updates the same username and leaves an unchanged password untouched', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'old' })
    const updated = await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'new' })
    assert.equal(updated.action, 'updated')
    assert.equal((await store.listMetadata()).length, 1)
    assert.equal((await credential(store, 'https://example.com', 'alice')).password, 'new')

    const unchanged = await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'new' })
    assert.equal(unchanged.action, 'unchanged')

    const byId = await store.saveCredential({
      id: updated.entry.id,
      origin: 'https://example.com',
      username: 'alice',
      password: '',
    })
    assert.equal(byId.action, 'unchanged')
    assert.equal((await credential(store, 'https://example.com', 'alice')).password, 'new')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('matches credentials by exact origin and supports multiple accounts', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    await store.saveCredential({ origin: 'https://example.com', username: 'bob', password: 'two' })
    await store.saveCredential({ origin: 'https://sub.example.com', username: 'carol', password: 'three' })
    assert.deepEqual((await usernames(store, 'https://example.com')).sort(), ['alice', 'bob'])
    assert.deepEqual(await usernames(store, 'https://other.example'), [])
    await assert.rejects(() => store.matchesForOrigin('https://example.com/path'), VaultInputError)
    await assert.rejects(() => store.credentialForOriginUsername('https://example.com/path', 'alice'), VaultInputError)
    assert.equal(await credential(store, 'https://sub.example.com', 'alice'), undefined)
    assert.equal(await credential(store, 'https://example.com', 'nobody'), undefined)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('deletes one login and keeps the rest', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    const a = await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    await store.saveCredential({ origin: 'https://example.com', username: 'bob', password: 'two' })
    assert.equal(await store.deleteCredential(a.entry.id), true)
    assert.equal(await store.deleteCredential(a.entry.id), false)
    assert.deepEqual((await store.listMetadata()).map(entry => entry.username), ['bob'])
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('refuses to replace a missing key while a vault exists', async () => {
  const directory = await makeFolder()
  try {
    const { store, credentials } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    const before = credentials.records.get(CREDENTIAL_KEY)
    credentials.records.delete(CREDENTIAL_KEY)

    const second = new VaultStore({ directory, credentials })
    await assert.rejects(
      () => second.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'two' }),
      error => error instanceof VaultError && error.code === 'key-missing',
    )
    assert.equal(credentials.records.has(CREDENTIAL_KEY), false)
    // The old file is untouched and still opens with the original key.
    credentials.records.set(CREDENTIAL_KEY, before)
    assert.equal((await credential(new VaultStore({ directory, credentials }), 'https://example.com', 'alice')).password, 'one')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('rejects a tampered vault instead of returning data', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    const path = join(directory, VAULT_FILE)
    const document = JSON.parse(await readFile(path, 'utf8'))
    const data = Buffer.from(document.data, 'base64')
    data[data.length - 1] ^= 0x01
    document.data = data.toString('base64')
    await writeFile(path, JSON.stringify(document), 'utf8')
    await assert.rejects(
      () => store.credentialForOriginUsername('https://example.com', 'alice'),
      error => error instanceof VaultError && error.code === 'vault-unreadable',
    )
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('a blank manual edit is refused while an edit by id keeps the old password', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    const created = await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    await assert.rejects(
      () => store.saveCredential({ origin: 'https://example.com', username: 'bob', password: '' }),
      VaultInputError,
    )
    await store.saveCredential({ id: created.entry.id, origin: 'https://example.com', username: 'alice-2', password: '' })
    const entry = await credential(store, 'https://example.com', 'alice-2')
    assert.equal(entry.username, 'alice-2')
    assert.equal(entry.password, 'one')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('duplicate (origin, username) is refused when editing another login', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    const bob = await store.saveCredential({ origin: 'https://example.com', username: 'bob', password: 'two' })
    await assert.rejects(
      () => store.saveCredential({ id: bob.entry.id, origin: 'https://example.com', username: 'alice', password: 'x' }),
      VaultConflictError,
    )
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('moves a vault into an empty folder only after configuration persists', async () => {
  const source = await makeFolder()
  const target = await makeFolder()
  try {
    const { store } = await createStore(source)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    const result = await store.changeDirectory(target, async (chosen) => {
      assert.equal(chosen, target)
    })
    assert.equal(result.changed, true)
    assert.equal(store.folder, target)
    assert.deepEqual(await readdir(source), [])
    assert.equal((await credential(store, 'https://example.com', 'alice')).password, 'one')
    assert.equal((await readFile(join(target, VAULT_FILE), 'utf8')).includes('alice'), false)
  } finally {
    await rm(source, { recursive: true, force: true })
    await rm(target, { recursive: true, force: true })
  }
})

test('rolls back a moved file when configuration persistence fails', async () => {
  const source = await makeFolder()
  const target = await makeFolder()
  try {
    const { store } = await createStore(source)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    await assert.rejects(
      () => store.changeDirectory(target, async () => { throw new Error('config failed') }),
      /config failed/,
    )
    assert.equal(store.folder, source)
    assert.equal((await credential(store, 'https://example.com', 'alice')).password, 'one')
    assert.deepEqual(await readdir(target), [])
  } finally {
    await rm(source, { recursive: true, force: true })
    await rm(target, { recursive: true, force: true })
  }
})

test('refuses to overwrite an occupied target, but adopts it when the current folder is empty', async () => {
  const first = await makeFolder()
  const second = await makeFolder()
  const empty = await makeFolder()
  try {
    const credentials = memoryCredentials()
    const a = await createStore(first, credentials)
    await a.store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    const b = await createStore(second, credentials)
    await b.store.saveCredential({ origin: 'https://other.example', username: 'bob', password: 'two' })

    await assert.rejects(
      () => a.store.changeDirectory(second, async () => {}),
      error => error instanceof VaultConflictError && error.code === 'target-has-vault',
    )

    const fresh = await createStore(empty, credentials)
    await fresh.store.changeDirectory(second, async () => {})
    assert.equal(fresh.store.folder, second)
    assert.equal((await credential(fresh.store, 'https://other.example', 'bob')).password, 'two')
  } finally {
    await rm(first, { recursive: true, force: true })
    await rm(second, { recursive: true, force: true })
    await rm(empty, { recursive: true, force: true })
  }
})

test('vault folder helpers resolve defaults and reject relative paths', () => {
  assert.equal(resolveVaultDirectory('', '/tmp/fallback'), resolve('/tmp/fallback'))
  assert.equal(resolveVaultDirectory('~/vaults/dsh'), join(process.env.USERPROFILE ?? process.env.HOME, 'vaults', 'dsh'))
  assert.throws(() => resolveVaultDirectory('relative/folder'), VaultInputError)
  assert.equal(defaultVaultDirectory({ DSH_HOME: '/tmp/dsh-home' }), resolve('/tmp/dsh-home', 'password-manager'))
})

test('checkCredential classifies a submitted login without returning stored passwords', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    const created = await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    assert.deepEqual(
      await store.checkCredential({ origin: 'https://example.com/login', username: ' alice ', password: 'one' }),
      { action: 'unchanged', id: created.entry.id },
    )
    assert.deepEqual(
      await store.checkCredential({ origin: 'https://example.com', username: 'alice', password: 'two' }),
      { action: 'update', id: created.entry.id },
    )
    assert.deepEqual(
      await store.checkCredential({ origin: 'https://example.com', username: 'bob', password: 'two' }),
      { action: 'save' },
    )
    await assert.rejects(
      () => store.checkCredential({ origin: 'https://example.com', username: 'alice', password: '' }),
      VaultInputError,
    )
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('writes and deletes do not retain a previous-generation vault copy', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'one' })
    await store.saveCredential({ origin: 'https://example.com', username: 'alice', password: 'two' })
    await store.saveCredential({ origin: 'https://example.com', username: 'bob', password: 'three' })
    assert.deepEqual(await readdir(directory), [VAULT_FILE])
    const first = await usernames(store, 'https://example.com')
    assert.deepEqual(first.sort(), ['alice', 'bob'])
    const id = (await store.matchesForOrigin('https://example.com')).find(entry => entry.username === 'bob').id
    assert.equal(await store.deleteCredential(id), true)
    assert.deepEqual(await readdir(directory), [VAULT_FILE])
    assert.equal((await readFile(join(directory, VAULT_FILE), 'utf8')).includes('three'), false)
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('vault files are limited to 8 MiB on both read and write', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await writeFile(join(directory, VAULT_FILE), 'x'.repeat(8 * 1024 * 1024 + 1), 'utf8')
    await assert.rejects(
      () => store.listMetadata(),
      error => error instanceof VaultError && error.code === 'vault-too-large',
    )
    await rm(join(directory, VAULT_FILE))
    const now = new Date().toISOString()
    const entries = Array.from({ length: 1200 }, (_, index) => ({
      id: `entry-${index}`, origin: 'https://example.com', username: 'u'.repeat(512), password: 'p'.repeat(8192),
      createdAt: now, updatedAt: now,
    }))
    await assert.rejects(
      () => store.writeDocument(join(directory, VAULT_FILE), entries),
      error => error instanceof VaultError && error.code === 'vault-too-large',
    )
    assert.deepEqual(await readdir(directory), [])
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('imports username-only logins and activates them once a password is set', async () => {
  const directory = await makeFolder()
  try {
    const { store, credentials } = await createStore(directory)
    const result = await store.importCredentials([
      { origin: 'https://import.example/login', username: 'alice', password: 'one' },
      { origin: 'https://import.example', username: 'bob', password: '' },
      { origin: 'chrome://settings', username: 'not-imported', password: 'nope' },
    ])
    assert.deepEqual(result, {
      created: 2, updated: 0, unchanged: 0, skippedExisting: 0,
      passwordless: 1, invalid: 1, entryCount: 2, revision: 1,
    })
    const metadata = await store.listMetadata()
    assert.deepEqual(metadata.map(entry => [entry.username, entry.hasPassword]).sort(), [['alice', true], ['bob', false]])
    assert.deepEqual((await store.matchesForOrigin('https://import.example')).map(entry => entry.username), ['alice'])
    assert.equal((await credential(store, 'https://import.example', 'bob')).password, '')
    await assert.rejects(
      () => store.saveCredential({ origin: 'https://import.example', username: 'carol' }),
      error => error instanceof VaultInputError && error.code === 'password-required',
    )
    const bob = metadata.find(entry => entry.username === 'bob')
    const saved = await store.saveCredential({ id: bob.id, origin: 'https://import.example', username: 'bob', password: 'two' })
    assert.equal(saved.action, 'updated')
    assert.equal(saved.entry.hasPassword, true)
    assert.deepEqual((await store.matchesForOrigin('https://import.example')).map(entry => entry.username).sort(), ['alice', 'bob'])
    const reloaded = new VaultStore({ directory, credentials })
    assert.equal((await credential(reloaded, 'https://import.example', 'bob')).password, 'two')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})

test('importCredentials follows the overwrite policy and never erases an existing password', async () => {
  const directory = await makeFolder()
  try {
    const { store } = await createStore(directory)
    await store.importCredentials([
      { origin: 'https://e.example', username: 'alice', password: 'one' },
      { origin: 'https://e.example', username: 'bob', password: '' },
    ])
    const merge = await store.importCredentials([
      { origin: 'https://e.example', username: 'alice', password: 'two' },
      { origin: 'https://e.example', username: 'alice', password: '' },
      { origin: 'https://e.example', username: 'bob', password: 'bob-pass' },
      { origin: 'https://e.example', username: 'alice', password: 'one' },
      { origin: 'https://e.example', username: 'carol', password: '' },
    ])
    assert.equal(merge.created, 1)
    assert.equal(merge.updated, 1)
    assert.equal(merge.unchanged, 1)
    assert.equal(merge.skippedExisting, 2)
    assert.equal(merge.passwordless, 1)
    assert.equal(merge.entryCount, 3)
    assert.equal((await credential(store, 'https://e.example', 'alice')).password, 'one')
    assert.equal((await credential(store, 'https://e.example', 'bob')).password, 'bob-pass')
    assert.equal((await credential(store, 'https://e.example', 'carol')).password, '')
    assert.deepEqual((await store.matchesForOrigin('https://e.example')).map(entry => entry.username).sort(), ['alice', 'bob'])

    const overwrite = await store.importCredentials([
      { origin: 'https://e.example', username: 'alice', password: 'two' },
      { origin: 'https://e.example', username: 'alice', password: '' },
    ], { overwriteExisting: true })
    assert.equal(overwrite.updated, 1)
    assert.equal(overwrite.skippedExisting, 1)
    assert.equal((await credential(store, 'https://e.example', 'alice')).password, 'two')
  } finally {
    await rm(directory, { recursive: true, force: true })
  }
})
