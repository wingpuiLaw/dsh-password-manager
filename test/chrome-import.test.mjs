import test from 'node:test'
import assert from 'node:assert/strict'
import { MAX_IMPORT_ROWS, parseChromeCsv, parseUsernameLines } from '../lib/chrome-import.js'

test('parses a Chrome CSV with BOM, CRLF, quoted fields, embedded newlines, and extra columns', () => {
  const csv = '\uFEFFname,url,username,password,note,date_created,date_modified\r\n'
    + 'Example,https://example.com/login,alice,"p@ss, ""quoted""",a note,2025-01-01,2025-01-02\r\n'
    + 'Example,https://sub.example.com/a,bob,"line1\nline2",,,\r\n'
    + 'Android,android://abc,carol,android-pass,,,\r\n'
    + 'NoScheme,example.org/path,dave,secret,,,\r\n'
    + 'EmptyPass,https://example.org,erin,,,\r\n'
  const result = parseChromeCsv(csv)
  assert.deepEqual(result.entries, [
    { origin: 'https://example.com', username: 'alice', password: 'p@ss, "quoted"' },
    { origin: 'https://sub.example.com', username: 'bob', password: 'line1\nline2' },
    { origin: 'https://example.org', username: 'dave', password: 'secret' },
    { origin: 'https://example.org', username: 'erin', password: '' },
  ])
  assert.equal(result.totalRows, 5)
  assert.equal(result.invalidRows, 1)
  assert.equal(result.duplicateRows, 0)
})

test('matches columns by header name and accepts alternate header labels', () => {
  const reordered = parseChromeCsv('username,url,password\r\nbob,https://b.example/login,secret\r\n')
  assert.deepEqual(reordered.entries, [{ origin: 'https://b.example', username: 'bob', password: 'secret' }])
  const chinese = parseChromeCsv('网址,用户名,密码\r\nhttps://c.example,小明,密钥\r\n')
  assert.deepEqual(chinese.entries, [{ origin: 'https://c.example', username: '小明', password: '密钥' }])
  const usernameOnlyHeader = parseChromeCsv('url,username\r\nhttps://d.example,dana\r\n')
  assert.deepEqual(usernameOnlyHeader.entries, [{ origin: 'https://d.example', username: 'dana', password: '' }])
})

test('onlyUsernames ignores the password column', () => {
  const result = parseChromeCsv('url,username,password\nhttps://a.example,alice,secret\n', { onlyUsernames: true })
  assert.deepEqual(result.entries, [{ origin: 'https://a.example', username: 'alice', password: '' }])
  assert.equal(result.invalidRows, 0)
})

test('duplicate rows keep the last non-empty password and never let an empty row erase one', () => {
  const result = parseChromeCsv('url,username,password\n'
    + 'https://dup.example,a,one\n'
    + 'https://dup.example,a,\n'
    + 'https://dup.example,a,two\n'
    + 'https://empty.example,a,\n'
    + 'https://empty.example,a,\n')
  assert.deepEqual(result.entries, [
    { origin: 'https://dup.example', username: 'a', password: 'two' },
    { origin: 'https://empty.example', username: 'a', password: '' },
  ])
  assert.equal(result.totalRows, 5)
  assert.equal(result.duplicateRows, 3)
})

test('rejects CSVs without the required url and username columns', async () => {
  for (const text of ['', 'foo\nbar', 'url,password\nhttps://a.example,secret\n', 'https://a.example,a,secret\n']) {
    await assert.rejects(
      async () => parseChromeCsv(text),
      error => error.code === 'import-format',
    )
  }
})

test('rejects over-long imports and too many rows', () => {
  assert.throws(
    () => parseChromeCsv(`url,username,password\r\n${'x'.repeat(9 * 1024 * 1024)}`),
    error => error.code === 'import-too-large',
  )
  const rows = Array.from({ length: MAX_IMPORT_ROWS + 1 }, (_, index) => `https://a.example,user-${index},secret`).join('\r\n')
  assert.throws(
    () => parseChromeCsv(`url,username,password\r\n${rows}`),
    error => error.code === 'import-too-many-rows',
  )
})

test('parses the manual username fallback with spaces or tabs', () => {
  const result = parseUsernameLines('https://a.example alice\n\nhttps://b.example\tbob with space\n'
    + 'no-separator\nhttps://c.example 小明\nhttps://a.example alice\n')
  assert.deepEqual(result.entries, [
    { origin: 'https://a.example', username: 'alice', password: '' },
    { origin: 'https://b.example', username: 'bob with space', password: '' },
    { origin: 'https://c.example', username: '小明', password: '' },
  ])
  assert.equal(result.totalRows, 5)
  assert.equal(result.invalidRows, 1)
  assert.equal(result.duplicateRows, 1)
})
