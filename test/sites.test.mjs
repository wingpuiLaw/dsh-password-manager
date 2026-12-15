import test from 'node:test'
import assert from 'node:assert/strict'
import { SiteInputError, isHttpOrigin, normalizeOrigin, originOfUrl } from '../lib/sites.js'

test('normalizeOrigin accepts full URLs and stores only the origin', () => {
  assert.equal(normalizeOrigin('https://example.com/login?next=/'), 'https://example.com')
  assert.equal(normalizeOrigin('http://localhost:3000/sign-in'), 'http://localhost:3000')
  assert.equal(normalizeOrigin('example.com/account'), 'https://example.com')
  assert.equal(normalizeOrigin('  EXAMPLE.com  '), 'https://example.com')
  assert.equal(normalizeOrigin('https://example.com:443/'), 'https://example.com')
  assert.equal(normalizeOrigin('//example.com/path'), 'https://example.com')
})

test('normalizeOrigin rejects unsafe and malformed addresses', () => {
  for (const value of ['', '   ', 'ftp://example.com', 'javascript:alert(1)', 'file:///c:/secret',
    'https://user:pass@example.com', 'http://', 'https://exa mple.com']) {
    assert.throws(() => normalizeOrigin(value), SiteInputError, `expected rejection for ${JSON.stringify(value)}`)
  }
})

test('isHttpOrigin accepts only canonical origins', () => {
  assert.equal(isHttpOrigin('https://example.com'), true)
  assert.equal(isHttpOrigin('http://127.0.0.1:8080'), true)
  assert.equal(isHttpOrigin('https://example.com/'), false)
  assert.equal(isHttpOrigin('https://example.com/login'), false)
  assert.equal(isHttpOrigin('file:///tmp'), false)
  assert.equal(isHttpOrigin('javascript:alert(1)'), false)
})

test('originOfUrl ignores non-web and malformed URLs', () => {
  assert.equal(originOfUrl('https://example.com/a'), 'https://example.com')
  assert.equal(originOfUrl('about:blank'), undefined)
  assert.equal(originOfUrl('not a url'), undefined)
})
