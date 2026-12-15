/**
 * Website origin parsing shared by the Host vault and its tests.
 *
 * A saved login is keyed by an HTTP(S) origin: scheme, host, and port. Paths,
 * query strings, fragments, and credentials never enter the vault.
 */

/** Longest origin stored or accepted from a browser. */
export const MAX_ORIGIN_LENGTH = 2048

/** A website address the user can correct. */
export class SiteInputError extends Error {
  constructor(message) {
    super(message)
    this.name = 'SiteInputError'
    this.code = 'invalid-origin'
    this.status = 400
  }
}

/**
 * Normalize user input to a single HTTP(S) origin.
 *
 * A value without a scheme is treated as HTTPS, matching address-bar behavior.
 * Full URLs are accepted; their path is dropped.
 *
 * @param {string} raw - address typed by the user.
 * @returns {string} the serialized origin.
 * @throws {SiteInputError} when the value is not an HTTP(S) address.
 */
export function normalizeOrigin(raw) {
  if (typeof raw !== 'string') {
    throw new SiteInputError('Website must be a URL such as https://example.com.')
  }
  let value = raw.trim()
  if (value.length === 0) {
    throw new SiteInputError('Enter a website such as https://example.com.')
  }
  if (value.length > 8192) {
    throw new SiteInputError('The website address is too long.')
  }
  // A leading // inherits the DSH scheme if it is not repaired; treat it as a
  // bare host candidate rather than accepting a protocol-relative URL.
  if (value.startsWith('//')) value = value.slice(2)
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = `https://${value}`
  let url
  try {
    url = new URL(value)
  } catch {
    throw new SiteInputError('Enter a valid website address such as https://example.com.')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new SiteInputError('Only http:// and https:// websites can be saved.')
  }
  if (url.username !== '' || url.password !== '') {
    throw new SiteInputError('Remove the username and password from the website address.')
  }
  if (url.hostname === '') {
    throw new SiteInputError('Enter a valid website address such as https://example.com.')
  }
  const origin = url.origin
  if (origin.length > MAX_ORIGIN_LENGTH) {
    throw new SiteInputError('The website origin is too long.')
  }
  return origin
}

/**
 * Whether a value is already exactly an HTTP(S) origin.
 *
 * @param {unknown} value - candidate, usually read from a request or vault.
 * @returns {value is string} true when the value is a safe, canonical origin.
 */
export function isHttpOrigin(value) {
  if (typeof value !== 'string' || value.length > MAX_ORIGIN_LENGTH) return false
  try {
    const url = new URL(value)
    return (url.protocol === 'http:' || url.protocol === 'https:')
      && url.username === ''
      && url.password === ''
      && url.origin === value
  } catch {
    return false
  }
}

/**
 * Extract the origin of a page URL without throwing.
 *
 * @param {unknown} value - page URL.
 * @returns {string | undefined} HTTP(S) origin, or undefined for non-web pages.
 */
export function originOfUrl(value) {
  if (typeof value !== 'string') return undefined
  try {
    const url = new URL(value)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
    return url.origin
  } catch {
    return undefined
  }
}

/**
 * Human-readable host for an origin, used only in copy that already knows the
 * value came from the vault.
 *
 * @param {string} origin - canonical HTTP(S) origin.
 * @returns {string} host and optional port.
 */
export function hostOfOrigin(origin) {
  try {
    return new URL(origin).host
  } catch {
    return origin
  }
}
