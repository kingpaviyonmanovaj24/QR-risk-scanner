// LOCAL URL / PAYLOAD PARSER (Module 2)
//
// Treats the input strictly as TEXT. It is a hand-written RFC 3986 splitter:
// no `new URL()`, no fetch/XHR/WebSocket, no DNS, no imports that touch the
// network. It only slices strings and returns a plain object. It does NOT
// score risk; that is the job of the rule engine in later modules.
import { parseIPv4, isValidIPv6 } from '../utils/ipAddress.js'
import { checkHostname } from '../utils/hostname.js'

export const PAYLOAD_TYPES = Object.freeze({
  WEB_URL: 'web_url',
  NON_WEB_URI: 'non_web_uri',
  MALFORMED: 'malformed',
})

export const MAX_INPUT_LENGTH = 8192
const WEB_SCHEMES = new Set(['http', 'https'])

function emptyResult(rawInput) {
  return {
    rawInput,
    input: '',            // trimmed text actually parsed
    payloadType: PAYLOAD_TYPES.MALFORMED,
    isValid: false,       // true only for a well-formed web URL
    scheme: null,
    userinfo: null,       // raw text before the last "@" in the authority
    username: null,
    password: null,
    hostname: null,       // lowercased; never includes userinfo or port
    isIP: false,
    ipVersion: null,      // 4 | 6 | null
    ipAddress: null,      // normalized form (IPv4 only)
    isObfuscatedIP: false, // e.g. 2130706433, 0x7f.1, 0177.0.0.1
    labels: [],           // hostname split on "."
    port: null,           // number, or null when absent
    path: null,           // raw, un-normalized ("" when absent)
    query: null,          // text after "?" (null when no "?")
    queryParams: [],      // [{ key, value }] percent-decoded when possible
    fragment: null,       // text after "#" (null when no "#")
    filename: null,       // last path segment, if any
    extension: null,      // lowercase, no dot
    errors: [],
    warnings: [],
  }
}

function safeDecode(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')) } catch { return s }
}

function parseQueryParams(query) {
  if (!query) return []
  return query.split('&').filter(Boolean).map((pair) => {
    const eq = pair.indexOf('=')
    const key = eq === -1 ? pair : pair.slice(0, eq)
    const value = eq === -1 ? '' : pair.slice(eq + 1)
    return { key: safeDecode(key), value: safeDecode(value) }
  })
}

// authority = [ userinfo "@" ] host [ ":" port ]
function parseAuthority(authority, r, hostRequired) {
  // Browsers treat the LAST "@" as the userinfo/host separator.
  const at = authority.lastIndexOf('@')
  if (at !== -1) {
    r.userinfo = authority.slice(0, at)
    const colon = r.userinfo.indexOf(':')
    r.username = colon === -1 ? r.userinfo : r.userinfo.slice(0, colon)
    r.password = colon === -1 ? null : r.userinfo.slice(colon + 1)
  }
  const hostPort = authority.slice(at + 1)

  let host
  let portText = null
  let bracketed = false
  if (hostPort.startsWith('[')) {
    const close = hostPort.indexOf(']')
    if (close === -1) { r.errors.push('IPv6 address is missing a closing "]".'); return }
    bracketed = true
    host = hostPort.slice(1, close)
    const after = hostPort.slice(close + 1)
    if (after !== '') {
      if (after[0] === ':') portText = after.slice(1)
      else { r.errors.push('Unexpected text after the IPv6 address.'); return }
    }
  } else {
    const colon = hostPort.indexOf(':')
    host = colon === -1 ? hostPort : hostPort.slice(0, colon)
    portText = colon === -1 ? null : hostPort.slice(colon + 1)
  }

  if (portText !== null && portText !== '') {
    const n = /^\d+$/.test(portText) ? Number(portText) : NaN
    if (Number.isInteger(n) && n <= 65535) r.port = n
    else r.errors.push(`Port "${portText.slice(0, 10)}" is not a number from 0 to 65535.`)
  }

  host = host.toLowerCase()
  if (host === '') {
    if (hostRequired) r.errors.push('Hostname is empty.') // e.g. file:/// legitimately has none
    return
  }
  r.hostname = host

  if (bracketed) {
    r.isIP = true
    r.ipVersion = 6
    if (!isValidIPv6(host)) r.errors.push('IPv6 address is not valid.')
    return
  }
  const v4 = parseIPv4(host)
  if (v4) {
    r.isIP = true
    r.ipVersion = 4
    r.ipAddress = v4.address
    r.isObfuscatedIP = !v4.standard
    r.labels = host.split('.')
    return
  }
  const { labels, errors } = checkHostname(host)
  r.labels = labels
  r.errors.push(...errors)
}

function setPathParts(r) {
  const segment = r.path.slice(r.path.lastIndexOf('/') + 1)
  if (!segment) return
  r.filename = segment
  const dot = segment.lastIndexOf('.')
  if (dot !== -1 && dot < segment.length - 1) r.extension = segment.slice(dot + 1).toLowerCase()
}

/**
 * Parses arbitrary text. Never throws and never performs I/O.
 * @param {unknown} rawInput
 * @returns {ReturnType<typeof emptyResult>}
 */
export function parseUrl(rawInput) {
  const r = emptyResult(typeof rawInput === 'string' ? rawInput : '')

  if (typeof rawInput !== 'string') { r.errors.push('Input must be text.'); return r }
  if (rawInput.length > MAX_INPUT_LENGTH) { r.errors.push(`Input is longer than ${MAX_INPUT_LENGTH} characters.`); return r }

  const text = rawInput.trim()
  r.input = text
  if (text === '') { r.errors.push('Input is empty.'); return r }

  // 1. Scheme
  const m = /^([A-Za-z][A-Za-z0-9+.-]*):/.exec(text)
  if (!m) { r.errors.push('No scheme found (expected something like "https:").'); return r }
  const scheme = m[1].toLowerCase()
  let rest = text.slice(m[0].length)

  // "example.com:8080/x" or "localhost:3000" would read as a scheme; it is a host:port without a scheme.
  if ((scheme.includes('.') || scheme === 'localhost') && /^\d{1,5}([/?#]|$)/.test(rest)) {
    r.errors.push('No scheme found: this looks like host:port.')
    return r
  }
  r.scheme = scheme
  const isWeb = WEB_SCHEMES.has(scheme)

  // Browsers treat "\" as "/" in http(s) URLs, so we must read it the same way.
  if (isWeb && rest.includes('\\')) {
    rest = rest.replace(/\\/g, '/')
    r.warnings.push('Backslashes were read as "/", as browsers do for web links.')
  }
  // eslint-disable-next-line no-control-regex -- rejecting control characters is the point
  if (isWeb && /[\s\u0000-\u001f\u007f]/.test(text)) r.errors.push('Web link contains whitespace or control characters.')

  // 2. Authority, then fragment, query and path
  let authority = null
  if (rest.startsWith('//')) {
    const end = rest.slice(2).search(/[/?#]/)
    authority = end === -1 ? rest.slice(2) : rest.slice(2, 2 + end)
    rest = rest.slice(2 + authority.length)
  } else if (isWeb) {
    r.errors.push(`Web link must start with "${scheme}://".`)
  }

  const hash = rest.indexOf('#')
  if (hash !== -1) { r.fragment = rest.slice(hash + 1); rest = rest.slice(0, hash) }
  const qm = rest.indexOf('?')
  if (qm !== -1) { r.query = rest.slice(qm + 1); rest = rest.slice(0, qm) }
  r.path = rest
  r.queryParams = parseQueryParams(r.query)
  setPathParts(r)

  if (authority !== null) parseAuthority(authority, r, isWeb)
  else if (isWeb) r.errors.push('Hostname is missing.')

  // 3. Classify
  if (isWeb) {
    r.isValid = r.errors.length === 0
    r.payloadType = r.isValid ? PAYLOAD_TYPES.WEB_URL : PAYLOAD_TYPES.MALFORMED
  } else {
    r.payloadType = PAYLOAD_TYPES.NON_WEB_URI
  }
  return r
}
