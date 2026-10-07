import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { parseUrl, PAYLOAD_TYPES as T, MAX_INPUT_LENGTH } from './urlParser.js'

const pick = (input, keys) => {
  const r = parseUrl(input)
  return Object.fromEntries(keys.map((k) => [k, r[k]]))
}

describe('required examples', () => {
  test('https://portal.example/login', () => {
    assert.deepEqual(
      pick('https://portal.example/login', ['payloadType', 'isValid', 'scheme', 'hostname', 'port', 'path', 'query', 'fragment', 'username', 'isIP', 'errors']),
      { payloadType: T.WEB_URL, isValid: true, scheme: 'https', hostname: 'portal.example', port: null, path: '/login', query: null, fragment: null, username: null, isIP: false, errors: [] },
    )
  })

  test('http://192.0.2.10/login is an IPv4 host', () => {
    const r = parseUrl('http://192.0.2.10/login')
    assert.equal(r.payloadType, T.WEB_URL)
    assert.equal(r.hostname, '192.0.2.10')
    assert.equal(r.isIP, true)
    assert.equal(r.ipVersion, 4)
    assert.equal(r.isObfuscatedIP, false)
  })

  test('userinfo before @ is NOT the hostname', () => {
    const r = parseUrl('https://campus.example@login.example/verify')
    assert.equal(r.scheme, 'https')
    assert.equal(r.userinfo, 'campus.example')
    assert.equal(r.username, 'campus.example')
    assert.equal(r.hostname, 'login.example')
    assert.equal(r.path, '/verify')
    assert.equal(r.isValid, true)
  })

  test('javascript(1) is malformed (no scheme)', () => {
    const r = parseUrl('javascript(1)')
    assert.equal(r.payloadType, T.MALFORMED)
    assert.equal(r.isValid, false)
    assert.equal(r.scheme, null)
    assert.equal(r.errors.length, 1)
  })

  test('file:///manual.pdf is a non-web URI with no hostname and no errors', () => {
    const r = parseUrl('file:///manual.pdf')
    assert.equal(r.payloadType, T.NON_WEB_URI)
    assert.equal(r.isValid, false)
    assert.equal(r.scheme, 'file')
    assert.equal(r.hostname, null)
    assert.equal(r.path, '/manual.pdf')
    assert.equal(r.extension, 'pdf')
    assert.deepEqual(r.errors, [])
  })

  test('app.apk exposes filename and extension', () => {
    const r = parseUrl('https://unknown.example/download/app.apk')
    assert.equal(r.isValid, true)
    assert.equal(r.path, '/download/app.apk')
    assert.equal(r.filename, 'app.apk')
    assert.equal(r.extension, 'apk')
  })
})

describe('components', () => {
  test('port, query, fragment and params', () => {
    const r = parseUrl('https://Portal.Example:8443/a/b?x=1&redirect=http%3A%2F%2Fevil.example#top')
    assert.equal(r.hostname, 'portal.example') // lowercased
    assert.equal(r.port, 8443)
    assert.equal(r.path, '/a/b')
    assert.equal(r.query, 'x=1&redirect=http%3A%2F%2Fevil.example')
    assert.equal(r.fragment, 'top')
    assert.deepEqual(r.queryParams, [{ key: 'x', value: '1' }, { key: 'redirect', value: 'http://evil.example' }])
  })

  test('scheme is case-insensitive; path case is preserved', () => {
    const r = parseUrl('HTTPS://a.example/Login')
    assert.equal(r.scheme, 'https')
    assert.equal(r.path, '/Login')
  })

  test('no path, query or fragment stay empty/null', () => {
    const r = parseUrl('https://a.example')
    assert.equal(r.path, '')
    assert.equal(r.query, null)
    assert.equal(r.fragment, null)
  })

  test('surrounding whitespace is trimmed but rawInput is kept', () => {
    const r = parseUrl('  https://a.example/x \n')
    assert.equal(r.isValid, true)
    assert.equal(r.rawInput, '  https://a.example/x \n')
    assert.equal(r.input, 'https://a.example/x')
  })

  test('username and password', () => {
    const r = parseUrl('https://alice:secret@a.example/')
    assert.equal(r.username, 'alice')
    assert.equal(r.password, 'secret')
    assert.equal(r.hostname, 'a.example')
  })

  test('the LAST @ separates userinfo from host', () => {
    const r = parseUrl('https://a@b@c.example/')
    assert.equal(r.userinfo, 'a@b')
    assert.equal(r.hostname, 'c.example')
  })

  test('@ in the path does not affect the host', () => {
    const r = parseUrl('https://a.example/x@evil.example')
    assert.equal(r.hostname, 'a.example')
    assert.equal(r.userinfo, null)
  })
})

describe('IP addresses', () => {
  test('IPv6 with port', () => {
    const r = parseUrl('http://[2001:db8::1]:8080/x')
    assert.equal(r.isIP, true)
    assert.equal(r.ipVersion, 6)
    assert.equal(r.hostname, '2001:db8::1')
    assert.equal(r.port, 8080)
    assert.equal(r.isValid, true)
  })

  test('invalid IPv6 is malformed', () => {
    assert.equal(parseUrl('http://[2001:db8::1::2]/').isValid, false)
    assert.equal(parseUrl('http://[::1/').isValid, false)
  })

  for (const [host, ip] of [['2130706433', '127.0.0.1'], ['0x7f.1', '127.0.0.1'], ['0177.0.0.1', '127.0.0.1']]) {
    test(`obfuscated IPv4 ${host} -> ${ip}`, () => {
      const r = parseUrl(`http://${host}/`)
      assert.equal(r.isIP, true)
      assert.equal(r.isObfuscatedIP, true)
      assert.equal(r.ipAddress, ip)
    })
  }

  test('out-of-range octet is not an IP and not a valid host-as-IP', () => {
    assert.equal(parseUrl('http://999.1.1.1/').isIP, false)
  })

  test('a domain that merely contains digits is not an IP', () => {
    assert.equal(parseUrl('http://1234.example/').isIP, false)
  })
})

describe('malformed and edge cases', () => {
  for (const [input, why] of [
    ['', 'empty'],
    ['   ', 'whitespace only'],
    ['example.com/path', 'no scheme'],
    ['//example.com', 'scheme-relative'],
    ['localhost:3000/x', 'host:port without scheme'],
    ['example.com:8080', 'host:port without scheme'],
    ['https://', 'no host'],
    ['https:///path', 'empty host'],
    ['https:example.com', 'missing //'],
    ['https://a.example:99999/', 'port out of range'],
    ['https://a.example:abc/', 'non-numeric port'],
    ['https://exa mple.com/', 'space in host'],
    ['https://a..example/', 'empty label'],
    ['https://a%2fb.example/', 'percent-encoding in host'],
    ['https://a<b>.example/', 'invalid chars'],
  ]) {
    test(`malformed: ${JSON.stringify(input)} (${why})`, () => {
      const r = parseUrl(input)
      assert.equal(r.isValid, false)
      assert.equal(r.payloadType, T.MALFORMED)
      assert.ok(r.errors.length > 0)
    })
  }

  test('non-string input never throws', () => {
    for (const v of [null, undefined, 42, {}, [], () => {}]) {
      const r = parseUrl(v)
      assert.equal(r.payloadType, T.MALFORMED)
      assert.equal(r.rawInput, '')
    }
  })

  test('oversized input is rejected', () => {
    const r = parseUrl('https://a.example/' + 'a'.repeat(MAX_INPUT_LENGTH))
    assert.equal(r.payloadType, T.MALFORMED)
  })

  test('backslashes are read as slashes, with a warning', () => {
    const r = parseUrl('https://login.example\\@evil.example/')
    assert.equal(r.hostname, 'login.example')
    assert.equal(r.warnings.length, 1)
  })

  test('non-web URIs keep their scheme and path', () => {
    for (const [input, scheme, path] of [
      ['javascript:alert(1)', 'javascript', 'alert(1)'],
      ['mailto:a@b.example', 'mailto', 'a@b.example'],
      ['tel:5551234', 'tel', '5551234'],
      ['data:text/html,<b>x</b>', 'data', 'text/html,<b>x</b>'],
      ['ftp://files.example/a.zip', 'ftp', '/a.zip'],
    ]) {
      const r = parseUrl(input)
      assert.equal(r.payloadType, T.NON_WEB_URI, input)
      assert.equal(r.scheme, scheme, input)
      assert.equal(r.path, path, input)
      assert.equal(r.isValid, false, input)
    }
  })

  test('ftp keeps its hostname', () => {
    assert.equal(parseUrl('ftp://files.example/a.zip').hostname, 'files.example')
  })

  test('internationalized hostnames are accepted as text', () => {
    assert.equal(parseUrl('https://m\u00fcnchen.example/').isValid, true)
  })
})

describe('no network access', () => {
  const INPUTS = [
    'https://portal.example/login', 'http://192.0.2.10/login', 'https://campus.example@login.example/verify',
    'javascript(1)', 'file:///manual.pdf', 'https://unknown.example/download/app.apk', 'http://[::1]:80/',
    'mailto:a@b.example', '', 'not a url at all',
  ]

  test('runtime tripwires: network globals and URL are never touched while parsing', () => {
    const names = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'Image', 'URL']
    const originals = Object.fromEntries(names.map((n) => [n, Object.getOwnPropertyDescriptor(globalThis, n)]))
    let touched = []
    for (const n of names) {
      Object.defineProperty(globalThis, n, {
        configurable: true,
        get() { touched.push(n); throw new Error(`${n} must not be used by the parser`) },
      })
    }
    try {
      for (const input of INPUTS) parseUrl(input)
    } finally {
      for (const n of names) {
        if (originals[n]) Object.defineProperty(globalThis, n, originals[n])
        else delete globalThis[n]
      }
    }
    assert.deepEqual(touched, [])
  })

  test('source guard: parser files contain no network or navigation APIs', () => {
    const files = ['./urlParser.js', '../utils/ipAddress.js', '../utils/hostname.js']
    const banned = /\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|navigator|location|document|window|new\s+URL|node:(net|dns|http|https|tls|dgram)|require)\b|\bimport\s*\(/
    for (const f of files) {
      const code = readFileSync(new URL(f, import.meta.url), 'utf8')
        .replace(/\/\/.*$/gm, '') // ignore comments
      assert.doesNotMatch(code, banned, `${f} uses a banned API`)
      const imports = [...code.matchAll(/^\s*import\s.*?from\s+['"](.+?)['"]/gm)].map((m) => m[1])
      assert.ok(imports.every((p) => p.startsWith('.')), `${f} may only import local files`)
    }
  })

  test('result is a plain JSON-serializable object', () => {
    const r = parseUrl('https://a.example/x?y=1')
    assert.deepEqual(JSON.parse(JSON.stringify(r)), r)
  })
})

test('percent-encoding in userinfo is allowed and the host is still correct', () => {
  const r = parseUrl('https://a.example%2f@b.example/')
  assert.equal(r.userinfo, 'a.example%2f')
  assert.equal(r.hostname, 'b.example')
  assert.equal(r.isValid, true)
})
