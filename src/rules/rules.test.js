import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { parseUrl } from '../services/urlParser.js'
import { rules } from './index.js'
import { RULE_DEFS, SEVERITY, createFinding } from './ruleDefinitions.js'
import { REFERENCE_DOMAINS } from '../data/referenceDomains.js'

const rule = (id) => rules.find((r) => r.id === id)
const run = (id, input) => rule(id).evaluate(parseUrl(input))

function assertShape(f, id, severity) {
  const standard = ['category', 'evidence', 'explanation', 'ruleId', 'severity', 'title']
  // Look-alike findings (R05/R06) also carry structured `details` for the UI.
  assert.deepEqual(Object.keys(f).sort(), 'details' in f ? [...standard, 'details'].sort() : standard)
  assert.equal(f.ruleId, id)
  // R10 names the extension in its title ("APK file extension detected"); every other rule uses its default.
  if (id === 'R10') assert.match(f.title, /^[A-Z0-9]+ file extension detected$/)
  else assert.equal(f.title, RULE_DEFS[id].title)
  assert.equal(f.severity, severity ?? RULE_DEFS[id].severity)
  assert.ok(typeof f.evidence === 'string' && f.evidence.length > 0, 'evidence')
  assert.ok(typeof f.explanation === 'string' && f.explanation.length > 0, 'explanation')
}
/** Expect exactly one finding of the rule for this input. */
function one(id, input, severity) {
  const out = run(id, input)
  assert.equal(out.length, 1, `${id} on ${JSON.stringify(input)} gave ${out.length} findings`)
  assertShape(out[0], id, severity)
  return out[0]
}
const none = (id, input) => assert.deepEqual(run(id, input), [], `${id} should not fire on ${JSON.stringify(input)}`)

describe('registry', () => {
  test('R01-R11 are registered once, in order; R12 is the engine escalation', () => {
    assert.deepEqual(rules.map((r) => r.id), ['R01', 'R02', 'R03', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10', 'R11'])
    assert.deepEqual(Object.keys(RULE_DEFS), [...rules.map((r) => r.id), 'R12'])
  })
  test('createFinding rejects unknown rules and severities a rule does not allow', () => {
    assert.throws(() => createFinding('R99', { evidence: 'x', explanation: 'y' }))
    assert.throws(() => createFinding('R01', { evidence: 'x', explanation: 'y', severity: SEVERITY.SUSPICIOUS }))
    assert.throws(() => createFinding('R01', { explanation: 'y' }))
  })
})

describe('R01 malformed or unsupported URL (REVIEW)', () => {
  for (const input of ['javascript(1)', '', 'example.com/path', 'https://', 'https://a.example:99999/', 'localhost:3000']) {
    test(`fires on ${JSON.stringify(input)}`, () => one('R01', input, SEVERITY.REVIEW))
  }
  test('evidence quotes the parser error', () => assert.match(one('R01', 'example.com/path').evidence, /No scheme/))
  test('browser-reinterpreted backslashes are reported', () => assert.match(one('R01', 'https://login.example\\@evil.example/').evidence, /Backslashes/))
  test('does not fire on well-formed or non-web URIs', () => {
    none('R01', 'https://portal.example/login')
    none('R01', 'file:///manual.pdf')
  })
})

describe('R02 unusual or non-web scheme (REVIEW)', () => {
  for (const input of ['file:///manual.pdf', 'mailto:a@b.example', 'ftp://files.example/a.zip', 'tel:5551234', 'market://details?id=x']) {
    test(`fires on ${input}`, () => one('R02', input, SEVERITY.REVIEW))
  }
  test('evidence names the scheme', () => assert.match(one('R02', 'ftp://files.example/a.zip').evidence, /"ftp:"/))
  test('common non-link formats get a specific explanation (evidence and severity unchanged)', () => {
    assert.match(one('R02', 'WIFI:T:WPA;S:Net;P:pw;;', SEVERITY.REVIEW).explanation, /Wi-Fi network details/)
    assert.match(one('R02', 'BEGIN:VCARD').explanation, /contact or calendar card/)
    assert.match(one('R02', 'geo:13.0827,80.2707').explanation, /map location/)
    assert.match(one('R02', 'BEGIN:VCARD').evidence, /"begin:" is not http or https/)
  })
  test('does not fire on http(s), active schemes (R11) or malformed text', () => {
    for (const input of ['https://a.example/', 'http://a.example/', 'javascript:alert(1)', 'data:text/html,x', 'javascript(1)']) none('R02', input)
  })
})

describe('R03 userinfo / @ detected (SUSPICIOUS)', () => {
  test('fires and names the real host', () => {
    const f = one('R03', 'https://campus.example@login.example/verify', SEVERITY.SUSPICIOUS)
    assert.match(f.evidence, /campus\.example/)
    assert.match(f.evidence, /real host is "login\.example"/)
    assert.match(f.evidence, /looks like a domain/)
  })
  test('fires on username:password', () => one('R03', 'https://alice:secret@a.example/', SEVERITY.SUSPICIOUS))
  test('does not fire on @ in path or in non-hierarchical URIs', () => {
    none('R03', 'https://a.example/x@evil.example')
    none('R03', 'mailto:a@b.example')
    none('R03', 'https://a.example/?email=a@b.example')
  })
})

describe('R04 IP-address hostname (REVIEW)', () => {
  test('IPv4', () => assert.match(one('R04', 'http://192.0.2.10/login', SEVERITY.REVIEW).evidence, /IPv4 address "192\.0\.2\.10"/))
  test('IPv6', () => assert.match(one('R04', 'http://[2001:db8::1]/').evidence, /IPv6/))
  test('obfuscated IPv4 shows the real address', () => {
    for (const host of ['2130706433', '0x7f.1', '0177.0.0.1']) assert.match(one('R04', `http://${host}/`).evidence, /non-standard form.*127\.0\.0\.1/)
  })
  test('does not fire on domain names', () => {
    none('R04', 'https://portal.example/')
    none('R04', 'http://1234.example/')
  })
})

describe('R05 look-alike hostname (REVIEW / SUSPICIOUS)', () => {
  test('digit-for-letter swap is SUSPICIOUS', () => {
    assert.match(one('R05', 'https://paypa1.example/signin', SEVERITY.SUSPICIOUS).evidence, /"paypa1".*"paypal"/)
    one('R05', 'https://g00gle-support.example/', SEVERITY.SUSPICIOUS)
    one('R05', 'https://arnazon.example/', SEVERITY.SUSPICIOUS) // rn looks like m
  })
  test('one-character typo is REVIEW', () => {
    assert.match(one('R05', 'https://paypl.example/', SEVERITY.REVIEW).evidence, /one character away from "paypal"/)
    assert.match(one('R05', 'https://googel.example/', SEVERITY.REVIEW).evidence, /one character away from "google"/) // transposition
  })
  test('brand as subdomain or inside a longer name is REVIEW', () => {
    assert.match(one('R05', 'https://paypal.com.account-check.example/', SEVERITY.REVIEW).evidence, /subdomain/)
    one('R05', 'https://login-paypal.example/', SEVERITY.REVIEW)
    one('R05', 'https://paypal.xyz/', SEVERITY.REVIEW)
    assert.match(one('R05', 'https://paypall.example/', SEVERITY.REVIEW).evidence, /contains "paypal"/)
  })
  test('evidence states the registered domain and that ownership was not checked', () => {
    const f = one('R05', 'https://paypal.com.account-check.example/')
    assert.match(f.evidence, /account-check\.example/)
    assert.match(f.explanation, /ownership of the domain was not checked/)
  })
  describe('configured reference domains (T04)', () => {
    test('T04: campu5.example resembles campus.example', () => {
      const [f, ...rest] = run('R05', 'https://campu5.example/form')
      assert.equal(rest.length, 0)
      assertShape(f, 'R05', SEVERITY.REVIEW)
      assert.equal(f.title, 'Possible look-alike hostname')
      assert.equal(f.evidence, 'Hostname campu5.example resembles the configured reference domain campus.example.')
      assert.equal(f.explanation, 'A character substitution (s \u2192 5) was detected. This may indicate a look-alike hostname, but does not prove that the domain is malicious.')
    })
    test('other substitutions and several swaps are described', () => {
      assert.match(one('R05', 'https://p0rtal.example/').explanation, /\(o \u2192 0\)/)
      assert.match(one('R05', 'https://p0rta1.example/').explanation, /\(o \u2192 0, l \u2192 1\)/)
    })
    test('the look-alike is also caught under a subdomain or with a path', () => one('R05', 'https://login.campu5.example/a/b?c=d'))
    test('the reference domains themselves and their subdomains do not fire', () => {
      for (const input of ['https://campus.example/form', 'https://www.campus.example/', 'https://portal.example/login']) none('R05', input)
    })
    test('a different suffix or an unrelated name does not fire', () => {
      for (const input of ['https://campu5.org/', 'https://campuses.example/', 'https://unknown.example/']) none('R05', input)
    })
    test('uses only the local list', () => assert.deepEqual([...REFERENCE_DOMAINS], ['campus.example', 'portal.example', 'college.example']))
  })
  test('does not fire on the brand\'s own domains, country domains or unrelated hosts', () => {
    for (const input of ['https://www.paypal.com/signin', 'https://paypal.com/', 'https://accounts.google.com/', 'https://google.de/', 'https://applebees.example/', 'https://portal.example/', 'http://192.0.2.10/', 'https://myaccount.google.co.in/']) none('R05', input)
  })
})

describe('R06 Unicode confusable (REVIEW)', () => {
  test('punycode label is decoded and mixed scripts are explained', () => {
    const f = one('R06', 'https://xn--pypal-4ve.example/', SEVERITY.REVIEW)
    assert.match(f.evidence, /p\u0430ypal/)
    assert.match(f.evidence, /U\+0430/)
    assert.match(f.evidence, /mixes scripts/)
    assert.match(f.evidence, /reads like "paypal"/)
  })
  test('raw Unicode hostnames are handled the same way', () => one('R06', 'https://p\u0430ypal.example/'))
  test('Greek omicron inside a Latin word', () => assert.match(one('R06', 'https://g\u03bfogle.example/').evidence, /Greek/))
  test('a label spelled entirely with Latin look-alikes', () => assert.match(one('R06', 'https://xn--80a6aa.example/').evidence, /entirely with Latin look-alikes/))
  test('invisible characters', () => assert.match(one('R06', 'https://pay\u200bpal.example/').evidence, /invisible/))
  test('invalid punycode', () => assert.match(one('R06', 'https://xn--\u00fc.example/').evidence, /not valid punycode/))
  test('accented look-alike of a brand', () => assert.match(one('R06', 'https://payp\u00e1l.example/').evidence, /reads like "paypal"/))
  test('does not fire on ordinary or legitimate international names', () => {
    for (const input of ['https://portal.example/', 'https://xn--mnchen-3ya.example/', 'https://m\u00fcnchen.example/', 'https://xn--b1agh1afp.example/', 'http://192.0.2.10/']) none('R06', input)
  })
})

describe('R07 credential / verification path (REVIEW)', () => {
  test('path words', () => {
    assert.match(one('R07', 'https://campus.example@login.example/verify', SEVERITY.REVIEW).evidence, /"verify"/)
    one('R07', 'https://a.example/account/verify-identity')
    one('R07', 'https://a.example/reset-password')
    one('R07', 'https://a.example/update-kyc')
  })
  test('query words', () => assert.match(one('R07', 'https://a.example/index.php?action=confirm&code=otp').evidence, /query contains "confirm", "otp"/))
  test('plain login / sign-in pages are NOT flagged on their own', () => {
    for (const input of ['https://portal.example/login', 'https://a.example/signin', 'https://a.example/', 'https://a.example/login?next=/home', 'mailto:a@b.example']) none('R07', input)
  })
})

describe('R08 shortened URL pattern (REVIEW)', () => {
  test('known shorteners and their subdomains', () => {
    assert.match(one('R08', 'https://bit.ly/3abcXYZ', SEVERITY.REVIEW).evidence, /"bit\.ly"/)
    one('R08', 'https://www.tinyurl.com/x')
    one('R08', 'http://qrco.de/abc')
  })
  test('does not fire on look-alike hosts, IPs or ordinary domains', () => {
    for (const input of ['https://abit.ly/x', 'https://bit.ly.example/', 'https://portal.example/', 'http://192.0.2.10/']) none('R08', input)
  })
})

describe('R09 download path (REVIEW)', () => {
  test('download words in the path', () => {
    assert.match(one('R09', 'https://portal.example/download/manual.pdf', SEVERITY.REVIEW).evidence, /"download"/)
    one('R09', 'https://a.example/app-installer/latest')
    one('R09', 'ftp://files.example/downloads/x')
  })
  test('download key in the query', () => assert.match(one('R09', 'https://a.example/get?download=1').evidence, /query/))
  test('does not fire on ordinary paths, similar words, or non-file schemes', () => {
    for (const input of ['https://portal.example/login', 'file:///manual.pdf', 'https://a.example/downloaded', 'mailto:download@b.example', 'https://a.example']) none('R09', input)
  })
})

describe('R10 executable / archive extension (REVIEW)', () => {
  test('executables', () => {
    assert.match(one('R10', 'https://unknown.example/download/app.apk', SEVERITY.REVIEW).evidence, /\.apk \(Android app package\)/)
    one('R10', 'https://a.example/setup.EXE')
    one('R10', 'file:///setup.exe')
  })
  test('archives', () => assert.match(one('R10', 'https://a.example/files/photos.zip').evidence, /ZIP archive/))
  test('double extension disguise', () => assert.match(one('R10', 'https://a.example/invoice.pdf.exe').evidence, /\.pdf.*harmless document/))
  test('does not fire on documents, extension-less paths, prototype names or non-file schemes', () => {
    for (const input of ['https://portal.example/download/manual.pdf', 'file:///manual.pdf', 'https://a.example/zip', 'https://a.example/x.constructor', 'mailto:a@b.zip', 'https://a.example/']) none('R10', input)
  })
})

describe('R11 active-content scheme (SUSPICIOUS)', () => {
  for (const input of ['javascript:alert(1)', 'JaVaScRiPt:alert(1)', 'java\nscript:alert(1)', 'vbscript:msgbox(1)', 'data:text/html,<b>x</b>']) {
    test(`fires on ${JSON.stringify(input)}`, () => one('R11', input, SEVERITY.SUSPICIOUS))
  }
  test('keyword without a colon, as in javascript(1)', () => assert.match(one('R11', 'javascript(1)').evidence, /no ":" separator/))
  test('does not fire on look-alike plain text or hosts', () => {
    for (const input of ['javascript.info/tutorial', 'https://javascript.example/', 'data.example/x', 'database:5432', 'https://portal.example/', 'javascripting']) none('R11', input)
  })
})
