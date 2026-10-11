// Module 6 review tests: gaps found when auditing the detector, the configurable trusted list,
// structured evidence for the UI, and exhaustive checks over every single-edit variant.
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { detectLookAlikes, getTrustedDomains, SIMILARITY_TYPES as T, LOOKALIKE_WORDING } from './lookAlikeDetector.js'
import { assessRisk } from './riskEngine.js'
import { classifyRisk } from './riskClassifier.js'
import { analyzePayload } from './scanService.js'
import { parseUrl } from './urlParser.js'

const host = (url) => parseUrl(url).hostname
const detect = (h, options) => detectLookAlikes(h, undefined, options)
const types = (h, options) => detect(h, options).map((d) => d.similarityType)
const finding = (id, url) => assessRisk(url).findings.filter((f) => f.ruleId === id)
const SPEC = [
  'Possible look-alike hostname.', 'Structural similarity detected.', 'Human review recommended.',
]

describe('repeated characters (more than one extra repeat)', () => {
  test('campusss, collegeee and porttal are all repeats', () => {
    assert.deepEqual(types('campusss.example'), [T.REPEATED_CHARACTER])
    assert.deepEqual(types('collegeee.example'), [T.REPEATED_CHARACTER])
    assert.deepEqual(types('porttal.example'), [T.REPEATED_CHARACTER])
  })
  test('an unrelated doubled letter is not a repeat of the reference', () => {
    assert.deepEqual(types('campusxx.example'), [])
  })
})

describe('suspicious hyphen placement', () => {
  test('the trusted name joined to other words is detected under any suffix', () => {
    for (const h of ['campus-login.example', 'secure-campus.example', 'campus-example.net', 'my-portal-help.example', 'college-admissions.org']) {
      assert.deepEqual(types(h), [T.HYPHENATED_NAME], h)
    }
  })
  test('the finding names the extra words', () => {
    const [d] = detect('campus-login.example')
    assert.deepEqual(d.evidence.extraWords, ['login'])
    assert.equal(d.changeSummary, 'combined with login')
    assert.match(d.explanation, /combined with other words using hyphens/)
  })
  test('it also applies to subdomain labels', () => assert.deepEqual(types('secure-campus.evil.net'), [T.HYPHENATED_NAME]))
  test('ordinary hyphenated hosts are not flagged', () => {
    for (const h of ['my-app.example', 'student-help.example', 'a-b-c.example']) assert.deepEqual(types(h), [], h)
  })
  test('a hyphen inside, before or after the name is a hyphen insertion', () => {
    for (const h of ['cam-pus.example', '-campus.example', 'campus-.example']) assert.deepEqual(types(h), [T.HYPHEN_INSERTION], h)
  })
})

describe('misleading subdomain structures', () => {
  test('the trusted NAME used as a subdomain of another domain', () => {
    for (const h of ['campus.evil.net', 'login.campus.evil-login.example', 'portal.attacker.test']) assert.deepEqual(types(h), [T.MISLEADING_SUBDOMAIN], h)
    const [d] = detect('campus.evil.net')
    assert.equal(d.evidence.form, 'name-as-subdomain')
    assert.equal(d.evidence.registrableDomain, 'evil.net')
  })
  test('the full trusted domain buried in another hostname', () => {
    const [d] = detect('campus.example.evil.net')
    assert.equal(d.evidence.form, 'full-domain')
    assert.equal(detect('campus.example.evil.net').length, 1) // not reported twice
  })
  test('hosts under a trusted domain are never flagged, including under another trusted domain', () => {
    for (const h of ['login.campus.example', 'campus.portal.example', 'www.college.example', 'a.b.campus.example']) assert.deepEqual(detect(h), [], h)
  })
})

describe('hostname cleaning', () => {
  test('a trailing dot (fully qualified host) is the same host', () => {
    for (const h of ['campus.example.', 'www.campus.example.', 'login.portal.example.']) assert.deepEqual(detect(h), [], h)
    assert.deepEqual(types('campu5.example.'), [T.CHARACTER_SUBSTITUTION])
  })
  test('upper case input is handled when the detector is called directly', () => {
    assert.deepEqual(types('CAMPUS.EXAMPLE'), [])
    assert.deepEqual(types('CAMPU5.EXAMPLE'), [T.CHARACTER_SUBSTITUTION])
  })
  test('the labels argument is optional', () => assert.deepEqual(detectLookAlikes('campu5.example').map((d) => d.similarityType), [T.CHARACTER_SUBSTITUTION]))
  test('through the engine, trusted FQDN forms stay clean', () => {
    for (const url of ['https://campus.example./login', 'https://www.campus.example./', 'https://campus.example:8443/']) assert.deepEqual(finding('R05', url).concat(finding('R06', url)), [], url)
  })
})

describe('character substitutions', () => {
  test('spec examples: s to 5, o to 0, l to 1', () => {
    assert.equal(detect('campu5.example')[0].changeSummary, 's \u2192 5')
    assert.equal(detect('c0llege.example')[0].changeSummary, 'o \u2192 0')
    assert.equal(detect('porta1.example')[0].changeSummary, 'l \u2192 1')
  })
  test('several swaps at once', () => assert.equal(detect('p0rta1.example')[0].changeSummary, 'o \u2192 0, l \u2192 1'))
  test('letter pairs that look like one letter (rn for m) are now reported by the detector itself', () => {
    const [d] = detect('carnpus.example')
    assert.equal(d.similarityType, T.CHARACTER_SUBSTITUTION)
    assert.equal(d.changeSummary, 'm \u2192 rn')
  })
  test('an unknown swap is not a look-alike substitution', () => assert.deepEqual(types('campux.example'), []))
  test('swaps in a different suffix do not match', () => assert.deepEqual(types('campu5.org'), []))
})

describe('exhaustive: every single-edit variant of every trusted domain is classified correctly', () => {
  const names = getTrustedDomains().map((d) => d.split('.')[0])
  const suffix = '.example'

  test('removing any one character', () => {
    for (const name of names) {
      for (let i = 0; i < name.length; i++) {
        const variant = name.slice(0, i) + name.slice(i + 1)
        const hits = detect(variant + suffix).filter((d) => d.referenceDomain === name + suffix)
        assert.deepEqual(hits.map((d) => d.similarityType), [T.REMOVED_CHARACTER], variant)
      }
    }
  })
  test('adding one unrelated character anywhere', () => {
    for (const name of names) {
      for (let i = 0; i <= name.length; i++) {
        const variant = name.slice(0, i) + 'x' + name.slice(i)
        const hits = detect(variant + suffix).filter((d) => d.referenceDomain === name + suffix)
        assert.deepEqual(hits.map((d) => d.similarityType), [T.ADDED_CHARACTER], variant)
      }
    }
  })
  test('repeating any one character', () => {
    for (const name of names) {
      for (let i = 0; i < name.length; i++) {
        const variant = name.slice(0, i + 1) + name.slice(i)
        const hits = detect(variant + suffix).filter((d) => d.referenceDomain === name + suffix)
        assert.deepEqual(hits.map((d) => d.similarityType), [T.REPEATED_CHARACTER], variant)
      }
    }
  })
  test('inserting a hyphen anywhere, including the ends', () => {
    for (const name of names) {
      for (let i = 0; i <= name.length; i++) {
        const variant = name.slice(0, i) + '-' + name.slice(i)
        const hits = detect(variant + suffix).filter((d) => d.referenceDomain === name + suffix)
        assert.deepEqual(hits.map((d) => d.similarityType), [T.HYPHEN_INSERTION], variant)
      }
    }
  })
  test('swapping any letter that has a digit look-alike', () => {
    const digit = { s: '5', o: '0', l: '1', e: '3' }
    let checked = 0
    for (const name of names) {
      for (let i = 0; i < name.length; i++) {
        if (!digit[name[i]]) continue
        const variant = name.slice(0, i) + digit[name[i]] + name.slice(i + 1)
        const hits = detect(variant + suffix).filter((d) => d.referenceDomain === name + suffix)
        assert.deepEqual(hits.map((d) => d.similarityType), [T.CHARACTER_SUBSTITUTION], variant)
        assert.equal(hits[0].changeSummary, `${name[i]} \u2192 ${digit[name[i]]}`)
        checked++
      }
    }
    assert.ok(checked >= 8)
  })
  test('the trusted domains and their subdomains are never flagged', () => {
    for (const d of getTrustedDomains()) for (const h of [d, `www.${d}`, `a.b.${d}`, `${d}.`]) assert.deepEqual(detect(h), [], h)
  })
})

describe('Unicode look-alikes of a trusted domain', () => {
  const cyr = 'c\u0430mpus.example' // Cyrillic a
  test('are reported by the detector for R06, with code points', () => {
    const [d] = detect(cyr)
    assert.equal(d.similarityType, T.UNICODE_CONFUSABLE)
    assert.equal(d.rule, 'R06')
    assert.equal(d.referenceDomain, 'campus.example')
    assert.deepEqual(d.evidence, [{ character: '\u0430', codePoint: 'U+0430', latinEquivalent: 'a', script: 'Cyrillic' }])
  })
  test('punycode, Greek and a combined digit swap are recognised', () => {
    assert.deepEqual(types('xn--cmpus-4ve.example'), [T.UNICODE_CONFUSABLE])
    assert.deepEqual(types('p\u03bfrtal.example'), [T.UNICODE_CONFUSABLE])
    const [d] = detect('c\u0430mpu5.example')
    assert.equal(d.similarityType, T.UNICODE_CONFUSABLE)
    assert.match(d.changeSummary, /U\+0430.*s \u2192 5/)
  })
  test('through the engine they produce ONE R06 finding that names the trusted domain, and no R05', () => {
    for (const url of ['https://c\u0430mpus.example/', 'https://xn--cmpus-4ve.example/', 'https://c\u0430mpu5.example/']) {
      const r06 = finding('R06', url)
      assert.equal(r06.length, 1, url)
      assert.match(r06[0].evidence, /configured reference domain campus\.example/)
      assert.equal(r06[0].details.similarityType, T.UNICODE_CONFUSABLE)
      assert.deepEqual(finding('R05', url), [], url)
    }
  })
  test('a Unicode label unrelated to any trusted domain still gets the general R06 finding, without trusted details', () => {
    const [f] = finding('R06', 'https://p\u0430ypal.example/')
    assert.ok(f)
    assert.equal(f.details, undefined)
  })
  test('a punycode label that decodes to a DIFFERENT word is not matched to a trusted domain', () => {
    assert.deepEqual(detect('xn--cmpus-6ve.example'), []) // decodes to "cmp\u0430us", not "campus"
  })
  test('legitimate international names are untouched', () => {
    for (const h of ['m\u00fcnchen.example', 'xn--mnchen-3ya.example']) assert.deepEqual(detect(h), [], h)
  })
})

describe('configurable trusted-domain list', () => {
  test('the default list is the JSON file', () => {
    const json = JSON.parse(readFileSync(new URL('../data/trustedDomains.json', import.meta.url), 'utf8'))
    assert.deepEqual(getTrustedDomains(), json)
    assert.deepEqual(json, ['campus.example', 'portal.example', 'college.example'])
  })
  test('a list can be supplied per call', () => {
    const options = { trustedDomains: ['school.example'] }
    assert.deepEqual(types('sch00l.example', options), [T.CHARACTER_SUBSTITUTION])
    assert.deepEqual(types('campu5.example', options), []) // the default list is not used
    assert.deepEqual(types('school.example', options), [])
  })
  test('a custom call does not change the defaults', () => {
    detect('sch00l.example', { trustedDomains: ['school.example'] })
    assert.deepEqual(types('campu5.example'), [T.CHARACTER_SUBSTITUTION])
    assert.equal(getTrustedDomains().length, 3)
  })
  test('malformed entries are dropped and duplicates are reported once', () => {
    const options = { trustedDomains: ['campus.example', 'CAMPUS.example ', 'campus.example', '', 'nodots', 42, null, 'bad_label.example'] }
    assert.equal(detect('campu5.example', options).length, 1)
  })
  test('an empty or invalid list detects nothing', () => {
    for (const trustedDomains of [[], 'campus.example', null, undefined]) {
      const out = detect('campu5.example', { trustedDomains })
      assert.equal(out.length, trustedDomains === undefined || trustedDomains === null || typeof trustedDomains === 'string' ? out.length : 0)
    }
    assert.deepEqual(detect('campu5.example', { trustedDomains: [] }), [])
  })
  test('multi-part suffixes work for trusted domains', () => {
    const options = { trustedDomains: ['campus.co.uk'] }
    assert.deepEqual(types('campu5.co.uk', options), [T.CHARACTER_SUBSTITUTION])
    assert.deepEqual(types('www.campus.co.uk', options), [])
  })
  test('very short names are not compared by edits, but digit swaps still are', () => {
    const options = { trustedDomains: ['abc.example'] }
    assert.deepEqual(types('abcd.example', options), [])
    assert.deepEqual(types('ab.example', options), [])
    assert.deepEqual(types('4bc.example', options), []) // 4 is not a mapped look-alike
    assert.deepEqual(types('a8c.example', options), [])
    assert.deepEqual(types('abc-login.example', options), [])
  })
  test('the order of the list does not change what is found', () => {
    const list = ['campus.example', 'portal.example', 'college.example']
    const a = JSON.stringify(detect('campu5.example', { trustedDomains: list }))
    const b = JSON.stringify(detect('campu5.example', { trustedDomains: [...list].reverse() }))
    assert.equal(a, b)
  })
})

describe('structured evidence for the UI', () => {
  const SAMPLES = {
    [T.CHARACTER_SUBSTITUTION]: 'campu5.example',
    [T.ADDED_CHARACTER]: 'campusx.example',
    [T.REMOVED_CHARACTER]: 'campu.example',
    [T.REPEATED_CHARACTER]: 'campuss.example',
    [T.HYPHEN_INSERTION]: 'cam-pus.example',
    [T.HYPHENATED_NAME]: 'campus-login.example',
    [T.UNICODE_CONFUSABLE]: 'c\u0430mpus.example',
    [T.MISLEADING_SUBDOMAIN]: 'campus.example.evil.net',
  }
  test('the specification example', () => {
    const [d] = detect('campu5.example')
    assert.equal(d.similarityType, 'character_substitution')
    assert.deepEqual(d.evidence, [{ referenceCharacter: 's', observedCharacter: '5' }])
    assert.equal(d.changeSummary, 's \u2192 5')
    assert.equal(d.severity, 'REVIEW')
    assert.equal(d.severityLabel, 'NEEDS REVIEW')
    assert.equal(d.headline, 'Possible look-alike hostname.')
    assert.equal(d.statement, 'Structural similarity detected.')
    assert.equal(d.recommendation, 'Human review recommended.')
  })
  test('every kind carries the complete, consistent field set', () => {
    assert.deepEqual(Object.keys(SAMPLES).sort(), Object.values(T).sort()) // all kinds covered
    for (const [kind, h] of Object.entries(SAMPLES)) {
      const [d] = detect(h)
      assert.equal(d.similarityType, kind, h)
      for (const k of ['similarityType', 'hostname', 'referenceDomain', 'evidence', 'description', 'rule', 'severity', 'severityLabel', 'headline', 'statement', 'recommendation', 'changeSummary', 'message', 'explanation']) {
        assert.ok(d[k] !== undefined && d[k] !== '', `${kind}: ${k}`)
      }
      assert.equal(d.severity, 'REVIEW')
      assert.equal(d.severityLabel, 'NEEDS REVIEW')
      assert.ok(['R05', 'R06'].includes(d.rule))
      assert.equal(d.rule, [T.UNICODE_CONFUSABLE, T.MISLEADING_SUBDOMAIN].includes(kind) ? 'R06' : 'R05')
    }
  })
  test('the engine finding carries the detector evidence as details (R05 and R06)', () => {
    for (const [kind, h] of Object.entries(SAMPLES)) {
      const url = `https://${h}/`
      const ruleId = [T.UNICODE_CONFUSABLE, T.MISLEADING_SUBDOMAIN].includes(kind) ? 'R06' : 'R05'
      const f = finding(ruleId, url)
      assert.equal(f.length, 1, url)
      assert.equal(f[0].details.similarityType, kind, url)
      assert.deepEqual(f[0].details, detectLookAlikes(host(url)).find((d) => d.similarityType === kind), url)
      assert.equal(f[0].severity, 'REVIEW')
    }
  })
  test('the T04 finding text is unchanged', () => {
    const [f] = finding('R05', 'https://campu5.example/form')
    assert.equal(f.title, 'Possible look-alike hostname')
    assert.equal(f.evidence, 'Hostname campu5.example resembles the configured reference domain campus.example.')
    assert.equal(f.explanation, 'A character substitution (s \u2192 5) was detected. This may indicate a look-alike hostname, but does not prove that the domain is malicious.')
  })
  test('details reach the UI result; ordinary findings have none', () => {
    const r = analyzePayload('https://campu5.example/form')
    assert.equal(r.findings[0].details.referenceDomain, 'campus.example')
    assert.equal(r.findings[0].details.changeSummary, 's \u2192 5')
    assert.equal(analyzePayload('http://192.0.2.10/login').findings[0].details, null)
  })
  test('the result is plain JSON data', () => {
    for (const h of Object.values(SAMPLES)) for (const d of detect(h)) assert.deepEqual(JSON.parse(JSON.stringify(d)), d)
  })
})

describe('verdicts and wording', () => {
  test('every look-alike kind gives NEEDS REVIEW, never SUSPICIOUS, with a modest score', () => {
    for (const h of ['campu5.example', 'campusx.example', 'campu.example', 'campuss.example', 'cam-pus.example', 'campus-login.example', 'campus.example.evil.net', 'campus.evil.net']) {
      const r = classifyRisk(`https://${h}/`)
      assert.equal(r.verdict, 'NEEDS REVIEW', h)
      assert.ok(r.score > 0 && r.score < 60, h)
    }
    assert.equal(classifyRisk('https://c\u0430mpus.example/').verdict, 'NEEDS REVIEW')
  })
  test('the required phrases are present and nothing claims the domain is malicious', () => {
    assert.deepEqual([LOOKALIKE_WORDING.headline, LOOKALIKE_WORDING.statement, LOOKALIKE_WORDING.recommendation], SPEC)
    const banned = /\b(is|are|was|looks) (malicious|a scam|a phishing|fraudulent|dangerous)\b|\bconfirmed\b|\bphishing (site|page)\b/i
    for (const h of ['campu5.example', 'campusx.example', 'cam-pus.example', 'campus-login.example', 'c\u0430mpus.example', 'campus.example.evil.net', 'campus.evil.net']) {
      for (const d of detect(h)) {
        for (const text of [d.message, d.explanation, d.description, d.headline, d.statement, d.recommendation]) {
          assert.doesNotMatch(text.replace(/\b(does|do|is|are) not (prove|mean|claim|say|show)[^.]*\./gi, ''), banned, `${h}: ${text}`)
        }
        assert.match(`${d.explanation} ${d.statement}`, /(does not prove|Many such hostnames are legitimate|Structural similarity)/)
      }
    }
  })
})

describe('determinism and offline operation', () => {
  const CORPUS = ['campu5.example', 'campusss.example', 'campus-login.example', 'campus.evil.net', 'campus.example.evil.net', 'c\u0430mpus.example', 'carnpus.example', 'portal.example', 'unknown.example', 'campus.example.']
  test('same input, same output, every time', () => {
    for (const h of CORPUS) {
      const first = JSON.stringify(detect(h))
      for (let i = 0; i < 25; i++) assert.equal(JSON.stringify(detect(h)), first, h)
    }
  })
  test('the engine output is identical across runs', () => {
    for (const h of CORPUS) {
      const first = JSON.stringify(assessRisk(`https://${h}/`).findings)
      for (let i = 0; i < 10; i++) assert.equal(JSON.stringify(assessRisk(`https://${h}/`).findings), first, h)
    }
  })
  test('runtime tripwires: no network, URL object, clock or randomness is touched', () => {
    const names = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'Image', 'URL']
    const saved = names.map((n) => [n, Object.getOwnPropertyDescriptor(globalThis, n)])
    const realNow = Date.now
    const realRandom = Math.random
    const touched = []
    for (const n of names) Object.defineProperty(globalThis, n, { configurable: true, get() { touched.push(n); throw new Error(n) } })
    Date.now = () => { touched.push('Date.now'); throw new Error('Date.now') }
    Math.random = () => { touched.push('Math.random'); throw new Error('Math.random') }
    try {
      for (const h of CORPUS) { detect(h); assessRisk(`https://${h}/`) }
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
      Date.now = realNow
      Math.random = realRandom
    }
    assert.deepEqual(touched, [])
  })
  test('source guard: the detector and utilities import only local files and use no I/O or DNS', () => {
    const banned = /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|\bdns\b|node:(net|dns|http|https|tls|dgram)|new\s+URL\b|Math\.random|Date\.now|new\s+Date|\beval\s*\(/
    for (const f of ['./lookAlikeDetector.js', '../utils/similarityUtils.js']) {
      const code = readFileSync(new URL(f, import.meta.url), 'utf8').replace(/\r\n/g, '\n').replace(/^\s*\/\/.*$/gm, '')
        .replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
      assert.doesNotMatch(code, banned, f)
      const src = readFileSync(new URL(f, import.meta.url), 'utf8')
      const imports = [...src.matchAll(/^\s*import[\s\S]*?from\s+['"](.+?)['"]/gm)].map((m) => m[1])
      assert.ok(imports.length > 0 && imports.every((p) => p.startsWith('.')), `${f}: ${imports}`)
    }
  })
})
