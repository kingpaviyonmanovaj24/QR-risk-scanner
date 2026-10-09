import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { assessRisk, assessParsed } from './riskEngine.js'
import { parseUrl } from './urlParser.js'
import { rules } from '../rules/index.js'
import { VERDICT, SEVERITY } from '../rules/ruleDefinitions.js'

const ids = (r) => r.findings.map((f) => f.ruleId)

describe('required examples', () => {
  const cases = [
    ['T01', 'https://portal.example/login', VERDICT.SAFE, []],
    ['T02', 'https://campus.example@login.example/verify', VERDICT.SUSPICIOUS, ['R03', 'R12', 'R07']],
    ['T03', 'http://192.0.2.10/login', VERDICT.NEEDS_REVIEW, ['R04']],
    ['T04', 'https://campu5.example/form', VERDICT.NEEDS_REVIEW, ['R05']],
    ['T05', 'javascript:alert(1)', VERDICT.SUSPICIOUS, ['R11']],
    ['T06', 'file:///manual.pdf', VERDICT.NEEDS_REVIEW, ['R02']],
    ['T07', 'https://portal.example/download/manual.pdf', VERDICT.NEEDS_REVIEW, ['R09']],
    ['T08', 'https://unknown.example/download/app.apk', VERDICT.NEEDS_REVIEW, ['R09', 'R10']],
  ]
  for (const [name, input, verdict, expectedIds] of cases) {
    test(`${name} ${input} -> ${verdict}`, () => {
      const r = assessRisk(input)
      assert.equal(r.verdict, verdict)
      assert.deepEqual(ids(r), expectedIds)
      assert.deepEqual(r.engineErrors, [])
    })
  }
  test('T04 finding matches the specification exactly', () => {
    const r = assessRisk('https://campu5.example/form')
    assert.equal(r.verdictLabel, 'NEEDS REVIEW')
    assert.equal(r.findings.length, 1)
    const { ruleId, title, severity, evidence, explanation } = r.findings[0]
    assert.deepEqual({ ruleId, title, severity, evidence, explanation }, {
      ruleId: 'R05',
      title: 'Possible look-alike hostname',
      severity: 'REVIEW',
      evidence: 'Hostname campu5.example resembles the configured reference domain campus.example.',
      explanation: 'A character substitution (s \u2192 5) was detected. This may indicate a look-alike hostname, but does not prove that the domain is malicious.',
    })
  })
  test('the bare keyword javascript(1) is still SUSPICIOUS (R11 + R01); T05 now uses javascript:alert(1)', () => {
    const r = assessRisk('javascript(1)')
    assert.equal(r.verdict, VERDICT.SUSPICIOUS)
    assert.deepEqual(ids(r), ['R11', 'R01'])
  })
  test('T02 findings carry the required fields and the @ evidence', () => {
    const r = assessRisk('https://campus.example@login.example/verify')
    for (const f of r.findings) {
      for (const k of ['ruleId', 'title', 'severity', 'evidence', 'explanation']) assert.ok(f[k], `${f.ruleId} missing ${k}`)
    }
    assert.match(r.findings.find((f) => f.ruleId === 'R03').evidence, /login\.example/)
  })
})

describe('R12 multiple indicators (escalation)', () => {
  test('two REVIEW findings from different categories escalate to SUSPICIOUS', () => {
    const r = assessRisk('http://192.0.2.10/verify') // R04 (url) + R07 (phishing)
    assert.deepEqual(ids(r).sort(), ['R04', 'R07', 'R12'])
    assert.equal(r.verdict, VERDICT.SUSPICIOUS)
    const r12 = r.findings.find((f) => f.ruleId === 'R12')
    assert.equal(r12.severity, SEVERITY.SUSPICIOUS)
    assert.match(r12.evidence, /R04, R07.*phishing, url/)
  })
  test('three categories', () => {
    const r = assessRisk('http://192.0.2.10/download/setup.exe') // url + download
    assert.ok(ids(r).includes('R12'))
    assert.equal(r.verdict, VERDICT.SUSPICIOUS)
  })
  test('indicators within one category do NOT escalate (T08, T05)', () => {
    assert.ok(!ids(assessRisk('https://unknown.example/download/app.apk')).includes('R12'))
    assert.ok(!ids(assessRisk('javascript(1)')).includes('R12'))
  })
  test('a single finding never escalates', () => {
    for (const input of ['http://192.0.2.10/login', 'file:///manual.pdf', 'https://bit.ly/abc']) assert.ok(!ids(assessRisk(input)).includes('R12'), input)
  })
  test('R12 still gives a finding with all five required fields', () => {
    const f = assessRisk('http://192.0.2.10/verify').findings.find((x) => x.ruleId === 'R12')
    assert.deepEqual(Object.keys(f).sort(), ['category', 'evidence', 'explanation', 'ruleId', 'severity', 'title'])
  })
})

describe('verdict logic', () => {
  test('highest severity wins; SUSPICIOUS findings are listed first', () => {
    const r = assessRisk('https://campus.example@login.example/verify')
    assert.equal(r.findings[0].severity, SEVERITY.SUSPICIOUS)
    assert.equal(r.findings.at(-1).severity, SEVERITY.REVIEW)
  })
  test('single REVIEW finding gives NEEDS_REVIEW; look-alike swap alone gives SUSPICIOUS', () => {
    assert.equal(assessRisk('https://bit.ly/abc').verdict, VERDICT.NEEDS_REVIEW)
    assert.equal(assessRisk('https://paypa1.example/').verdict, VERDICT.SUSPICIOUS)
  })
  test('SAFE wording does not promise safety', () => {
    const r = assessRisk('https://portal.example/login')
    assert.equal(r.verdictLabel, 'SAFE')
    assert.match(r.summary, /not a guarantee/)
  })
  test('empty, null and non-text input are never SAFE', () => {
    for (const input of ['', '   ', null, undefined, 42]) {
      const r = assessRisk(input)
      assert.equal(r.verdict, VERDICT.NEEDS_REVIEW)
      assert.deepEqual(ids(r), ['R01'])
    }
  })
  test('a crashing rule fails safe and is reported', () => {
    const boom = { id: 'RXX', evaluate() { throw new Error('boom') } }
    const r = assessRisk('https://portal.example/', [...rules, boom])
    assert.equal(r.verdict, VERDICT.NEEDS_REVIEW)
    assert.deepEqual(r.engineErrors, [{ ruleId: 'RXX', message: 'boom' }])
  })
  test('a rule returning nothing useful is ignored', () => {
    const r = assessRisk('https://portal.example/', [{ id: 'RXX', evaluate: () => undefined }])
    assert.equal(r.verdict, VERDICT.SAFE)
  })
})

const CORPUS = [
  'https://portal.example/login', 'https://campus.example@login.example/verify', 'http://192.0.2.10/login',
  'javascript(1)', 'javascript:alert(1)', 'https://campu5.example/form', 'file:///manual.pdf', 'https://portal.example/download/manual.pdf', 'https://unknown.example/download/app.apk',
  'https://paypa1.example/signin', 'https://paypal.com.account-check.example/', 'https://xn--pypal-4ve.example/',
  'https://bit.ly/3abcXYZ', 'http://2130706433/', 'http://[2001:db8::1]/x.zip', 'mailto:a@b.example', 'data:text/html,<b>x</b>',
  'http://192.0.2.10/download/setup.exe', 'https://a.example/invoice.pdf.exe', 'example.com/path', '', 'https://login.example\\@evil.example/',
]

describe('determinism', () => {
  test('same input gives identical output across many runs', () => {
    for (const input of CORPUS) {
      const first = JSON.stringify(assessRisk(input))
      for (let i = 0; i < 25; i++) assert.equal(JSON.stringify(assessRisk(input)), first, input)
    }
  })
  test('rule registration order does not change the result', () => {
    for (const input of CORPUS) {
      assert.deepEqual(assessRisk(input, [...rules].reverse()).findings, assessRisk(input).findings, input)
    }
  })
  test('the parsed object is not modified', () => {
    for (const input of CORPUS) {
      const parsed = parseUrl(input)
      const before = structuredClone(parsed)
      assessParsed(parsed)
      assert.deepEqual(parsed, before, input)
    }
  })
  test('every finding in the corpus has the required shape and valid severity', () => {
    for (const input of CORPUS) {
      for (const f of assessRisk(input).findings) {
        assert.match(f.ruleId, /^R(0[1-9]|1[0-2])$/)
        assert.ok([SEVERITY.REVIEW, SEVERITY.SUSPICIOUS].includes(f.severity))
        assert.ok(f.title && f.evidence && f.explanation, `${f.ruleId} on ${input}`)
      }
    }
  })
})

describe('wording does not accuse', () => {
  test('no finding or summary asserts that a site is malicious', () => {
    const banned = /\b(is|are|was) (malicious|a scam|a phishing (site|page)|fraudulent|dangerous)\b|\bwill (steal|infect)\b|\bconfirmed\b/i
    for (const input of CORPUS) {
      const r = assessRisk(input)
      for (const text of [r.summary, ...r.findings.flatMap((f) => [f.evidence, f.explanation])]) {
        // Disclaimers such as "does not prove that the domain is malicious" are the opposite of an accusation.
        assert.doesNotMatch(text.replace(/\b(does|do|is|are) not (prove|mean|claim|say|show)[^.]*\./gi, ''), banned, input)
      }
    }
  })
})

describe('no network access, no nondeterminism', () => {
  test('runtime tripwires: network globals, URL, clock and RNG are never touched', () => {
    const targets = [['fetch'], ['XMLHttpRequest'], ['WebSocket'], ['EventSource'], ['Image'], ['URL']]
    const saved = targets.map(([n]) => [n, Object.getOwnPropertyDescriptor(globalThis, n)])
    const realNow = Date.now
    const realRandom = Math.random
    const touched = []
    for (const [n] of targets) Object.defineProperty(globalThis, n, { configurable: true, get() { touched.push(n); throw new Error(n) } })
    Date.now = () => { touched.push('Date.now'); throw new Error('Date.now') }
    Math.random = () => { touched.push('Math.random'); throw new Error('Math.random') }
    try {
      for (const input of CORPUS) assessRisk(input)
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
      Date.now = realNow
      Math.random = realRandom
    }
    assert.deepEqual(touched, [])
  })

  test('source guard: rule, engine, data and util files use only local string logic', () => {
    const root = new URL('../', import.meta.url)
    const files = ['rules', 'utils', 'data'].flatMap((d) => readdirSync(new URL(`${d}/`, root)).filter((f) => f.endsWith('.js') && !f.endsWith('.test.js')).map((f) => `${d}/${f}`))
    files.push('services/riskEngine.js', 'services/riskClassifier.js')
    assert.ok(files.length >= 14)
    const banned = /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|\b(window|document|navigator|location|localStorage)\s*[.[]|new\s+URL\b|node:(net|dns|http|https|tls|dgram|child_process)|\brequire\s*\(|\bimport\s*\(|Math\.random|Date\.now|new\s+Date|\beval\s*\(|new\s+Function/
    for (const f of files) {
      const code = readFileSync(new URL(f, root), 'utf8').replace(/^\s*\/\/.*$/gm, '')
      // Scan code, not prose: drop string and template literals before looking for banned APIs.
      const codeOnly = code.replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
      assert.doesNotMatch(codeOnly, banned, `${f} uses a banned API`)
      const imports = [...code.matchAll(/^\s*import\s[^;]*?from\s+['"](.+?)['"]/gm)].map((m) => m[1])
      assert.ok(imports.every((p) => p.startsWith('.')), `${f} may only import local files`)
    }
  })
})
