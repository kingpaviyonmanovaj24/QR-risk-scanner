import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { classifyRisk, classifyFindings, classifyAssessment, FINAL_VERDICTS } from './riskClassifier.js'
import { assessRisk } from './riskEngine.js'
import { RULE_DEFS, SEVERITY, createFinding } from '../rules/ruleDefinitions.js'
import { SCORE_BANDS, SCORE_WEIGHTS } from '../data/scoreWeights.js'

const ALLOWED = ['SAFE', 'NEEDS REVIEW', 'SUSPICIOUS']
const SAFE_TEXT = 'No configured structural rule was triggered.'

const CORPUS = [
  'https://portal.example/login', 'https://campus.example@login.example/verify', 'http://192.0.2.10/login',
  'https://campu5.example/form', 'javascript:alert(1)', 'javascript(1)', 'file:///manual.pdf',
  'https://portal.example/download/manual.pdf', 'https://unknown.example/download/app.apk',
  'https://paypa1.example/signin', 'https://paypal.com.account-check.example/', 'https://xn--pypal-4ve.example/',
  'https://bit.ly/3abcXYZ', 'http://2130706433/', 'mailto:a@b.example', 'data:text/html,<b>x</b>',
  'http://192.0.2.10/verify', 'http://192.0.2.10/download/setup.exe', 'https://a.example/invoice.pdf.exe',
  'example.com/path', '', 'https://login.example\\@evil.example/', 'https://campus.example/form',
]

describe('the three verdicts', () => {
  test('SAFE: no rule triggered', () => {
    const r = classifyRisk('https://portal.example/login')
    assert.equal(r.verdict, 'SAFE')
    assert.equal(r.score, 0)
    assert.deepEqual(r.findings, [])
    assert.deepEqual(r.contributions, [])
    assert.equal(r.summary, SAFE_TEXT)
    assert.equal(r.reviewPriority, 'none')
  })

  test('the reference domain itself and its subdomains stay SAFE', () => {
    for (const input of ['https://campus.example/form', 'https://www.campus.example/', 'https://portal.example/']) {
      assert.equal(classifyRisk(input).verdict, 'SAFE', input)
    }
  })

  const needsReview = [
    ['T03', 'http://192.0.2.10/login', 20, ['R04']],
    ['T04', 'https://campu5.example/form', 15, ['R05']],
    ['T06', 'file:///manual.pdf', 15, ['R02']],
    ['T07', 'https://portal.example/download/manual.pdf', 15, ['R09']],
    ['T08', 'https://unknown.example/download/app.apk', 40, ['R10', 'R09']],
  ]
  for (const [name, input, score, ruleIds] of needsReview) {
    test(`NEEDS REVIEW: ${name} ${input}`, () => {
      const r = classifyRisk(input)
      assert.equal(r.verdict, 'NEEDS REVIEW')
      assert.equal(r.score, score)
      assert.deepEqual(r.contributions.map((c) => c.ruleId), ruleIds)
      assert.ok(r.findings.every((f) => f.severity === SEVERITY.REVIEW))
      assert.match(r.summary, /^Unusual or higher-risk characteristics require human review/)
    })
  }

  const suspicious = [
    ['T02', 'https://campus.example@login.example/verify', 100, ['R03', 'R12', 'R07']],
    ['T05', 'javascript:alert(1)', 80, ['R11']],
    ['look-alike swap', 'https://paypa1.example/signin', 60, ['R05']],
  ]
  for (const [name, input, score, ruleIds] of suspicious) {
    test(`SUSPICIOUS: ${name} ${input}`, () => {
      const r = classifyRisk(input)
      assert.equal(r.verdict, 'SUSPICIOUS')
      assert.equal(r.score, score)
      assert.deepEqual(r.contributions.map((c) => c.ruleId), ruleIds)
      assert.match(r.summary, /^Strong structural deception or active-content indicators were detected/)
    })
  }

  test('SUSPICIOUS through corroboration only is described honestly', () => {
    const r = classifyRisk('http://192.0.2.10/verify') // R04 + R07 are review-level; R12 corroborates
    assert.equal(r.verdict, 'SUSPICIOUS')
    assert.deepEqual(r.contributions.map((c) => c.ruleId), ['R12', 'R04', 'R07'])
    assert.match(r.summary, /^Several independent unusual characteristics were detected together/)
    assert.doesNotMatch(r.summary, /deception/)
  })

  test('verdict is always exactly one of the three allowed strings', () => {
    for (const input of CORPUS) assert.ok(ALLOWED.includes(classifyRisk(input).verdict), input)
    assert.deepEqual(Object.values(FINAL_VERDICTS).sort(), [...ALLOWED].sort())
  })

  test('the return value has the required fields', () => {
    for (const input of CORPUS) {
      const r = classifyRisk(input)
      for (const k of ['verdict', 'score', 'findings', 'summary', 'safetyNote']) assert.ok(k in r, `${k} missing for ${input}`)
      assert.equal(typeof r.score, 'number')
      assert.ok(Array.isArray(r.findings))
      assert.ok(r.summary.length > 0 && r.safetyNote.length > 0)
    }
  })

  test('agrees with the Module 3 verdict on every example', () => {
    for (const input of CORPUS) assert.equal(classifyRisk(input).verdict, assessRisk(input).verdictLabel, input)
  })

  test('empty and non-text input are never SAFE', () => {
    for (const input of ['', '   ', null, undefined, 42]) assert.equal(classifyRisk(input).verdict, 'NEEDS REVIEW')
  })
})

describe('explainable score', () => {
  test('every contribution is traceable to a rule that produced a finding, and every finding is accounted for', () => {
    for (const input of CORPUS) {
      const r = classifyRisk(input)
      const findingRules = new Set(r.findings.map((f) => f.ruleId))
      assert.deepEqual(new Set(r.contributions.map((c) => c.ruleId)), findingRules, input)
      assert.equal(new Set(r.contributions.map((c) => c.ruleId)).size, r.contributions.length, `${input}: one contribution per rule`)
      for (const c of r.contributions) {
        assert.match(c.ruleId, /^R(0[1-9]|1[0-2])$/)
        assert.ok(c.points > 0 && c.reason && c.title, `${input} ${c.ruleId}`)
      }
    }
  })

  test('points add up to rawScore, and score is rawScore capped at 100', () => {
    for (const input of CORPUS) {
      const r = classifyRisk(input)
      assert.equal(r.contributions.reduce((s, c) => s + c.points, 0), r.rawScore, input)
      assert.equal(r.score, Math.min(100, r.rawScore), input)
      assert.equal(r.capped, r.rawScore > 100, input)
    }
    const t02 = classifyRisk('https://campus.example@login.example/verify')
    assert.equal(t02.rawScore, 110) // 60 + 40 + 10
    assert.equal(t02.score, 100)
    assert.equal(t02.capped, true)
  })

  test('contribution points come straight from the weights table', () => {
    for (const input of CORPUS) {
      for (const c of classifyRisk(input).contributions) assert.equal(c.points, SCORE_WEIGHTS[`${c.ruleId}:${c.severity}`].points, `${input} ${c.ruleId}`)
    }
  })

  test('multiple independent indicators increase the score and review priority', () => {
    const one = classifyRisk('https://portal.example/download/manual.pdf') // R09
    const two = classifyRisk('https://unknown.example/download/app.apk')   // R09 + R10
    assert.ok(two.score > one.score)
    assert.equal(one.reviewPriority, 'low')
    assert.equal(two.reviewPriority, 'medium')
    assert.ok(classifyRisk('http://192.0.2.10/verify').score > classifyRisk('http://192.0.2.10/login').score)
  })

  test('a rule that fires several times is counted once and says so', () => {
    const r = classifyRisk('https://paypal.google.example/') // two brands in subdomain labels
    const r05 = r.findings.filter((f) => f.ruleId === 'R05')
    assert.ok(r05.length >= 2)
    const c = r.contributions.find((x) => x.ruleId === 'R05')
    assert.equal(c.findingCount, r05.length)
    assert.equal(c.points, 15)
  })

  test('score bands: every combination of rules gives a score that agrees with its verdict', () => {
    const items = [
      ...['R01', 'R02', 'R04', 'R05', 'R06', 'R07', 'R08', 'R09', 'R10'].map((id) => [id, SEVERITY.REVIEW]),
      ['R05', SEVERITY.SUSPICIOUS], ['R03', SEVERITY.SUSPICIOUS], ['R11', SEVERITY.SUSPICIOUS],
    ]
    let checked = 0
    for (let mask = 0; mask < 1 << items.length; mask++) {
      const findings = items.filter((_, i) => mask & (1 << i)).map(([id, severity]) => createFinding(id, { evidence: 'e', explanation: 'x', severity }))
      // Same corroboration rule as the engine: indicators from two or more categories add R12.
      if (new Set(findings.map((f) => f.category)).size >= 2) findings.push(createFinding('R12', { evidence: 'e', explanation: 'x' }))

      const r = classifyFindings(findings)
      const label = findings.map((f) => `${f.ruleId}:${f.severity}`).join(',') || '(none)'
      const strong = findings.some((f) => f.severity === SEVERITY.SUSPICIOUS)
      const expected = findings.length === 0 ? 'SAFE' : strong ? 'SUSPICIOUS' : 'NEEDS REVIEW'
      assert.equal(r.verdict, expected, label)
      assert.ok(r.score >= SCORE_BANDS[expected].min && r.score <= SCORE_BANDS[expected].max, `${label} -> ${r.score} outside ${expected} band`)
      checked++
    }
    assert.equal(checked, 4096)
  })

  test('priority labels follow the score', () => {
    assert.deepEqual(['https://portal.example/', 'http://192.0.2.10/', 'https://unknown.example/a/app.apk', 'javascript:alert(1)'].map((u) => classifyRisk(u).reviewPriority), ['none', 'low', 'medium', 'high'])
  })
})

describe('wording', () => {
  test('SAFE is only ever described as "No configured structural rule was triggered."', () => {
    const r = classifyRisk('https://portal.example/login')
    assert.equal(r.summary, SAFE_TEXT)
    assert.doesNotMatch(`${r.summary} ${r.safetyNote}`, /\bsafe\b/i)
  })

  test('no text claims a website is safe, trusted, clean or malware-free', () => {
    const banned = /\b(is|are|was|looks|seems) (safe|trusted|secure|clean|legitimate|harmless)\b|\bno malware\b|\bmalware[- ]free\b|\btrusted\b|\bcontains no\b|\bwebsite is\b/i
    for (const input of CORPUS) {
      const r = classifyRisk(input)
      for (const text of [r.summary, r.safetyNote]) assert.doesNotMatch(text, banned, `${input}: ${text}`)
    }
  })

  test('no text accuses the destination, and every note says it was not opened', () => {
    for (const input of CORPUS) {
      const r = classifyRisk(input)
      for (const text of [r.summary, r.safetyNote]) {
        const withoutDisclaimers = text.replace(/\bnot proof[^.]*\./gi, '')
        assert.doesNotMatch(withoutDisclaimers, /\b(is|are|was) (malicious|harmful|dangerous|a scam|fraudulent)\b/i, `${input}: ${text}`)
      }
      assert.match(r.safetyNote, /not opened/, input)
    }
  })

  test('SUSPICIOUS and NEEDS REVIEW notes say the signals are not proof', () => {
    assert.match(classifyRisk('javascript:alert(1)').safetyNote, /not proof/)
    assert.match(classifyRisk('http://192.0.2.10/login').safetyNote, /not proof/)
  })
})

describe('robustness and determinism', () => {
  test('same input gives identical output across runs, and finding order does not matter', () => {
    for (const input of CORPUS) {
      const first = JSON.stringify(classifyRisk(input))
      for (let i = 0; i < 20; i++) assert.equal(JSON.stringify(classifyRisk(input)), first, input)
      const { findings } = classifyRisk(input)
      const shuffled = classifyFindings([...findings].reverse())
      const original = classifyFindings(findings)
      assert.equal(shuffled.verdict, original.verdict, input)
      assert.equal(shuffled.score, original.score, input)
      assert.equal(shuffled.summary, original.summary, input)
      assert.deepEqual(shuffled.contributions, original.contributions, input)
    }
  })

  test('input findings are not modified, even when frozen', () => {
    const { findings } = assessRisk('https://campus.example@login.example/verify')
    const before = structuredClone(findings)
    findings.forEach(Object.freeze)
    Object.freeze(findings)
    classifyFindings(findings)
    assert.deepEqual(findings, before)
  })

  test('classifyAssessment accepts a full engine result', () => {
    const a = assessRisk('http://192.0.2.10/login')
    assert.deepEqual(classifyAssessment(a), classifyRisk('http://192.0.2.10/login'))
  })

  test('a rule that crashed in the engine can never produce SAFE', () => {
    const boom = { id: 'RXX', evaluate() { throw new Error('boom') } }
    const r = classifyRisk('https://portal.example/', [boom])
    assert.equal(r.verdict, 'NEEDS REVIEW')
    assert.equal(r.score, 10)
    assert.deepEqual(r.contributions.map((c) => c.ruleId), ['RXX'])
    assert.match(r.summary, /could not be evaluated \(RXX\)/)
  })

  test('engine errors do not add points once real findings exist', () => {
    const r = classifyFindings(assessRisk('http://192.0.2.10/login').findings, { engineErrors: [{ ruleId: 'RXX' }] })
    assert.equal(r.score, 20)
  })

  test('unrecognized rules fail safe at default weights', () => {
    assert.deepEqual(
      [classifyFindings([{ ruleId: 'R99', severity: 'REVIEW' }]).verdict, classifyFindings([{ ruleId: 'R99', severity: 'REVIEW' }]).score],
      ['NEEDS REVIEW', 10],
    )
    const strong = classifyFindings([{ ruleId: 'R99', severity: 'SUSPICIOUS' }])
    assert.deepEqual([strong.verdict, strong.score], ['SUSPICIOUS', 60])
    assert.equal(classifyFindings([{ ruleId: 'R04', severity: 'WEIRD' }]).verdict, 'NEEDS REVIEW')
  })

  test('findings must be an array', () => {
    for (const bad of [null, undefined, 'x', {}]) assert.throws(() => classifyFindings(bad), TypeError)
  })

  test('every rule in the engine has a weight, and no weight points at a missing rule', () => {
    for (const key of Object.keys(SCORE_WEIGHTS)) {
      const [id, severity] = key.split(':')
      assert.ok(RULE_DEFS[id], key)
      assert.ok(RULE_DEFS[id].severities.includes(severity), key)
    }
    for (const def of Object.values(RULE_DEFS)) for (const sev of def.severities) assert.ok(Object.hasOwn(SCORE_WEIGHTS, `${def.id}:${sev}`), `${def.id}:${sev}`)
  })
})

describe('no network access', () => {
  test('runtime tripwires: network globals, URL, clock and RNG are never touched', () => {
    const names = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource', 'Image', 'URL']
    const saved = names.map((n) => [n, Object.getOwnPropertyDescriptor(globalThis, n)])
    const realNow = Date.now
    const realRandom = Math.random
    const touched = []
    for (const n of names) Object.defineProperty(globalThis, n, { configurable: true, get() { touched.push(n); throw new Error(n) } })
    Date.now = () => { touched.push('Date.now'); throw new Error('Date.now') }
    Math.random = () => { touched.push('Math.random'); throw new Error('Math.random') }
    try {
      for (const input of CORPUS) classifyRisk(input)
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
      Date.now = realNow
      Math.random = realRandom
    }
    assert.deepEqual(touched, [])
  })
})
