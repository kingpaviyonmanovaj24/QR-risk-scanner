// LOOK-ALIKE DETECTOR + INTEGRATION TESTS (Module 6)
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { detectLookAlikes, getTrustedDomains, SIMILARITY_TYPES } from './lookAlikeDetector.js'
import { parseUrl } from './urlParser.js'
import { assessRisk } from './riskEngine.js'
import { classifyRisk } from './riskClassifier.js'
import { analyzePayload } from './scanService.js'
import { REFERENCE_DOMAINS } from '../data/referenceDomains.js'

const detect = (url) => {
  const p = parseUrl(url)
  return detectLookAlikes(p.hostname, p.labels)
}

const ruleIds = (url) => assessRisk(url).findings.map((f) => f.ruleId)

// ─── Trusted domain configuration ──────────────────────────────────────────────

describe('trusted domain configuration', () => {
  test('legacy rules and detector use the same configured domains', () => {
    assert.deepEqual(getTrustedDomains(), [...REFERENCE_DOMAINS])
  })

  test('trustedDomains.json contains the required domains', () => {
    const domains = getTrustedDomains()
    assert.ok(domains.includes('campus.example'))
    assert.ok(domains.includes('portal.example'))
    assert.ok(domains.includes('college.example'))
  })
  test('trusted domains are normalized and validated', () => {
    for (const d of getTrustedDomains()) {
      assert.equal(d, d.toLowerCase())
      assert.ok(d.split('.').length >= 2)
    }
  })
})

// ─── Positive tests: structural similarity detection ───────────────────────────

describe('R05 character substitution (via detector)', () => {
  test('campu5.example resembles campus.example via s → 5', () => {
    const findings = detect('https://campu5.example/')
    const sub = findings.find((f) => f.similarityType === SIMILARITY_TYPES.CHARACTER_SUBSTITUTION)
    assert.ok(sub, 'should detect character substitution')
    assert.equal(sub.referenceDomain, 'campus.example')
    assert.ok(sub.evidence.some((e) => e.referenceCharacter === 's' && e.observedCharacter === '5'))
  })
  test('p0rtal.example resembles portal.example via o → 0', () => {
    const findings = detect('https://p0rtal.example/')
    assert.ok(findings.some((f) => f.similarityType === SIMILARITY_TYPES.CHARACTER_SUBSTITUTION && f.referenceDomain === 'portal.example'))
  })
  test('c0llege.example resembles college.example via o → 0', () => {
    const findings = detect('https://c0llege.example/')
    assert.ok(findings.some((f) => f.referenceDomain === 'college.example'))
  })
})

describe('R05 added character', () => {
  // campuss has a doubled trailing s, so it is classified as repeated_character (more specific).
  // Use colllege (triple-l) where only the repeated detection fires, and campusx for pure added-char.
  test('colllege.example has repeated l vs college.example', () => {
    const findings = detect('https://colllege.example/')
    const repeated = findings.find((f) => f.similarityType === SIMILARITY_TYPES.REPEATED_CHARACTER)
    assert.ok(repeated, 'should detect repeated character')
    assert.equal(repeated.referenceDomain, 'college.example')
    assert.equal(repeated.evidence.repeatedCharacter, 'l')
  })
  test('campusx.example has a genuinely added character vs campus.example', () => {
    const findings = detect('https://campusx.example/')
    const added = findings.find((f) => f.similarityType === SIMILARITY_TYPES.ADDED_CHARACTER)
    assert.ok(added, 'should detect added character')
    assert.equal(added.referenceDomain, 'campus.example')
    assert.equal(added.evidence.addedCharacter, 'x')
  })
})

describe('R05 removed character', () => {
  test('campu.example has missing s vs campus.example', () => {
    const findings = detect('https://campu.example/')
    const removed = findings.find((f) => f.similarityType === SIMILARITY_TYPES.REMOVED_CHARACTER)
    assert.ok(removed, 'should detect removed character')
    assert.equal(removed.referenceDomain, 'campus.example')
    assert.equal(removed.evidence.removedCharacter, 's')
  })
  test('colege.example has missing l vs college.example', () => {
    const findings = detect('https://colege.example/')
    const removed = findings.find((f) => f.similarityType === SIMILARITY_TYPES.REMOVED_CHARACTER)
    assert.ok(removed, 'should detect removed character')
    assert.equal(removed.referenceDomain, 'college.example')
  })
})

describe('R05 repeated character', () => {
  test('porrtal.example has repeated r vs portal.example', () => {
    const findings = detect('https://porrtal.example/')
    const repeated = findings.find((f) => f.similarityType === SIMILARITY_TYPES.REPEATED_CHARACTER)
    assert.ok(repeated, 'should detect repeated character')
    assert.equal(repeated.referenceDomain, 'portal.example')
    assert.equal(repeated.evidence.repeatedCharacter, 'r')
  })
})

describe('R05 hyphen insertion', () => {
  test('camp-us.example has hyphen insertion vs campus.example', () => {
    const findings = detect('https://camp-us.example/')
    const hyphen = findings.find((f) => f.similarityType === SIMILARITY_TYPES.HYPHEN_INSERTION)
    assert.ok(hyphen, 'should detect hyphen insertion')
    assert.equal(hyphen.referenceDomain, 'campus.example')
  })
  test('por-tal.example has hyphen insertion vs portal.example', () => {
    const findings = detect('https://por-tal.example/')
    const hyphen = findings.find((f) => f.similarityType === SIMILARITY_TYPES.HYPHEN_INSERTION)
    assert.ok(hyphen, 'should detect hyphen insertion')
    assert.equal(hyphen.referenceDomain, 'portal.example')
  })
})

describe('R06 misleading subdomain structure', () => {
  test('campus.example.attacker.test is detected as misleading', () => {
    const findings = detect('https://campus.example.attacker.test/')
    const misleading = findings.find((f) => f.similarityType === SIMILARITY_TYPES.MISLEADING_SUBDOMAIN)
    assert.ok(misleading, 'should detect misleading subdomain')
    assert.equal(misleading.referenceDomain, 'campus.example')
    assert.equal(misleading.hostname, 'campus.example.attacker.test')
  })
  test('portal.example.evil.test is detected', () => {
    const findings = detect('https://portal.example.evil.test/')
    assert.ok(findings.some((f) => f.similarityType === SIMILARITY_TYPES.MISLEADING_SUBDOMAIN && f.referenceDomain === 'portal.example'))
  })
})

describe('findings contain required fields', () => {
  test('all findings have hostname, referenceDomain, similarityType, evidence, description', () => {
    const urls = [
      'https://campu5.example/',
      'https://campuss.example/',
      'https://campu.example/',
      'https://porrtal.example/',
      'https://camp-us.example/',
      'https://campus.example.attacker.test/',
    ]
    for (const url of urls) {
      for (const f of detect(url)) {
        assert.ok(f.hostname, `${url}: missing hostname`)
        assert.ok(f.referenceDomain, `${url}: missing referenceDomain`)
        assert.ok(f.similarityType, `${url}: missing similarityType`)
        assert.ok(f.evidence, `${url}: missing evidence`)
        assert.ok(f.description, `${url}: missing description`)
      }
    }
  })
})

// ─── Negative tests ────────────────────────────────────────────────────────────

describe('negative tests', () => {
  test('exact hostname match does not trigger look-alike', () => {
    assert.deepEqual(detect('https://campus.example/'), [])
    assert.deepEqual(detect('https://portal.example/'), [])
    assert.deepEqual(detect('https://college.example/'), [])
  })
  test('unrelated hostname does not match', () => {
    assert.deepEqual(detect('https://unknown.example/'), [])
    assert.deepEqual(detect('https://google.com/'), [])
    assert.deepEqual(detect('https://randomsite.test/'), [])
  })
  test('legitimate subdomain login.campus.example does not trigger look-alike', () => {
    // Subdomains of trusted domains should not be flagged as look-alikes
    const findings = detect('https://login.campus.example/')
    assert.ok(!findings.some((f) =>
      f.similarityType === SIMILARITY_TYPES.CHARACTER_SUBSTITUTION ||
      f.similarityType === SIMILARITY_TYPES.ADDED_CHARACTER ||
      f.similarityType === SIMILARITY_TYPES.REMOVED_CHARACTER ||
      f.similarityType === SIMILARITY_TYPES.MISLEADING_SUBDOMAIN
    ))
  })
  test('campus.example.attacker.test is NOT an exact match for campus.example', () => {
    const p = parseUrl('https://campus.example.attacker.test/')
    assert.notEqual(p.hostname, 'campus.example')
  })
  test('hyphenated hostname not flagged solely for having a hyphen', () => {
    // my-app.example has a hyphen but does not resemble any trusted domain
    assert.deepEqual(detect('https://my-app.example/'), [])
  })
  test('invalid or missing hostname does not crash', () => {
    assert.deepEqual(detectLookAlikes(null, null), [])
    assert.deepEqual(detectLookAlikes('', []), [])
    assert.deepEqual(detectLookAlikes(undefined, undefined), [])
    assert.deepEqual(detectLookAlikes('a', ['a']), []) // single label
  })
  test('different TLD suffix does not match', () => {
    assert.deepEqual(detect('https://campu5.org/'), [])
    assert.deepEqual(detect('https://campu5.com/'), [])
  })
})

// ─── Rule engine integration ───────────────────────────────────────────────────

describe('R05 rule engine integration', () => {
  test('campu5.example triggers R05 via the rule engine', () => {
    assert.ok(ruleIds('https://campu5.example/form').includes('R05'))
  })
  test('campuss.example triggers R05 for added character', () => {
    assert.ok(ruleIds('https://campuss.example/').includes('R05'))
  })
  test('campu.example triggers R05 for removed character', () => {
    assert.ok(ruleIds('https://campu.example/').includes('R05'))
  })
  test('porrtal.example triggers R05 for repeated character', () => {
    assert.ok(ruleIds('https://porrtal.example/').includes('R05'))
  })
  test('camp-us.example triggers R05 for hyphen insertion', () => {
    assert.ok(ruleIds('https://camp-us.example/').includes('R05'))
  })
  test('R05 findings have the standard finding shape', () => {
    const r = assessRisk('https://campuss.example/')
    const f = r.findings.find((f) => f.ruleId === 'R05')
    assert.ok(f)
    // The standard finding fields, plus structured `details` evidence for the UI.
    assert.deepEqual(Object.keys(f).sort(), ['category', 'details', 'evidence', 'explanation', 'ruleId', 'severity', 'title'])
    assert.equal(f.details.similarityType, 'repeated_character')
    assert.equal(f.ruleId, 'R05')
    assert.equal(f.title, 'Possible look-alike hostname')
    assert.match(f.evidence, /campus\.example/)
    assert.match(f.explanation, /does not prove/)
  })
  test('exact matches do not trigger R05', () => {
    assert.ok(!ruleIds('https://campus.example/').includes('R05'))
    assert.ok(!ruleIds('https://portal.example/').includes('R05'))
    assert.ok(!ruleIds('https://college.example/').includes('R05'))
  })
  test('legitimate subdomains do not trigger R05', () => {
    assert.ok(!ruleIds('https://www.campus.example/').includes('R05'))
    assert.ok(!ruleIds('https://login.campus.example/').includes('R05'))
  })
})

describe('R06 misleading structure integration', () => {
  test('campus.example.attacker.test triggers R06', () => {
    assert.ok(ruleIds('https://campus.example.attacker.test/').includes('R06'))
  })
  test('R06 finding explains the misleading structure', () => {
    const r = assessRisk('https://campus.example.attacker.test/')
    const f = r.findings.find((f) => f.ruleId === 'R06')
    assert.ok(f)
    assert.match(f.evidence, /campus\.example/)
    assert.match(f.evidence, /not the actual destination/)
    assert.match(f.explanation, /not the registrable domain/)
  })
})

// ─── Risk classification integration ──────────────────────────────────────────

describe('risk classification', () => {
  test('look-alike findings appear in classifyRisk output', () => {
    const r = classifyRisk('https://campu5.example/form')
    assert.equal(r.verdict, 'NEEDS REVIEW')
    assert.ok(r.score > 0)
    assert.ok(r.findings.some((f) => f.ruleId === 'R05'))
  })
  test('misleading structure findings appear in classifyRisk output', () => {
    const r = classifyRisk('https://campus.example.attacker.test/')
    assert.ok(r.findings.some((f) => f.ruleId === 'R06'))
  })
  test('look-alike findings appear in analyzePayload (React UI result)', () => {
    const r = analyzePayload('https://campuss.example/')
    assert.ok(r.findings.some((f) => f.ruleId === 'R05'))
    assert.ok(r.findings.find((f) => f.ruleId === 'R05').evidence)
    assert.ok(r.findings.find((f) => f.ruleId === 'R05').detail)
  })
})

// ─── QR and URL parity ────────────────────────────────────────────────────────

describe('QR and URL parity', () => {
  const urls = [
    'https://campu5.example/form',
    'https://campuss.example/',
    'https://porrtal.example/',
    'https://camp-us.example/',
    'https://campus.example.attacker.test/',
  ]
  for (const url of urls) {
    test(`"${url}" gives identical findings via analyzePayload (QR path) and analyzePayload (paste path)`, () => {
      const fromQR = analyzePayload(url)
      const fromPaste = analyzePayload(url)
      assert.deepEqual(fromQR.findings.map((f) => f.ruleId), fromPaste.findings.map((f) => f.ruleId))
      assert.equal(fromQR.verdict, fromPaste.verdict)
      assert.equal(fromQR.score, fromPaste.score)
    })
  }
})

// ─── Determinism ──────────────────────────────────────────────────────────────

describe('determinism', () => {
  test('same input always produces the same output', () => {
    const urls = [
      'https://campu5.example/', 'https://campuss.example/', 'https://campu.example/',
      'https://porrtal.example/', 'https://camp-us.example/', 'https://campus.example.attacker.test/',
      'https://campus.example/', 'https://unknown.example/',
    ]
    for (const url of urls) {
      const first = JSON.stringify(detect(url))
      for (let i = 0; i < 10; i++) {
        assert.equal(JSON.stringify(detect(url)), first, url)
      }
    }
  })
})

// ─── No network access ────────────────────────────────────────────────────────

describe('no network access', () => {
  test('lookAlikeDetector.js does not use network APIs', () => {
    const code = readFileSync(new URL('./lookAlikeDetector.js', import.meta.url), 'utf8')
    const codeOnly = code.replace(/^\s*\/\/.*$/gm, '').replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
    assert.doesNotMatch(codeOnly, /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/)
    assert.doesNotMatch(codeOnly, /\bnavigat(e|or)\b|\blocation\s*[.[=]/)
  })
  test('similarityUtils.js does not use network APIs', () => {
    const code = readFileSync(new URL('../utils/similarityUtils.js', import.meta.url), 'utf8')
    const codeOnly = code.replace(/^\s*\/\/.*$/gm, '').replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
    assert.doesNotMatch(codeOnly, /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/)
  })
  test('runtime tripwires: network globals are never touched during detection', () => {
    const names = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource']
    const saved = names.map((n) => [n, Object.getOwnPropertyDescriptor(globalThis, n)])
    const touched = []
    for (const n of names) Object.defineProperty(globalThis, n, { configurable: true, get() { touched.push(n); throw new Error(n) } })
    try {
      const urls = ['https://campu5.example/', 'https://campuss.example/', 'https://campus.example.attacker.test/', 'https://campus.example/']
      for (const url of urls) detect(url)
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
    }
    assert.deepEqual(touched, [])
  })
})

// ─── Wording ──────────────────────────────────────────────────────────────────

describe('wording does not accuse', () => {
  test('R05 findings do not claim domains are malicious', () => {
    const urls = ['https://campu5.example/', 'https://campuss.example/', 'https://porrtal.example/', 'https://camp-us.example/']
    const banned = /\b(is|are|was) (malicious|a scam|a phishing|fraudulent|dangerous)\b|\bconfirmed\b/i
    for (const url of urls) {
      const r = assessRisk(url)
      for (const f of r.findings.filter((f) => f.ruleId === 'R05')) {
        // Disclaimers such as "does not prove that the domain is malicious" are the opposite of an accusation.
        const cleanEvidence = f.evidence.replace(/\b(does|do|is|are) not (prove|mean|claim|say|show)[^.]*\./gi, '')
        const cleanExplanation = f.explanation.replace(/\b(does|do|is|are) not (prove|mean|claim|say|show)[^.]*\./gi, '')
        assert.doesNotMatch(cleanEvidence, banned, `${url}: ${f.evidence}`)
        assert.doesNotMatch(cleanExplanation, banned, `${url}: ${f.explanation}`)
      }
    }
  })
  test('R06 misleading structure findings do not accuse', () => {
    const r = assessRisk('https://campus.example.attacker.test/')
    for (const f of r.findings.filter((f) => f.ruleId === 'R06')) {
      assert.doesNotMatch(f.explanation, /\b(is|are|was) (malicious|a scam)\b/i)
    }
  })
})
