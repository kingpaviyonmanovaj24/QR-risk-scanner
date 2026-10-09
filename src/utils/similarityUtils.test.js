// SIMILARITY UTILITIES TESTS (Module 6)
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import {
  normalizeLabel,
  normalizeHostname,
  detectCharSubstitutions,
  detectAddedChar,
  detectRemovedChar,
  detectRepeatedChar,
  detectHyphenInsertion,
  desubstitute,
  detectConfusables,
  isSubdomainOf,
  containsTrustedAsComponent,
  validateTrustedDomain,
  CHAR_SUBSTITUTIONS,
} from './similarityUtils.js'

describe('normalizeLabel', () => {
  test('lowercases and returns original', () => {
    const r = normalizeLabel('Campus')
    assert.equal(r.normalized, 'campus')
    assert.equal(r.original, 'Campus')
  })
  test('decodes punycode labels', () => {
    const r = normalizeLabel('xn--pypal-4ve')
    assert.equal(r.decoded, 'p\u0430ypal')
    assert.equal(r.normalized, 'paypal') // confusable \u0430 → a
  })
  test('maps Unicode confusables to Latin equivalents', () => {
    const r = normalizeLabel('p\u0430ypal')
    assert.equal(r.normalized, 'paypal')
  })
  test('invalid punycode returns raw label', () => {
    const r = normalizeLabel('xn--\u00fc')
    assert.equal(r.normalized, 'xn--\u00fc')
  })
})

describe('normalizeHostname', () => {
  test('normalizes all labels', () => {
    assert.equal(normalizeHostname('CampU5.Example'), 'campu5.example')
  })
  test('maps confusables across labels', () => {
    assert.equal(normalizeHostname('p\u0430ypal.example'), 'paypal.example')
  })
})

describe('detectCharSubstitutions', () => {
  test('detects s → 5', () => {
    const subs = detectCharSubstitutions('campu5', 'campus', 'campu5')
    assert.equal(subs.length, 1)
    assert.equal(subs[0].referenceChar, 's')
    assert.equal(subs[0].observedChar, '5')
    assert.equal(subs[0].position, 5)
  })
  test('detects o → 0', () => {
    const subs = detectCharSubstitutions('p0rtal', 'portal', 'p0rtal')
    assert.equal(subs.length, 1)
    assert.equal(subs[0].referenceChar, 'o')
    assert.equal(subs[0].observedChar, '0')
  })
  test('detects multiple substitutions', () => {
    const subs = detectCharSubstitutions('p0rta1', 'portal', 'p0rta1')
    assert.equal(subs.length, 2)
  })
  test('returns empty for different lengths', () => {
    assert.deepEqual(detectCharSubstitutions('campus', 'cam', 'campus'), [])
  })
  test('returns empty for identical strings', () => {
    assert.deepEqual(detectCharSubstitutions('campus', 'campus', 'campus'), [])
  })
})

describe('detectAddedChar', () => {
  test('detects extra s in campuss', () => {
    const r = detectAddedChar('campuss', 'campus')
    assert.ok(r)
    assert.equal(r.addedChar, 's')
  })
  test('detects extra l in colllege', () => {
    const r = detectAddedChar('colllege', 'college')
    assert.ok(r)
    assert.equal(r.addedChar, 'l')
  })
  test('returns null for same length', () => {
    assert.equal(detectAddedChar('campus', 'campus'), null)
  })
  test('returns null for two extra chars', () => {
    assert.equal(detectAddedChar('campusss', 'campus'), null)
  })
})

describe('detectRemovedChar', () => {
  test('detects missing s in campu', () => {
    const r = detectRemovedChar('campu', 'campus')
    assert.ok(r)
    assert.equal(r.removedChar, 's')
  })
  test('detects missing l in colege', () => {
    const r = detectRemovedChar('colege', 'college')
    assert.ok(r)
    assert.equal(r.removedChar, 'l')
  })
  test('returns null for same length', () => {
    assert.equal(detectRemovedChar('campus', 'campus'), null)
  })
})

describe('detectRepeatedChar', () => {
  test('detects repeated r in porrtal', () => {
    const r = detectRepeatedChar('porrtal', 'portal')
    assert.ok(r)
    assert.equal(r.repeatedChar, 'r')
  })
  test('detects repeated l in colllege', () => {
    const r = detectRepeatedChar('colllege', 'college')
    assert.ok(r)
    assert.equal(r.repeatedChar, 'l')
  })
  test('returns null for no repetition', () => {
    assert.equal(detectRepeatedChar('campus', 'campus'), null)
  })
  test('returns null for different length mismatch', () => {
    assert.equal(detectRepeatedChar('campusxx', 'campus'), null)
  })
})

describe('detectHyphenInsertion', () => {
  test('detects hyphen in camp-us → campus', () => {
    const r = detectHyphenInsertion('camp-us', 'campus')
    assert.ok(r)
    assert.equal(r.position, 4)
  })
  test('detects hyphen in por-tal → portal', () => {
    const r = detectHyphenInsertion('por-tal', 'portal')
    assert.ok(r)
    assert.equal(r.position, 3)
  })
  test('returns null when no hyphen', () => {
    assert.equal(detectHyphenInsertion('campus', 'campus'), null)
  })
  test('returns null when length mismatch', () => {
    assert.equal(detectHyphenInsertion('ca-mp-us', 'campus'), null)
  })
})

describe('desubstitute', () => {
  test('0 → o', () => {
    const v = desubstitute('p0rtal')
    assert.ok(v.includes('portal'))
  })
  test('5 → s', () => {
    const v = desubstitute('campu5')
    assert.ok(v.includes('campus'))
  })
  test('1 → l and 1 → i', () => {
    const v = desubstitute('porta1')
    assert.ok(v.includes('portal'))
    assert.ok(v.includes('portai'))
  })
  test('3 → e', () => {
    const v = desubstitute('coll3ge')
    assert.ok(v.includes('college'))
  })
  test('rn → m', () => {
    const v = desubstitute('arnazon')
    assert.ok(v.some((s) => s.includes('amazon')))
  })
  test('identity is excluded', () => {
    const v = desubstitute('campus')
    assert.ok(!v.includes('campus'))
  })
})

describe('detectConfusables', () => {
  test('Cyrillic а is detected', () => {
    const r = detectConfusables('p\u0430ypal')
    assert.equal(r.length, 1)
    assert.equal(r[0].char, '\u0430')
    assert.equal(r[0].latinEquivalent, 'a')
    assert.equal(r[0].script, 'Cyrillic')
    assert.match(r[0].codePoint, /U\+0430/i)
  })
  test('Greek omicron is detected', () => {
    const r = detectConfusables('g\u03bfogle')
    assert.equal(r.length, 1)
    assert.equal(r[0].latinEquivalent, 'o')
    assert.equal(r[0].script, 'Greek')
  })
  test('pure Latin string returns empty', () => {
    assert.deepEqual(detectConfusables('campus'), [])
  })
  test('multiple confusables', () => {
    const r = detectConfusables('\u0430\u0435')
    assert.equal(r.length, 2)
  })
})

describe('isSubdomainOf', () => {
  test('login.campus.example is subdomain of campus.example', () => {
    assert.equal(isSubdomainOf('login.campus.example', 'campus.example'), true)
  })
  test('www.campus.example is subdomain of campus.example', () => {
    assert.equal(isSubdomainOf('www.campus.example', 'campus.example'), true)
  })
  test('exact match is not subdomain', () => {
    assert.equal(isSubdomainOf('campus.example', 'campus.example'), false)
  })
  test('different domain is not subdomain', () => {
    assert.equal(isSubdomainOf('campus.example.attacker.test', 'campus.example'), false)
  })
  test('unrelated domain is not subdomain', () => {
    assert.equal(isSubdomainOf('evil.test', 'campus.example'), false)
  })
})

describe('containsTrustedAsComponent', () => {
  test('campus.example.attacker.test contains campus.example', () => {
    assert.equal(containsTrustedAsComponent('campus.example.attacker.test', 'campus.example'), true)
  })
  test('portal.example.evil.test contains portal.example', () => {
    assert.equal(containsTrustedAsComponent('portal.example.evil.test', 'portal.example'), true)
  })
  test('exact match returns false', () => {
    assert.equal(containsTrustedAsComponent('campus.example', 'campus.example'), false)
  })
  test('legitimate subdomain returns false', () => {
    assert.equal(containsTrustedAsComponent('login.campus.example', 'campus.example'), false)
  })
  test('unrelated domain returns false', () => {
    assert.equal(containsTrustedAsComponent('evil.test', 'campus.example'), false)
  })
  test('partial label overlap returns false', () => {
    assert.equal(containsTrustedAsComponent('campusexample.test', 'campus.example'), false)
  })
})

describe('validateTrustedDomain', () => {
  test('valid domain is returned normalized', () => {
    assert.equal(validateTrustedDomain('Campus.Example'), 'campus.example')
  })
  test('empty string returns null', () => {
    assert.equal(validateTrustedDomain(''), null)
  })
  test('single label returns null', () => {
    assert.equal(validateTrustedDomain('localhost'), null)
  })
  test('non-string returns null', () => {
    assert.equal(validateTrustedDomain(42), null)
    assert.equal(validateTrustedDomain(null), null)
  })
  test('domain with empty label returns null', () => {
    assert.equal(validateTrustedDomain('a..example'), null)
  })
  test('trims whitespace', () => {
    assert.equal(validateTrustedDomain('  campus.example  '), 'campus.example')
  })
})

describe('CHAR_SUBSTITUTIONS', () => {
  test('has the required mappings', () => {
    assert.equal(CHAR_SUBSTITUTIONS['0'], 'o')
    assert.equal(CHAR_SUBSTITUTIONS['1'], 'l')
    assert.equal(CHAR_SUBSTITUTIONS['3'], 'e')
    assert.equal(CHAR_SUBSTITUTIONS['5'], 's')
  })
})
