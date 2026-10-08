import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { decodePunycode } from './punycode.js'
import { osaDistance } from './editDistance.js'
import { splitDomain, tokenize } from './domain.js'

describe('decodePunycode', () => {
  test('known vectors', () => {
    assert.equal(decodePunycode('mnchen-3ya'), 'm\u00fcnchen')
    assert.equal(decodePunycode('pypal-4ve'), 'p\u0430ypal')
    assert.equal(decodePunycode('80a6aa'), '\u0430\u0440\u0440')
    assert.equal(decodePunycode('b1agh1afp'), '\u043f\u0440\u0438\u0432\u0435\u0442')
  })
  test('invalid input returns null', () => {
    assert.equal(decodePunycode('\u00fc'), null)
    assert.equal(decodePunycode('a-\u00fc'), null)
    assert.equal(decodePunycode('zzzzzzzzzzzzzzzzzzzzz'), null)
  })
})

describe('osaDistance', () => {
  test('edits and transpositions cost one', () => {
    assert.equal(osaDistance('paypal', 'paypal'), 0)
    assert.equal(osaDistance('paypl', 'paypal'), 1)
    assert.equal(osaDistance('paypall', 'paypal'), 1)
    assert.equal(osaDistance('googel', 'google'), 1)
    assert.equal(osaDistance('abc', 'xyz'), 3)
  })
})

describe('splitDomain / tokenize', () => {
  test('simple and multi-part suffixes', () => {
    assert.deepEqual(splitDomain(['a', 'b', 'example', 'com']), { registrable: 'example.com', sld: 'example', subLabels: ['a', 'b'], tld: 'com' })
    assert.deepEqual(splitDomain(['shop', 'example', 'co', 'uk']), { registrable: 'example.co.uk', sld: 'example', subLabels: ['shop'], tld: 'uk' })
    assert.equal(splitDomain(['localhost']).registrable, 'localhost')
  })
  test('tokenize lowercases, percent-decodes and splits on punctuation', () => {
    assert.deepEqual(tokenize('/Account/Verify-Identity'), ['account', 'verify', 'identity'])
    assert.deepEqual(tokenize('a%2Fb%20c'), ['a', 'b', 'c'])
    assert.deepEqual(tokenize('%E0%A4%A'), ['e0', 'a4', 'a']) // bad escape: kept as raw text
  })
})
