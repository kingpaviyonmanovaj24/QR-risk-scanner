import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { identifyPayloadKind } from './payloadKinds.js'
import { parseUrl } from '../services/urlParser.js'

const kind = (text) => identifyPayloadKind(parseUrl(text))

describe('identifyPayloadKind', () => {
  test('names common non-web payloads', () => {
    const cases = [
      ['WIFI:T:WPA;S:Net;P:pw;;', 'Wi-Fi network details'],
      ['mailto:a@b.example', 'Email address'],
      ['MATMSG:TO:a@b.example;SUB:Hi;BODY:x;;', 'Email message'],
      ['tel:+911234567890', 'Phone number'],
      ['SMSTO:1234567890:Hello', 'Text message'],
      ['sms:1234567890', 'Text message'],
      ['geo:13.0827,80.2707', 'Map location'],
      ['MECARD:N:Doe,John;TEL:123;;', 'Contact card (MECARD)'],
      ['BEGIN:VCARD\nVERSION:3.0\nEND:VCARD', 'Contact card (vCard)'],
      ['begin:vcard', 'Contact card (vCard)'],
      ['BEGIN:VEVENT\nSUMMARY:x\nEND:VEVENT', 'Calendar event'],
      ['file:///manual.pdf', 'Local file path'],
      ['ftp://files.example/a.zip', 'File transfer address'],
      ['javascript:alert(1)', 'Script (active content)'],
      ['data:text/html,x', 'Embedded data'],
      ['otpauth://totp/Example:a@b.example?secret=ABC', 'Authenticator app setup'],
      ['upi://pay?pa=name@bank&pn=Name', 'UPI payment request'],
    ]
    for (const [input, expected] of cases) assert.equal(kind(input), expected, input)
  })

  test('returns null for web links, unrecognised text and unknown schemes', () => {
    for (const input of ['https://portal.example/', 'http://192.0.2.10/', 'hello world', '', 'javascript(1)', 'BEGIN:SOMETHING', 'zzz:abc']) {
      assert.equal(kind(input), null, input)
    }
  })

  test('is case-insensitive and never throws on odd input', () => {
    assert.equal(kind('WiFi:T:WPA;S:Net;;'), 'Wi-Fi network details')
    for (const bad of [null, undefined, {}, { payloadType: 'non_web_uri' }, { payloadType: 'non_web_uri', scheme: 'begin' }]) {
      assert.equal(identifyPayloadKind(bad), null)
    }
  })
})

