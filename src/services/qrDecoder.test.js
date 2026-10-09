// QR DECODER + PIPELINE INTEGRATION TESTS (Module 5)
//
// The QR decoder (qrDecoder.js) requires browser APIs (Image, Canvas, URL.createObjectURL),
// so full end-to-end decode tests run in the browser. These tests validate:
//   - The scanService pipeline integration (decode payload → parse → assess → classify)
//   - That pasted-URL analysis still works identically
//   - That the QR decoder module exports the expected API
//   - That no security logic lives inside the QR decoder
//
// Tests that can only run in a browser environment (actual image decoding) are
// documented but tested via the application itself.

import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { analyzePayload, analyzeInput } from './scanService.js'
import { classifyRisk } from './riskClassifier.js'
import { assessRisk } from './riskEngine.js'
import { PAYLOAD_TYPES } from './urlParser.js'

// ─── Pipeline integration tests ───────────────────────────────────────────────
// These verify that a decoded QR payload enters the same pipeline as pasted input.

describe('scanService pipeline', () => {
  test('analyzePayload returns the required fields', () => {
    const r = analyzePayload('https://portal.example/login')
    for (const k of ['rawInput', 'riskLevel', 'score', 'summary', 'safetyNote', 'verdict', 'parsed', 'findings', 'payloadType', 'payloadTypeLabel']) {
      assert.ok(k in r, `missing ${k}`)
    }
    assert.ok(['high', 'medium', 'low'].includes(r.riskLevel))
    assert.equal(typeof r.score, 'number')
  })

  test('a safe URL gets the same classification as classifyRisk', () => {
    const pipe = analyzePayload('https://portal.example/login')
    const direct = classifyRisk('https://portal.example/login')
    assert.equal(pipe.verdict, direct.verdict)
    assert.equal(pipe.score, direct.score)
    assert.equal(pipe.summary, direct.summary)
  })

  test('deceptive URL: https://campus.example@login.example/verify', () => {
    const r = analyzePayload('https://campus.example@login.example/verify')
    assert.equal(r.riskLevel, 'high')
    assert.equal(r.verdict, 'SUSPICIOUS')
    assert.ok(r.findings.some((f) => f.ruleId === 'R03'))
    assert.ok(r.score >= 60)
  })

  test('javascript-like text: javascript(1)', () => {
    const r = analyzePayload('javascript(1)')
    assert.equal(r.verdict, 'SUSPICIOUS')
    assert.ok(r.findings.some((f) => f.ruleId === 'R11'))
    // The text was never executed — we just ran string-based rules on it.
  })

  test('javascript:alert(1)', () => {
    const r = analyzePayload('javascript:alert(1)')
    assert.equal(r.verdict, 'SUSPICIOUS')
    assert.ok(r.findings.some((f) => f.ruleId === 'R11'))
  })

  test('non-web payloads are classified correctly', () => {
    const cases = [
      ['mailto:help@example.com', PAYLOAD_TYPES.NON_WEB_URI],
      ['tel:+911234567890', PAYLOAD_TYPES.NON_WEB_URI],
      ['WIFI:T:WPA;S:CampusNetwork;P:examplepassword;;', PAYLOAD_TYPES.NON_WEB_URI],
      ['SMSTO:1234567890:Hello', PAYLOAD_TYPES.NON_WEB_URI],
    ]
    for (const [input, expectedType] of cases) {
      const r = analyzePayload(input)
      assert.equal(r.payloadType, expectedType, `${input}: expected ${expectedType}, got ${r.payloadType}`)
      assert.ok(r.payloadTypeLabel, `${input} should have a type label`)
    }
  })

  test('non-web payloads are not automatically classified as malicious', () => {
    const r = analyzePayload('mailto:help@example.com')
    // mailto has a valid non-web scheme so R02 fires (unusual scheme), but it should
    // not be SUSPICIOUS — it is just NEEDS REVIEW.
    assert.notEqual(r.verdict, 'SUSPICIOUS')
  })

  test('vCard payload is handled as text', () => {
    const r = analyzePayload('BEGIN:VCARD')
    // No scheme found → malformed, but it's not an error state
    assert.ok(r.payloadType)
    assert.ok(r.findings.length >= 0) // may or may not trigger rules
  })
})

describe('analyzeInput legacy interface', () => {
  test('accepts { type: "url", text } from URLInput', () => {
    const r = analyzeInput({ type: 'url', text: 'https://portal.example/login' })
    assert.equal(r.verdict, 'SAFE')
    assert.equal(r.score, 0)
  })

  test('accepts a plain string', () => {
    const r = analyzeInput('https://portal.example/login')
    assert.equal(r.verdict, 'SAFE')
  })

  test('empty input is never SAFE', () => {
    assert.notEqual(analyzeInput('').verdict, 'SAFE')
    assert.notEqual(analyzeInput({ type: 'url', text: '' }).verdict, 'SAFE')
  })
})

// ─── QR-decoded payload gets the same analysis as pasted input ────────────────

describe('QR payload produces identical analysis to pasted input', () => {
  const CORPUS = [
    'https://portal.example/login',
    'https://campus.example@login.example/verify',
    'http://192.0.2.10/login',
    'javascript(1)',
    'javascript:alert(1)',
    'https://campu5.example/form',
    'file:///manual.pdf',
    'https://portal.example/download/manual.pdf',
    'https://unknown.example/download/app.apk',
    'mailto:a@b.example',
    'data:text/html,<b>x</b>',
  ]

  for (const payload of CORPUS) {
    test(`"${payload}" gives identical result from analyzePayload and analyzeInput`, () => {
      const fromQR = analyzePayload(payload)
      const fromPaste = analyzeInput({ type: 'url', text: payload })
      assert.equal(fromQR.verdict, fromPaste.verdict, 'verdict mismatch')
      assert.equal(fromQR.score, fromPaste.score, 'score mismatch')
      assert.equal(fromQR.riskLevel, fromPaste.riskLevel, 'riskLevel mismatch')
      assert.equal(fromQR.summary, fromPaste.summary, 'summary mismatch')
      assert.deepEqual(fromQR.findings.map((f) => f.ruleId), fromPaste.findings.map((f) => f.ruleId), 'findings mismatch')
    })
  }
})

// ─── Existing pasted-URL analysis continues to work ───────────────────────────

describe('existing pasted-URL analysis is unaffected', () => {
  test('T01 portal.example is SAFE', () => {
    assert.equal(analyzeInput({ type: 'url', text: 'https://portal.example/login' }).verdict, 'SAFE')
  })
  test('T02 deceptive URL is SUSPICIOUS', () => {
    assert.equal(analyzeInput({ type: 'url', text: 'https://campus.example@login.example/verify' }).verdict, 'SUSPICIOUS')
  })
  test('T03 IP address is NEEDS REVIEW', () => {
    assert.equal(analyzeInput({ type: 'url', text: 'http://192.0.2.10/login' }).verdict, 'NEEDS REVIEW')
  })
  test('T05 javascript scheme is SUSPICIOUS', () => {
    assert.equal(analyzeInput({ type: 'url', text: 'javascript:alert(1)' }).verdict, 'SUSPICIOUS')
  })
})

// ─── QR decoder does not contain security logic ────────────────────────────────

describe('QR decoder separation of concerns', () => {
  test('qrDecoder.js contains no risk engine or rule imports', () => {
    const code = readFileSync(new URL('./qrDecoder.js', import.meta.url), 'utf8')
    assert.doesNotMatch(code, /riskEngine|riskClassifier|assessRisk|classifyRisk|parseUrl/)
    assert.doesNotMatch(code, /import.*from.*rules/)
    assert.doesNotMatch(code, /SUSPICIOUS|SAFE|NEEDS.REVIEW|VERDICT/)
  })

  test('qrDecoder.js does not make network requests', () => {
    const code = readFileSync(new URL('./qrDecoder.js', import.meta.url), 'utf8')
    // Remove comments before checking
    const codeOnly = code.replace(/^\s*\/\/.*$/gm, '').replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
    assert.doesNotMatch(codeOnly, /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon/)
    assert.doesNotMatch(codeOnly, /\bnavigat(e|or)\b|\blocation\s*[.[=]/)
  })

  test('qrDecoder.js exports only decodeQRImage', () => {
    const code = readFileSync(new URL('./qrDecoder.js', import.meta.url), 'utf8')
    const exports = [...code.matchAll(/export\s+(async\s+)?function\s+(\w+)/g)].map((m) => m[2])
    assert.deepEqual(exports, ['decodeQRImage'])
  })
})

// ─── No network requests from the analysis pipeline ───────────────────────────

describe('no network requests from analysis', () => {
  test('analyzePayload never touches network globals', () => {
    const names = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource']
    const saved = names.map((n) => [n, Object.getOwnPropertyDescriptor(globalThis, n)])
    const touched = []
    for (const n of names) Object.defineProperty(globalThis, n, { configurable: true, get() { touched.push(n); throw new Error(n) } })
    try {
      for (const input of ['https://portal.example/', 'javascript(1)', 'mailto:a@b.example', 'WIFI:T:WPA;S:Net;P:pw;;']) {
        analyzePayload(input)
      }
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
    }
    assert.deepEqual(touched, [])
  })
})

// ─── Result shape tests ──────────────────────────────────────────────────────

describe('result shape for UI consumption', () => {
  test('findings have id, ruleId, severity, title, detail', () => {
    const r = analyzePayload('https://campus.example@login.example/verify')
    for (const f of r.findings) {
      for (const k of ['id', 'ruleId', 'severity', 'title', 'detail']) assert.ok(f[k], `finding missing ${k}`)
      assert.ok(['high', 'medium', 'low'].includes(f.severity), `invalid severity: ${f.severity}`)
    }
  })

  test('parsed object has scheme, host, port, path, query, fragment', () => {
    const r = analyzePayload('https://portal.example:8080/path?q=1#frag')
    assert.equal(r.parsed.scheme, 'https')
    assert.equal(r.parsed.host, 'portal.example')
    assert.equal(r.parsed.port, '8080')
    assert.equal(r.parsed.path, '/path')
    assert.equal(r.parsed.query, 'q=1')
    assert.equal(r.parsed.fragment, 'frag')
  })

  test('riskLevel is always one of high, medium, low', () => {
    const inputs = ['https://portal.example/', 'http://192.0.2.10/', 'javascript:alert(1)']
    for (const input of inputs) {
      assert.ok(['high', 'medium', 'low'].includes(analyzePayload(input).riskLevel), input)
    }
  })
})
