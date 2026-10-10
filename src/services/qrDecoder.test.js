// QR DECODER + PIPELINE INTEGRATION TESTS (Module 5)
//
// These tests validate:
//   - The scanService pipeline integration (decode payload → parse → assess → classify)
//   - That pasted-URL analysis still works identically
//   - The decoder itself: real QR bit patterns (fixtures/qrMatrices.js) are rendered to pixels
//     and decoded by decodeQRFromPixels, and decodeQRImage is run end to end against a small
//     stand-in for the browser's Image and canvas
//   - That no security logic lives inside the QR decoder

import { test, describe, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolveObjectURL } from 'node:buffer'
import { analyzePayload, analyzeInput } from './scanService.js'
import { classifyRisk } from './riskClassifier.js'
import { decodeQRImage, decodeQRFromPixels } from './qrDecoder.js'
import { QR_FIXTURES } from './fixtures/qrMatrices.js'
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
      ['mailto:help@example.com', PAYLOAD_TYPES.NON_WEB_URI, 'Email address'],
      ['tel:+911234567890', PAYLOAD_TYPES.NON_WEB_URI, 'Phone number'],
      ['WIFI:T:WPA;S:CampusNetwork;P:examplepassword;;', PAYLOAD_TYPES.NON_WEB_URI, 'Wi-Fi network details'],
      ['SMSTO:1234567890:Hello', PAYLOAD_TYPES.NON_WEB_URI, 'Text message'],
      ['BEGIN:VCARD\nVERSION:3.0\nFN:A B\nEND:VCARD', PAYLOAD_TYPES.NON_WEB_URI, 'Contact card (vCard)'],
      ['https://portal.example/login', PAYLOAD_TYPES.WEB_URL, null],
      ['hello world', PAYLOAD_TYPES.MALFORMED, null],
    ]
    for (const [input, expectedType, expectedKind] of cases) {
      const r = analyzePayload(input)
      assert.equal(r.payloadType, expectedType, `${input}: expected ${expectedType}, got ${r.payloadType}`)
      assert.ok(r.payloadTypeLabel, `${input} should have a type label`)
      assert.equal(r.payloadKind, expectedKind, `${input}: kind`)
    }
  })

  test('non-web payloads are not automatically classified as malicious', () => {
    const r = analyzePayload('mailto:help@example.com')
    // mailto has a valid non-web scheme so R02 fires (unusual scheme), but it should
    // not be SUSPICIOUS — it is just NEEDS REVIEW.
    assert.notEqual(r.verdict, 'SUSPICIOUS')
  })

  test('a vCard is reported as a contact card and reviewed, not treated as an error', () => {
    const r = analyzePayload('BEGIN:VCARD')
    assert.equal(r.payloadType, PAYLOAD_TYPES.NON_WEB_URI)
    assert.equal(r.payloadKind, 'Contact card (vCard)')
    assert.equal(r.verdict, 'NEEDS REVIEW')
    assert.deepEqual(r.findings.map((f) => f.ruleId), ['R02'])
    assert.match(r.findings[0].detail, /contact or calendar card/)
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

describe('analyzePayload agrees with the Module 3/4 pipeline', () => {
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
    test(`"${payload}" gets the verdict, score, summary and findings of the Module 3/4 pipeline`, () => {
      const viaScanService = analyzePayload(payload)
      const direct = classifyRisk(payload) // parser -> rules -> classifier, without scanService
      assert.equal(viaScanService.verdict, direct.verdict, 'verdict mismatch')
      assert.equal(viaScanService.score, direct.score, 'score mismatch')
      assert.equal(viaScanService.summary, direct.summary, 'summary mismatch')
      assert.deepEqual(viaScanService.findings.map((f) => f.ruleId), direct.findings.map((f) => f.ruleId), 'findings mismatch')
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

  test('qrDecoder.js exports only decodeQRImage and decodeQRFromPixels', () => {
    const code = readFileSync(new URL('./qrDecoder.js', import.meta.url), 'utf8')
    const exports = [...code.matchAll(/export\s+(async\s+)?function\s+(\w+)/g)].map((m) => m[2])
    assert.deepEqual([...exports].sort(), ['decodeQRFromPixels', 'decodeQRImage'])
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

// ─── The decoder itself ───────────────────────────────────────────────────────

/** Renders a QR bit matrix ('1' = dark) to RGBA pixels. */
function renderMatrix(rows, { scale = 4, quiet = 4, invert = false } = {}) {
  const n = rows.length
  const size = (n + 2 * quiet) * scale
  const data = new Uint8ClampedArray(size * size * 4)
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const mx = Math.floor(x / scale) - quiet
      const my = Math.floor(y / scale) - quiet
      const dark = mx >= 0 && my >= 0 && mx < n && my < n && rows[my][mx] === '1'
      const v = dark !== invert ? 0 : 255
      const o = (y * size + x) * 4
      data[o] = data[o + 1] = data[o + 2] = v
      data[o + 3] = 255
    }
  }
  return { data, width: size, height: size }
}

const fixture = (name) => QR_FIXTURES.find((f) => f.name === name)

describe('decodeQRFromPixels: real QR codes', () => {
  for (const f of QR_FIXTURES) {
    test(`decodes "${f.name}" exactly`, () => {
      const { data, width, height } = renderMatrix(f.rows)
      assert.deepEqual(decodeQRFromPixels(data, width, height), { payload: f.text })
    })
  }

  test('the decoded text keeps non-ASCII characters (UTF-8) intact', () => {
    const { data, width, height } = renderMatrix(fixture('unicode-host').rows)
    assert.equal(decodeQRFromPixels(data, width, height).payload, 'https://p\u0430ypal.example/')
  })

  test('survives small modules, a missing quiet zone and inverted colours', () => {
    const f = fixture('plain-safe-url')
    for (const opts of [{ scale: 2 }, { quiet: 0 }, { invert: true }, { scale: 9, quiet: 6 }]) {
      const { data, width, height } = renderMatrix(f.rows, opts)
      assert.equal(decodeQRFromPixels(data, width, height).payload, f.text, JSON.stringify(opts))
    }
  })

  test('a blank image reports that no QR code was found', () => {
    const data = new Uint8ClampedArray(200 * 200 * 4).fill(255)
    assert.match(decodeQRFromPixels(data, 200, 200).error, /No QR code was detected/)
  })

  test('deterministic noise is not mistaken for a QR code', () => {
    const data = new Uint8ClampedArray(200 * 200 * 4)
    let seed = 12345
    for (let i = 0; i < data.length; i += 4) {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff
      data[i] = data[i + 1] = data[i + 2] = seed & 1 ? 255 : 0
      data[i + 3] = 255
    }
    assert.match(decodeQRFromPixels(data, 200, 200).error, /No QR code was detected/)
  })

  test('malformed pixel buffers return an error instead of throwing', () => {
    assert.match(decodeQRFromPixels(new Uint8ClampedArray(10), 100, 100).error, /unexpected error/)
  })

  test('same pixels always give the same result', () => {
    const { data, width, height } = renderMatrix(fixture('wifi').rows)
    const first = JSON.stringify(decodeQRFromPixels(data, width, height))
    for (let i = 0; i < 10; i++) assert.equal(JSON.stringify(decodeQRFromPixels(data, width, height)), first)
  })
})

describe('QR image -> analysis is identical to pasting the same text', () => {
  for (const f of QR_FIXTURES) {
    test(`${f.name}`, () => {
      const { data, width, height } = renderMatrix(f.rows)
      const decoded = decodeQRFromPixels(data, width, height)
      assert.equal(decoded.payload, f.text)
      // The payload read from the IMAGE gives exactly the result of pasting the text.
      assert.deepEqual(analyzePayload(decoded.payload), analyzeInput({ type: 'url', text: f.text }))
    })
  }

  test('required cases give the required verdicts', () => {
    const verdictOf = (name) => {
      const { data, width, height } = renderMatrix(fixture(name).rows)
      return analyzePayload(decodeQRFromPixels(data, width, height).payload)
    }
    assert.equal(verdictOf('deceptive-userinfo').verdict, 'SUSPICIOUS')
    assert.ok(verdictOf('deceptive-userinfo').findings.some((f) => f.ruleId === 'R03'))
    assert.equal(verdictOf('javascript-bare').verdict, 'SUSPICIOUS')
    assert.ok(verdictOf('javascript-bare').findings.some((f) => f.ruleId === 'R11'))
    assert.equal(verdictOf('plain-safe-url').verdict, 'SAFE')
    const wifi = verdictOf('wifi')
    assert.equal(wifi.verdict, 'NEEDS REVIEW')
    assert.equal(wifi.payloadTypeLabel, 'Non-web payload')
    assert.equal(wifi.payloadKind, 'Wi-Fi network details')
  })
})

describe('decodeQRImage: file handling', () => {
  // A tiny stand-in for the browser's Image and canvas. A fake "image file" is an 8-byte
  // header (width, height as 32-bit integers) followed by raw RGBA pixels.
  const saved = {}
  before(() => {
    saved.Image = globalThis.Image
    saved.document = globalThis.document
    globalThis.Image = class {
      set src(url) {
        queueMicrotask(async () => {
          const blob = resolveObjectURL(url)
          const bytes = blob ? new Uint8Array(await blob.arrayBuffer()) : new Uint8Array(0)
          if (bytes.length < 8) { this.onerror?.(); return }
          const view = new DataView(bytes.buffer, bytes.byteOffset)
          this.naturalWidth = view.getUint32(0)
          this.naturalHeight = view.getUint32(4)
          this.rgba = bytes.subarray(8)
          this.onload?.()
        })
      }
    }
    globalThis.document = {
      createElement() {
        const canvas = {
          width: 0,
          height: 0,
          getContext: () => ({
            drawImage(img) { canvas.img = img },
            getImageData: (x, y, w, h) => ({ data: new Uint8ClampedArray(canvas.img.rgba), width: w, height: h }),
          }),
        }
        return canvas
      },
    }
  })
  after(() => {
    globalThis.Image = saved.Image
    if (saved.document === undefined) delete globalThis.document
    else globalThis.document = saved.document
  })

  function fakeImageFile({ data, width, height }, { name = 'qr.png', type = 'image/png' } = {}) {
    const bytes = new Uint8Array(8 + data.length)
    const view = new DataView(bytes.buffer)
    view.setUint32(0, width)
    view.setUint32(4, height)
    bytes.set(data, 8)
    return new File([bytes], name, { type })
  }

  test('decodes an uploaded image and returns the payload as text', async () => {
    const f = fixture('deceptive-userinfo')
    assert.deepEqual(await decodeQRImage(fakeImageFile(renderMatrix(f.rows))), { payload: f.text })
  })

  test('an image whose browser-reported type is empty is still tried', async () => {
    const f = fixture('plain-safe-url')
    assert.deepEqual(await decodeQRImage(fakeImageFile(renderMatrix(f.rows), { type: '' })), { payload: f.text })
  })

  test('image -> decoder -> pipeline gives the verdict for the required example', async () => {
    const decoded = await decodeQRImage(fakeImageFile(renderMatrix(fixture('deceptive-userinfo').rows)))
    const r = analyzePayload(decoded.payload)
    assert.equal(r.verdict, 'SUSPICIOUS')
    assert.equal(r.parsed.host, 'login.example')
    assert.equal(r.parsed.userinfo, 'campus.example')
  })

  test('an image without a QR code gives a clear error', async () => {
    const blank = { data: new Uint8ClampedArray(120 * 120 * 4).fill(255), width: 120, height: 120 }
    assert.match((await decodeQRImage(fakeImageFile(blank))).error, /No QR code was detected/)
  })

  test('a corrupt image gives a clear error', async () => {
    const corrupt = new File([new Uint8Array([1, 2, 3])], 'bad.png', { type: 'image/png' })
    assert.match((await decodeQRImage(corrupt)).error, /could not be loaded as an image/)
  })

  test('an image with zero dimensions gives a clear error', async () => {
    assert.match((await decodeQRImage(fakeImageFile({ data: new Uint8ClampedArray(0), width: 0, height: 0 }))).error, /zero dimensions/)
  })

  test('missing, non-file and non-image input are rejected before anything is read', async () => {
    assert.match((await decodeQRImage(undefined)).error, /No file was provided/)
    assert.match((await decodeQRImage({ type: 'image/png' })).error, /not a valid file/)
    assert.match((await decodeQRImage(new File(['hi'], 'a.txt', { type: 'text/plain' }))).error, /Unsupported file type/)
  })
})
