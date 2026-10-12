// Module 7: download and non-web payload analysis. Everything here runs on the link's TEXT only.
import { test, describe } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { analyzeDownload, DOWNLOAD_NOTE } from './downloadAnalyzer.js'
import { parseUrl } from './urlParser.js'
import { assessRisk } from './riskEngine.js'
import { classifyRisk } from './riskClassifier.js'
import { analyzePayload } from './scanService.js'
import { rules } from '../rules/index.js'

const analyze = (url) => analyzeDownload(parseUrl(url))
const engine = (url) => assessRisk(url)
const ruleIds = (url) => engine(url).findings.map((f) => f.ruleId)
const downloadIds = (url) => ruleIds(url).filter((id) => id === 'R09' || id === 'R10')
const REQUIRED = 'Download indicator does not prove that the file is malicious.'

describe('the specification example', () => {
  const url = 'https://unknown.example/download/app.apk'
  test('R09 "Download path detected" and R10 "APK file extension detected"', () => {
    const r = engine(url)
    assert.deepEqual(r.findings.map((f) => `${f.ruleId} - ${f.title}`), ['R09 - Download path detected', 'R10 - APK file extension detected'])
  })
  test('the final result is NEEDS REVIEW, not SUSPICIOUS', () => {
    assert.equal(engine(url).verdictLabel, 'NEEDS REVIEW')
    const c = classifyRisk(url)
    assert.equal(c.verdict, 'NEEDS REVIEW')
    assert.equal(c.score, 40) // R10 25 + R09 15
    assert.ok(!c.findings.some((f) => f.ruleId === 'R12')) // both are download findings: no escalation
  })
  test('the analyzer returns the same two structured findings', () => {
    const a = analyze(url)
    assert.deepEqual(a.findings.map((f) => f.ruleId), ['R09', 'R10'])
    assert.equal(a.applicable, true)
    assert.deepEqual(a.file, { name: 'app.apk', extension: 'apk', category: 'executable', typeLabel: 'Android app package' })
  })
})

describe('APK, EXE, ZIP (and the other required extensions)', () => {
  const required = { apk: 'Android app package', exe: 'Windows program', msi: 'Windows installer', dmg: 'macOS disk image', zip: 'ZIP archive', rar: 'RAR archive' }
  for (const [ext, fileType] of Object.entries(required)) {
    test(`.${ext}`, () => {
      const url = `https://unknown.example/files/pack.${ext}`
      const a = analyze(url)
      assert.equal(a.findings.length, 1)
      const [f] = a.findings
      assert.equal(f.ruleId, 'R10')
      assert.equal(f.title, `${ext.toUpperCase()} file extension detected`)
      assert.equal(f.severity, 'REVIEW')
      assert.equal(f.details.extension, ext)
      assert.equal(f.details.fileType, fileType)
      assert.equal(f.details.category, ['zip', 'rar'].includes(ext) ? 'archive' : 'executable')
      assert.deepEqual(downloadIds(url), ['R10'])
      assert.equal(engine(url).verdictLabel, 'NEEDS REVIEW')
    })
  }
  test('an upper-case extension is recognised', () => assert.equal(analyze('https://unknown.example/files/SETUP.EXE').findings.find((f) => f.ruleId === 'R10').title, 'EXE file extension detected'))
  test('a program disguised as a document says so', () => {
    const f = analyze('https://unknown.example/files/invoice.pdf.exe').findings.find((x) => x.ruleId === 'R10')
    assert.equal(f.details.disguisedAs, 'pdf')
    assert.match(f.evidence, /harmless document/)
    assert.ok(f.details.rows.some((r) => r.label === 'Also looks like'))
  })
  test('other program and archive types use the same finding', () => {
    for (const ext of ['jar', 'bat', 'ps1', '7z', 'iso']) assert.equal(analyze(`https://unknown.example/files/x.${ext}`).findings[0].title, `${ext.toUpperCase()} file extension detected`)
  })
})

describe('download path indicators: /download /file /install /setup', () => {
  for (const word of ['download', 'file', 'install', 'setup']) {
    test(`/${word}`, () => {
      const url = `https://unknown.example/${word}/page`
      const [f] = analyze(url).findings
      assert.equal(f.ruleId, 'R09')
      assert.equal(f.title, 'Download path detected')
      assert.deepEqual(f.details.indicators, [word])
      assert.match(f.evidence, new RegExp(`"${word}"`))
      assert.deepEqual(downloadIds(url), ['R09'])
    })
  }
  test('matching ignores case, and works inside a longer path', () => {
    assert.equal(analyze('https://unknown.example/Downloads/Latest').findings[0].details.indicators[0], 'downloads')
    assert.deepEqual(downloadIds('https://unknown.example/a/b/Setup/c'), ['R09'])
  })
  test('a query key can carry the indicator', () => {
    const [f] = analyze('https://unknown.example/get?download=1').findings
    assert.equal(f.details.location, 'query')
    assert.match(f.evidence, /^Link query contains/)
  })
  test('near misses and the host name are not flagged', () => {
    for (const url of ['https://unknown.example/files/a', 'https://unknown.example/downloaded', 'https://unknown.example/profile', 'https://unknown.example/setups', 'https://unknown.example/filesystem', 'https://download.example/', 'https://install.example/index.html']) {
      assert.deepEqual(analyze(url).findings, [], url)
    }
  })
})

describe('PDF: a normal document is never called malicious', () => {
  test('a plain PDF link raises no download finding and is SAFE', () => {
    const url = 'https://portal.example/docs/manual.pdf'
    const a = analyze(url)
    assert.deepEqual(a.findings, [])
    assert.equal(a.file.category, 'document')
    assert.equal(a.file.extension, 'pdf')
    assert.equal(engine(url).verdictLabel, 'SAFE')
    assert.equal(classifyRisk(url).summary, 'No configured structural rule was triggered.')
  })
  test('a PDF behind a /download path is only a download-path review, and says it proves nothing', () => {
    const url = 'https://portal.example/download/manual.pdf'
    assert.deepEqual(downloadIds(url), ['R09']) // no R10: a PDF is not a program or archive
    const r = engine(url)
    assert.equal(r.verdictLabel, 'NEEDS REVIEW')
    const [f] = r.findings
    assert.ok(f.explanation.includes(REQUIRED))
    assert.doesNotMatch(f.explanation, /\bmalicious\b(?!\.)/)
    assert.equal(classifyRisk(url).verdict, 'NEEDS REVIEW')
  })
  test('other documents and images are described, not flagged', () => {
    for (const [file, category] of [['report.docx', 'document'], ['slides.pptx', 'document'], ['photo.jpg', 'image'], ['logo.png', 'image']]) {
      const a = analyze(`https://portal.example/docs/${file}`)
      assert.deepEqual(a.findings, [], file)
      assert.equal(a.file.category, category, file)
    }
  })
})

describe('a normal HTML page', () => {
  test('is not flagged at all', () => {
    for (const url of ['https://portal.example/about/index.html', 'https://portal.example/', 'https://portal.example/login', 'https://portal.example/news/2026/story.php']) {
      assert.deepEqual(analyze(url).findings, [], url)
      assert.equal(engine(url).verdictLabel, 'SAFE', url)
    }
  })
  test('it is described as a web page', () => {
    assert.equal(analyze('https://portal.example/about/index.html').file.category, 'web_page')
    assert.equal(analyze('https://portal.example/').file, null)
    assert.equal(analyze('https://portal.example/login').file.extension, null)
  })
})

describe('non-web payloads follow the existing R02 / R11 logic', () => {
  const cases = [
    // [input, expected rule, classification, kind, engine verdict]
    ['javascript:alert(1)', 'R11', 'active_content', 'Script (active content)', 'SUSPICIOUS'],
    ['javascript(1)', 'R11', 'active_content', null, 'SUSPICIOUS'],
    ['data:text/html,<b>x</b>', 'R11', 'active_content', 'Embedded data', 'SUSPICIOUS'],
    ['file:///manual.pdf', 'R02', 'non_web_scheme', 'Local file path', 'NEEDS REVIEW'],
    ['mailto:help@example.com', 'R02', 'non_web_scheme', 'Email address', 'NEEDS REVIEW'],
    ['tel:+911234567890', 'R02', 'non_web_scheme', 'Phone number', 'NEEDS REVIEW'],
    ['ftp://files.example/a.txt', 'R02', 'non_web_scheme', 'File transfer address', 'NEEDS REVIEW'],
    ['WIFI:T:WPA;S:Net;P:pw;;', 'R02', 'non_web_scheme', 'Wi-Fi network details', 'NEEDS REVIEW'],
  ]
  for (const [input, rule, classification, kind, verdict] of cases) {
    test(`${JSON.stringify(input)} -> ${rule}, ${verdict}`, () => {
      const a = analyze(input)
      assert.equal(a.payload.ruleId, rule)
      assert.equal(a.payload.classification, classification)
      assert.equal(a.payload.kind, kind)
      assert.equal(a.payload.isWeb, false)
      // The analyzer agrees with what the engine actually reports.
      const engineRule = engine(input).findings.find((f) => f.ruleId === 'R02' || f.ruleId === 'R11')
      assert.equal(engineRule.ruleId, rule)
      assert.equal(engine(input).verdictLabel, verdict)
      assert.deepEqual(a.findings, []) // no download finding for these inputs
    })
  }
  test('web links and unreadable text are not classified as non-web', () => {
    assert.deepEqual(
      [analyze('https://portal.example/').payload.classification, analyze('hello world').payload.classification],
      ['web_link', 'unreadable'],
    )
    assert.equal(analyze('https://portal.example/').payload.ruleId, null)
  })
  test('download words inside a script, email or phone payload are NOT download findings', () => {
    for (const input of ['javascript:location="/download/app.apk"', 'mailto:download@example.com?subject=app.zip', 'tel:+911234567890', 'data:text/plain,setup.exe']) {
      assert.deepEqual(downloadIds(input), [], input)
    }
  })
  test('a file: URI that names a program still gets the file-extension finding, alongside R02', () => {
    const ids = ruleIds('file:///setup.exe')
    assert.ok(ids.includes('R02') && ids.includes('R10'))
    assert.deepEqual(ruleIds('file:///manual.pdf'), ['R02'])
  })
  test('the classification is the engine\'s own: the analyzer asks R02 and R11 and does not copy their logic', () => {
    const code = readFileSync(new URL('./downloadAnalyzer.js', import.meta.url), 'utf8').replace(/^\s*\/\/.*$/gm, '')
    assert.match(code, /import \{ R02, R11 \} from '\.\.\/rules\/urlRules\.js'/)
    assert.doesNotMatch(code, /ACTIVE_SCHEMES|'javascript'|'vbscript'|'mailto'|'tel'/)
  })
})

describe('structured findings and the engine', () => {
  test('every analyzer finding has the standard fields and display rows', () => {
    for (const url of ['https://unknown.example/download/app.apk', 'https://unknown.example/files/a.zip', 'https://unknown.example/get?download=1']) {
      for (const f of analyze(url).findings) {
        for (const k of ['ruleId', 'title', 'severity', 'evidence', 'explanation', 'details']) assert.ok(f[k], `${url}: ${k}`)
        assert.ok(['download_path', 'file_extension'].includes(f.details.kind))
        assert.ok(f.details.rows.length >= 2 && f.details.rows.every((r) => typeof r.label === 'string' && typeof r.value === 'string'))
        assert.equal(f.details.note, DOWNLOAD_NOTE)
      }
    }
  })
  test('the engine finding carries the analyzer details', () => {
    const url = 'https://unknown.example/download/app.apk'
    const fromAnalyzer = analyze(url).findings
    const fromEngine = engine(url).findings
    assert.deepEqual(fromEngine.map((f) => f.details), fromAnalyzer.map((f) => f.details))
    assert.deepEqual(fromEngine.map((f) => f.title), fromAnalyzer.map((f) => f.title))
  })
  test('the UI result exposes the details and the specific titles', () => {
    const r = analyzePayload('https://unknown.example/download/app.apk')
    assert.deepEqual(r.findings.map((f) => f.title), ['Download path detected', 'APK file extension detected'])
    assert.deepEqual(r.findings[1].details.rows, [
      { label: 'File name', value: 'app.apk' },
      { label: 'Extension', value: '.apk' },
      { label: 'File type', value: 'Android app package' },
    ])
    assert.equal(r.verdict, 'NEEDS REVIEW')
  })
  test('R09 and R10 are registered once, and the other download rules are unchanged', () => {
    assert.deepEqual(rules.filter((r) => ['R09', 'R10'].includes(r.id)).map((r) => r.id), ['R09', 'R10'])
    assert.deepEqual(ruleIds('http://192.0.2.10/download/setup.exe').sort(), ['R04', 'R09', 'R10', 'R12'].sort())
  })
  test('garbage input never throws and finds nothing', () => {
    for (const bad of [undefined, null, 42, 'x', [], {}, { scheme: 'https' }, { scheme: 'https', path: '/download', queryParams: undefined }]) {
      assert.doesNotThrow(() => analyzeDownload(bad))
    }
    assert.deepEqual(analyzeDownload(null).findings, [])
    assert.equal(analyzeDownload({ scheme: 'https', path: '/download', queryParams: undefined }).findings.length, 1)
  })
})

describe('wording: a download indicator is never proof', () => {
  const CORPUS = [
    'https://unknown.example/download/app.apk', 'https://unknown.example/files/tool.exe', 'https://unknown.example/files/photos.zip',
    'https://unknown.example/files/pack.rar', 'https://unknown.example/files/pack.msi', 'https://unknown.example/files/pack.dmg',
    'https://portal.example/download/manual.pdf', 'https://unknown.example/install/', 'https://unknown.example/setup', 'https://unknown.example/file/1',
    'https://unknown.example/get?download=1', 'https://unknown.example/files/invoice.pdf.exe',
  ]
  test('every R09 and R10 explanation contains the required sentence', () => {
    for (const url of CORPUS) {
      for (const f of engine(url).findings.filter((x) => x.ruleId === 'R09' || x.ruleId === 'R10')) {
        assert.ok(f.explanation.includes(REQUIRED), `${url} ${f.ruleId}`)
      }
    }
    assert.equal(DOWNLOAD_NOTE, REQUIRED)
  })
  test('nothing says a file is malicious, and the file was never fetched', () => {
    const banned = /\b(is|are|was|looks) (malicious|a virus|infected|dangerous|harmful)\b|\bmalware\b|\bvirus\b|\bwill (steal|infect)\b/i
    for (const url of CORPUS) {
      const c = classifyRisk(url)
      for (const text of [c.summary, c.safetyNote, ...c.findings.flatMap((f) => [f.evidence, f.explanation])]) {
        assert.doesNotMatch(text.replace(/\b(does|do|is|are) not (prove|mean|claim|say|show)[^.]*\./gi, ''), banned, `${url}: ${text}`)
      }
      assert.match(c.safetyNote, /not opened/)
    }
    for (const f of engine('https://unknown.example/download/app.apk').findings) assert.match(f.explanation, /not fetched/)
  })
})

describe('determinism and offline operation', () => {
  const INPUTS = [
    'https://unknown.example/download/app.apk', 'https://portal.example/docs/manual.pdf', 'https://portal.example/about/index.html',
    'javascript:alert(1)', 'file:///manual.pdf', 'mailto:help@example.com', 'tel:+911234567890', 'https://unknown.example/files/tool.exe', 'hello world', '',
  ]
  test('same input, same output, every time', () => {
    for (const input of INPUTS) {
      const first = JSON.stringify(analyze(input))
      for (let i = 0; i < 25; i++) assert.equal(JSON.stringify(analyze(input)), first, input)
    }
  })
  test('the parsed object is not modified, even when frozen', () => {
    for (const input of INPUTS) {
      const parsed = parseUrl(input)
      const before = structuredClone(parsed)
      Object.freeze(parsed)
      analyzeDownload(parsed)
      assert.deepEqual(parsed, before, input)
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
      for (const input of INPUTS) { analyzeDownload(parseUrl(input)); assessRisk(input) }
    } finally {
      for (const [n, d] of saved) { if (d) Object.defineProperty(globalThis, n, d); else delete globalThis[n] }
      Date.now = realNow
      Math.random = realRandom
    }
    assert.deepEqual(touched, [])
  })
  test('source guard: the analyzer and download rules import only local files and use no I/O, download or execution API', () => {
    const banned = /\bfetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|\bBlob\b|createObjectURL|FileReader|\bfs\b|child_process|node:(net|dns|http|https|tls|dgram|fs)|new\s+URL\b|window\.open|\blocation\s*\.\s*[A-Za-z_]|\blocation\s*=[^=]|\bdocument\s*\.\s*[A-Za-z_]|\.click\s*\(|\beval\s*\(|new\s+Function|importScripts|Math\.random|Date\.now|new\s+Date/
    for (const f of ['./downloadAnalyzer.js', '../rules/downloadRules.js']) {
      const src = readFileSync(new URL(f, import.meta.url), 'utf8').replace(/\r\n/g, '\n')
      const code = src.replace(/^\s*\/\/.*$/gm, '').replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"|`(?:\\.|[^`\\])*`/g, "''")
      assert.doesNotMatch(code, banned, `${f} uses a banned API`)
      const imports = [...src.matchAll(/^\s*import[\s\S]*?from\s+['"](.+?)['"]/gm)].map((m) => m[1])
      assert.ok(imports.length > 0 && imports.every((p) => p.startsWith('.')), `${f}: ${imports}`)
    }
  })
})
