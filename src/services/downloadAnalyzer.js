// DOWNLOAD & NON-WEB PAYLOAD ANALYZER (Module 7)
//
// Looks for download-oriented structure in the TEXT of a link and classifies non-web payloads.
// It reads only the fields the parser already extracted from the text: it never downloads a file,
// opens or resolves the URL, inspects the remote file, runs anything, or makes a network request.
//
//   Path indicators   /download  /file  /install  /setup  (and close variants)    -> R09
//   File extensions   .apk .exe .msi .dmg .zip .rar (and other program/archive types) -> R10
//   Non-web payloads  javascript: file: mailto: tel: ...                           -> R11 / R02
//
// Non-web classification is NOT re-implemented here: the existing R11 (active content) and R02
// (non-web scheme) rules are asked, so there is one definition of those rules.
//
// A download indicator is a reason for a person to check where a link came from. It is not
// evidence that a file is harmful, and a normal PDF or web page is never flagged.
import { PAYLOAD_TYPES } from './urlParser.js'
import { tokenize } from '../utils/domain.js'
import { identifyPayloadKind } from '../utils/payloadKinds.js'
import { FILE_PATH_SCHEMES, SEVERITY } from '../rules/ruleDefinitions.js'
import { R02, R11 } from '../rules/urlRules.js'
import {
  DOWNLOAD_TERMS, EXECUTABLE_EXTENSIONS, ARCHIVE_EXTENSIONS, DOCUMENT_EXTENSIONS, IMAGE_EXTENSIONS, WEB_PAGE_EXTENSIONS,
} from '../data/riskLists.js'

/** Appended to every download finding's explanation. */
export const DOWNLOAD_NOTE = 'Download indicator does not prove that the file is malicious.'

/** True when the scheme has a real file path (http, https, ftp, file, ...), so path rules make sense. */
const hasFilePath = (p) => FILE_PATH_SCHEMES.has(p.scheme) && typeof p.path === 'string' && p.path !== ''

const quoted = (words) => words.map((w) => `"${w}"`).join(', ')

/** What kind of file the link names, from its extension alone. Descriptive only. */
function categoryOf(ext) {
  if (Object.hasOwn(EXECUTABLE_EXTENSIONS, ext)) return 'executable'
  if (Object.hasOwn(ARCHIVE_EXTENSIONS, ext)) return 'archive'
  if (WEB_PAGE_EXTENSIONS.has(ext)) return 'web_page'
  if (IMAGE_EXTENSIONS.has(ext)) return 'image'
  if (DOCUMENT_EXTENSIONS.has(ext)) return 'document'
  return 'other'
}

/** The file the link names: { name, extension, category, typeLabel }, or null when there is none. */
function describeFile(p) {
  if (!hasFilePath(p) || !p.filename) return null
  const ext = p.extension ?? null
  return {
    name: p.filename,
    extension: ext,
    category: ext ? categoryOf(ext) : null,
    typeLabel: ext ? EXECUTABLE_EXTENSIONS[ext] ?? ARCHIVE_EXTENSIONS[ext] ?? null : null,
  }
}

/** R09: a path or query word that usually starts a file transfer. */
function downloadPathFinding(p) {
  if (!hasFilePath(p)) return null
  const fromPath = tokenize(p.path).filter((t) => DOWNLOAD_TERMS.has(t))
  const fromQuery = (p.queryParams ?? []).flatMap((q) => tokenize(q.key)).filter((t) => DOWNLOAD_TERMS.has(t))
  const indicators = [...new Set([...fromPath, ...fromQuery])]
  if (indicators.length === 0) return null

  const inPath = fromPath.length > 0
  return {
    ruleId: 'R09',
    title: 'Download path detected',
    severity: SEVERITY.REVIEW,
    evidence: `Link ${inPath ? `path "${p.path}"` : 'query'} contains ${quoted(indicators)}.`,
    explanation: `Links like this usually start a file transfer rather than show a page. Make sure you expected a download from this source. The file was not fetched. ${DOWNLOAD_NOTE}`,
    details: {
      kind: 'download_path',
      location: inPath ? 'path' : 'query',
      path: p.path,
      indicators,
      rows: [
        { label: inPath ? 'Path' : 'Query', value: inPath ? p.path : p.query },
        { label: 'Indicator', value: indicators.join(', ') },
      ],
      note: DOWNLOAD_NOTE,
    },
  }
}

/** R10: a program or archive file extension (.apk, .exe, .msi, .dmg, .zip, .rar, ...). */
function fileExtensionFinding(p) {
  if (!hasFilePath(p) || !p.extension) return null
  const ext = p.extension
  const category = categoryOf(ext)
  if (category !== 'executable' && category !== 'archive') return null
  const fileType = EXECUTABLE_EXTENSIONS[ext] ?? ARCHIVE_EXTENSIONS[ext]

  // "invoice.pdf.exe": the inner extension can make a program look like a document.
  const parts = p.filename.toLowerCase().split('.')
  const inner = parts.length > 2 ? parts[parts.length - 2] : null
  const disguisedAs = inner && DOCUMENT_EXTENSIONS.has(inner) ? inner : null

  const what = category === 'executable'
    ? 'Program, installer and script files can change a device when opened. They deserve a check of where they came from before anything is run.'
    : 'Archives can bundle several files, including programs, which hides what is inside until it is unpacked.'

  return {
    ruleId: 'R10',
    title: `${ext.toUpperCase()} file extension detected`,
    severity: SEVERITY.REVIEW,
    evidence: `File name "${p.filename}" ends in .${ext} (${fileType}).${disguisedAs ? ` The name also contains ".${disguisedAs}", which can make it look like a harmless document.` : ''}`,
    explanation: `${what} The file was not fetched, opened or inspected. ${DOWNLOAD_NOTE}`,
    details: {
      kind: 'file_extension',
      fileName: p.filename,
      extension: ext,
      fileType,
      category,
      disguisedAs,
      rows: [
        { label: 'File name', value: p.filename },
        { label: 'Extension', value: `.${ext}` },
        { label: 'File type', value: fileType },
        ...(disguisedAs ? [{ label: 'Also looks like', value: `.${disguisedAs} document` }] : []),
      ],
      note: DOWNLOAD_NOTE,
    },
  }
}

/**
 * Classifies a payload as a web link or a non-web payload, using the existing rules:
 * R11 for active content (javascript:, vbscript:, data:), R02 for any other non-web scheme
 * (file:, mailto:, tel:, ...).
 */
function classifyPayload(p) {
  // R11 reads the parsed text, so an object without it (not from parseUrl) cannot be classified.
  const fired = typeof p.input === 'string' ? [R11, R02].find((rule) => rule.evaluate(p).length > 0) : undefined
  const isWeb = p.payloadType === PAYLOAD_TYPES.WEB_URL
  return {
    payloadType: p.payloadType ?? null,
    scheme: p.scheme ?? null,
    kind: identifyPayloadKind(p), // e.g. "Phone number", or null
    isWeb,
    ruleId: fired ? fired.id : null, // 'R11' | 'R02' | null
    classification: fired ? (fired.id === 'R11' ? 'active_content' : 'non_web_scheme') : isWeb ? 'web_link' : 'unreadable',
  }
}

/**
 * Analyzes a parsed payload (the output of parseUrl). Pure and deterministic; no I/O.
 *
 * @param {object} parsed  result of parseUrl()
 * @returns {{
 *   applicable: boolean,
 *   file: { name: string, extension: string|null, category: string|null, typeLabel: string|null } | null,
 *   payload: { payloadType: string|null, scheme: string|null, kind: string|null, isWeb: boolean, ruleId: string|null, classification: string },
 *   findings: Array<{ ruleId: string, title: string, severity: string, evidence: string, explanation: string, details: object }>
 * }}
 */
export function analyzeDownload(parsed) {
  const p = parsed && typeof parsed === 'object' ? parsed : {}
  return {
    applicable: hasFilePath(p),
    file: describeFile(p),
    payload: classifyPayload(p),
    findings: [downloadPathFinding(p), fileExtensionFinding(p)].filter(Boolean),
  }
}
