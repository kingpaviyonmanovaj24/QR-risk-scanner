// Download rules: R09, R10.
import { createFinding, FILE_PATH_SCHEMES } from './ruleDefinitions.js'
import { tokenize } from '../utils/domain.js'
import { DOWNLOAD_TERMS, EXECUTABLE_EXTENSIONS, ARCHIVE_EXTENSIONS, DOCUMENT_EXTENSIONS } from '../data/riskLists.js'

const hasFilePath = (p) => FILE_PATH_SCHEMES.has(p.scheme) && typeof p.path === 'string' && p.path !== ''

export const R09 = {
  id: 'R09',
  evaluate(p) {
    if (!hasFilePath(p)) return []
    const fromPath = tokenize(p.path).filter((t) => DOWNLOAD_TERMS.has(t))
    const fromQuery = p.queryParams.flatMap((q) => tokenize(q.key)).filter((t) => DOWNLOAD_TERMS.has(t))
    const terms = [...new Set([...fromPath, ...fromQuery])]
    if (terms.length === 0) return []
    return [createFinding('R09', {
      evidence: `Link ${fromPath.length ? `path "${p.path}"` : 'query'} contains ${terms.map((t) => `"${t}"`).join(', ')}.`,
      explanation: 'Links like this usually start a file transfer rather than show a page. Make sure you expected a download from this source. The file was not fetched.',
    })]
  },
}

export const R10 = {
  id: 'R10',
  evaluate(p) {
    if (!hasFilePath(p) || !p.extension) return []
    const ext = p.extension
    const exec = Object.hasOwn(EXECUTABLE_EXTENSIONS, ext) ? EXECUTABLE_EXTENSIONS[ext] : null
    const arch = Object.hasOwn(ARCHIVE_EXTENSIONS, ext) ? ARCHIVE_EXTENSIONS[ext] : null
    if (!exec && !arch) return []

    const parts = p.filename.toLowerCase().split('.')
    const inner = parts.length > 2 ? parts[parts.length - 2] : null
    const disguise = inner && DOCUMENT_EXTENSIONS.has(inner) ? ` The name also contains ".${inner}", which can make it look like a harmless document.` : ''
    return [createFinding('R10', {
      evidence: `File name "${p.filename}" ends in .${ext} (${exec ?? arch}).${disguise}`,
      explanation: exec
        ? 'Program, installer and script files can change a device when opened. They deserve a check of where they came from before anything is run.'
        : 'Archives can bundle several files, including programs, which hides what is inside until it is unpacked.',
    })]
  },
}

export const downloadRules = [R09, R10]
