// Shared vocabulary for the rule engine: severities, verdicts, rule metadata,
// and the single factory every rule uses to build a finding.

export const SEVERITY = Object.freeze({ REVIEW: 'REVIEW', SUSPICIOUS: 'SUSPICIOUS' })
export const SEVERITY_RANK = Object.freeze({ REVIEW: 1, SUSPICIOUS: 2 })

export const VERDICT = Object.freeze({ SAFE: 'SAFE', NEEDS_REVIEW: 'NEEDS_REVIEW', SUSPICIOUS: 'SUSPICIOUS' })
export const VERDICT_LABEL = Object.freeze({ SAFE: 'SAFE', NEEDS_REVIEW: 'NEEDS REVIEW', SUSPICIOUS: 'SUSPICIOUS' })

export const CATEGORY = Object.freeze({ URL: 'url', PHISHING: 'phishing', DOWNLOAD: 'download', META: 'meta' })

// Schemes whose purpose is to run code rather than show a page.
export const ACTIVE_SCHEMES = new Set(['javascript', 'vbscript', 'data'])
// Schemes whose path is a real file path, so file-name rules make sense.
export const FILE_PATH_SCHEMES = new Set(['http', 'https', 'ftp', 'ftps', 'sftp', 'file'])

const { REVIEW, SUSPICIOUS } = SEVERITY
const def = (id, title, category, severities) =>
  Object.freeze({ id, title, category, severities, severity: severities[0] })

export const RULE_DEFS = Object.freeze({
  R01: def('R01', 'Malformed or unsupported URL', CATEGORY.URL, [REVIEW]),
  R02: def('R02', 'Unusual or non-web scheme', CATEGORY.URL, [REVIEW]),
  R03: def('R03', 'Login information ("@") in the address', CATEGORY.URL, [SUSPICIOUS]),
  R04: def('R04', 'IP address instead of a domain name', CATEGORY.URL, [REVIEW]),
  R05: def('R05', 'Possible look-alike hostname', CATEGORY.PHISHING, [REVIEW, SUSPICIOUS]),
  R06: def('R06', 'Unicode look-alike characters', CATEGORY.PHISHING, [REVIEW]),
  R07: def('R07', 'Credential or verification wording in the link', CATEGORY.PHISHING, [REVIEW]),
  R08: def('R08', 'Shortened link', CATEGORY.PHISHING, [REVIEW]),
  R09: def('R09', 'Download path detected', CATEGORY.DOWNLOAD, [REVIEW]),
  // R10's findings name the extension, e.g. "APK file extension detected"; this is the generic fallback.
  R10: def('R10', 'File extension detected', CATEGORY.DOWNLOAD, [REVIEW]),
  R11: def('R11', 'Active-content scheme', CATEGORY.URL, [SUSPICIOUS]),
  // Escalation: raises the overall verdict to SUSPICIOUS; implemented in riskEngine.js.
  R12: def('R12', 'Multiple indicators', CATEGORY.META, [SUSPICIOUS]),
})

/**
 * Builds a finding: { ruleId, title, severity, evidence, explanation } (+ category).
 * `evidence` is what was seen in the text; `explanation` is why it matters.
 * Wording must stay factual: structural signals, never claims about intent.
 * `details` is optional structured evidence for the UI (look-alike and download checks); when
 * absent the finding has exactly the five standard fields plus `category`.
 * `title` optionally replaces the rule's default title with a more specific one.
 */
export function createFinding(ruleId, { evidence, explanation, severity, details, title }) {
  const d = RULE_DEFS[ruleId]
  if (!d) throw new Error(`Unknown rule id: ${ruleId}`)
  const sev = severity ?? d.severity
  if (!d.severities.includes(sev)) throw new Error(`${ruleId} cannot use severity ${sev}`)
  if (!evidence || !explanation) throw new Error(`${ruleId} finding needs evidence and explanation`)
  return { ruleId, title: title || d.title, severity: sev, category: d.category, evidence, explanation, ...(details ? { details } : {}) }
}
