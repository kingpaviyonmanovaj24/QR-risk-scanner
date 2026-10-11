// SCAN SERVICE (Module 5 integration)
//
// Shared entry point that routes both pasted-URL and QR-decoded payloads
// through the same pipeline: Module 2 (parser) → Module 3 (rule engine)
// → Module 4 (risk classifier). Never fetches or opens the submitted input.
import { assessRisk } from './riskEngine.js'
import { classifyAssessment } from './riskClassifier.js'
import { PAYLOAD_TYPES } from './urlParser.js'
import { identifyPayloadKind } from '../utils/payloadKinds.js'

/** Maps Module 4 verdicts to the risk-level keys used by the UI. */
function verdictToLevel(verdict) {
  if (verdict === 'SUSPICIOUS') return 'high'
  if (verdict === 'NEEDS REVIEW') return 'medium'
  return 'low'
}

/** Human-readable labels for payload types. */
const PAYLOAD_TYPE_LABELS = {
  [PAYLOAD_TYPES.WEB_URL]: 'Web URL',
  [PAYLOAD_TYPES.NON_WEB_URI]: 'Non-web payload',
  [PAYLOAD_TYPES.MALFORMED]: 'Unrecognized or malformed text',
}

/**
 * Analyzes a text payload through the full pipeline.
 * Called from both URL-paste and QR-decode flows.
 * @param {string} text  The raw text to analyze.
 * @returns {object}  Result object consumed by the React UI.
 */
export function analyzePayload(text) {
  const assessment = assessRisk(text)
  const classification = classifyAssessment(assessment)
  const parsed = assessment.parsed

  return {
    rawInput: parsed.rawInput,
    riskLevel: verdictToLevel(classification.verdict),
    score: classification.score,
    summary: classification.summary,
    safetyNote: classification.safetyNote,
    verdict: classification.verdict,
    reviewPriority: classification.reviewPriority,
    payloadType: parsed.payloadType,
    payloadTypeLabel: PAYLOAD_TYPE_LABELS[parsed.payloadType] ?? parsed.payloadType,
    payloadKind: identifyPayloadKind(parsed), // e.g. "Wi-Fi network details", or null
    parsed: {
      scheme: parsed.scheme,
      host: parsed.hostname,
      port: parsed.port != null ? String(parsed.port) : '',
      path: parsed.path,
      query: parsed.query,
      fragment: parsed.fragment,
      userinfo: parsed.userinfo,
    },
    findings: classification.findings.map((f, i) => ({
      id: `f${i}`,
      ruleId: f.ruleId,
      severity: f.severity === 'SUSPICIOUS' ? 'high' : f.severity === 'REVIEW' ? 'medium' : 'low',
      title: f.title,
      detail: f.explanation,
      evidence: f.evidence,
      details: f.details ?? null, // structured evidence (look-alike checks), or null
    })),
    contributions: classification.contributions,
    engineErrors: assessment.engineErrors,
    errors: parsed.errors,
    warnings: parsed.warnings,
  }
}

/**
 * Legacy entry point used by the existing ScannerPage.
 * Accepts either { type: 'url', text } or a plain string.
 */
export function analyzeInput(input) {
  const text = typeof input === 'string' ? input : input?.text ?? ''
  return analyzePayload(text)
}
