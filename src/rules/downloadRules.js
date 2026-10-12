// Download rules: R09, R10.
// The detection lives in services/downloadAnalyzer.js; these rules turn its structured findings
// into engine findings. Everything is read from the link's text: nothing is ever fetched or opened.
import { createFinding } from './ruleDefinitions.js'
import { analyzeDownload } from '../services/downloadAnalyzer.js'

const fromAnalyzer = (ruleId) => (parsed) =>
  analyzeDownload(parsed).findings
    .filter((f) => f.ruleId === ruleId)
    .map((f) => createFinding(ruleId, { title: f.title, severity: f.severity, evidence: f.evidence, explanation: f.explanation, details: f.details }))

export const R09 = { id: 'R09', evaluate: fromAnalyzer('R09') }
export const R10 = { id: 'R10', evaluate: fromAnalyzer('R10') }

export const downloadRules = [R09, R10]
