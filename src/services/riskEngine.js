// DETERMINISTIC RULE ENGINE (Module 3)
//
// parsed payload -> every rule -> findings -> escalation (R12) -> verdict.
// Pure function of its input: no clock, no randomness, no I/O, no network.
// It reads the text the parser extracted and never opens or resolves the destination.
import { parseUrl } from './urlParser.js'
import { rules as defaultRules } from '../rules/index.js'
import { createFinding, SEVERITY, SEVERITY_RANK, VERDICT, VERDICT_LABEL } from '../rules/ruleDefinitions.js'

const SUMMARIES = {
  [VERDICT.SAFE]: 'No structural risk indicators were found in the text. This is not a guarantee: the destination was not opened and no reputation source was consulted.',
  [VERDICT.NEEDS_REVIEW]: 'Some features of this link deserve a closer look before you act on it. They are structural signals, not proof that anything is wrong.',
  [VERDICT.SUSPICIOUS]: 'Strong structural warning signs were found. Do not open this link unless you can confirm where it came from. These signals are not proof of bad intent, and the destination was not checked.',
}

/** R12: indicators from two or more different categories corroborate each other. */
function buildEscalation(findings) {
  const categories = [...new Set(findings.map((f) => f.category))].sort()
  if (categories.length < 2) return null
  const ruleIds = [...new Set(findings.map((f) => f.ruleId))].sort()
  return createFinding('R12', {
    evidence: `${ruleIds.length} rules fired (${ruleIds.join(', ')}) across ${categories.length} categories: ${categories.join(', ')}.`,
    explanation: 'Each signal alone can have an innocent explanation, but unrelated signals appearing together make careless or deceptive link construction more likely. This raises the overall rating; it is not a claim about the destination.',
  })
}

const bySeverityThenRule = (a, b) =>
  SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0)

/** Evaluates an already-parsed payload. `rules` can be overridden for testing. */
export function assessParsed(parsed, rules = defaultRules) {
  const findings = []
  const engineErrors = []

  for (const rule of rules) {
    try {
      const out = rule.evaluate(parsed)
      if (Array.isArray(out)) findings.push(...out)
    } catch (err) {
      engineErrors.push({ ruleId: rule.id, message: String(err?.message ?? err) })
    }
  }

  const escalation = buildEscalation(findings)
  if (escalation) findings.push(escalation)
  findings.sort(bySeverityThenRule) // stable sort: same input always gives the same order

  const top = findings.reduce((max, f) => Math.max(max, SEVERITY_RANK[f.severity]), 0)
  let verdict = top >= SEVERITY_RANK[SEVERITY.SUSPICIOUS] ? VERDICT.SUSPICIOUS : top > 0 ? VERDICT.NEEDS_REVIEW : VERDICT.SAFE
  // Fail safe: if a rule crashed we cannot honestly say SAFE.
  if (verdict === VERDICT.SAFE && engineErrors.length > 0) verdict = VERDICT.NEEDS_REVIEW

  return { verdict, verdictLabel: VERDICT_LABEL[verdict], summary: SUMMARIES[verdict], findings, engineErrors, parsed }
}

/** Parses raw text locally, then evaluates it. */
export function assessRisk(input, rules = defaultRules) {
  return assessParsed(parseUrl(input), rules)
}
