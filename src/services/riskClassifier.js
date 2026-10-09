// FINAL RISK CLASSIFIER (Module 4)
//
// Turns the findings produced by the Module 3 rule engine into one final verdict, an explainable
// score, and plain-language text. Deterministic and local: no clock, no randomness, no I/O,
// no machine learning, no AI, no reputation lookups. It only reads the findings it is given.
//
// Verdict policy
//   SUSPICIOUS    any finding of SUSPICIOUS severity: strong structural deception (R03, R05 swaps),
//                 active content (R11), or independent indicators corroborating each other (R12).
//   NEEDS REVIEW  findings exist, but none are strong.
//   SAFE          no findings: "No configured structural rule was triggered."
//
// Score: the sum of weights from data/scoreWeights.js, one contribution per rule ID, capped at 100.
// Multiple independent indicators raise the score because each adds its own contribution,
// and R12 adds a corroboration contribution on top.
import { assessRisk } from './riskEngine.js'
import { SEVERITY, VERDICT, VERDICT_LABEL } from '../rules/ruleDefinitions.js'
import { SCORE_CAP, SCORE_WEIGHTS, FALLBACK_WEIGHTS, ENGINE_ERROR_POINTS } from '../data/scoreWeights.js'

export const FINAL_VERDICTS = Object.freeze({
  SAFE: VERDICT_LABEL[VERDICT.SAFE],
  NEEDS_REVIEW: VERDICT_LABEL[VERDICT.NEEDS_REVIEW],
  SUSPICIOUS: VERDICT_LABEL[VERDICT.SUSPICIOUS],
})

const SAFE_SUMMARY = 'No configured structural rule was triggered.'

const SAFETY_NOTES = Object.freeze({
  [FINAL_VERDICTS.SAFE]: 'This result describes only the text that was checked. The destination was not opened, resolved or looked up in any reputation source, so nothing is known about the website itself.',
  [FINAL_VERDICTS.NEEDS_REVIEW]: 'These are structural signals, not proof of a problem. The destination was not opened, resolved or looked up. Confirm where the link came from before opening it.',
  [FINAL_VERDICTS.SUSPICIOUS]: 'These are structural signals, not proof that the destination is harmful. The destination was not opened, resolved or looked up. Do not open the link unless you can confirm its source.',
})

function weightFor(finding) {
  const key = `${finding.ruleId}:${finding.severity}`
  if (Object.hasOwn(SCORE_WEIGHTS, key)) return SCORE_WEIGHTS[key]
  return finding.severity === SEVERITY.SUSPICIOUS ? FALLBACK_WEIGHTS.SUSPICIOUS : FALLBACK_WEIGHTS.REVIEW
}

/** One contribution per rule ID. A rule that fired several times is counted once, at its heaviest weight. */
function buildContributions(findings) {
  const byRule = new Map()
  for (const f of findings) {
    const { points, reason } = weightFor(f)
    const current = byRule.get(f.ruleId)
    if (!current) {
      byRule.set(f.ruleId, { ruleId: f.ruleId, title: f.title, severity: f.severity, points, reason, findingCount: 1 })
    } else {
      current.findingCount += 1
      if (points > current.points) Object.assign(current, { title: f.title, severity: f.severity, points, reason })
    }
  }
  return [...byRule.values()].sort((a, b) => b.points - a.points || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0))
}

function priorityFor(score) {
  return score === 0 ? 'none' : score < 25 ? 'low' : score < 60 ? 'medium' : 'high'
}

const describe = (c) => `${c.ruleId} (${c.title})`

function buildSummary(verdict, contributions, engineErrors, score, incomplete) {
  if (verdict === FINAL_VERDICTS.SAFE) return SAFE_SUMMARY

  if (incomplete) { // nothing was found, but a rule failed to run
    const ids = engineErrors.map((e) => e.ruleId).sort().join(', ')
    return `One or more configured rules could not be evaluated (${ids}), so the result is incomplete and needs human review.`
  }

  if (verdict === FINAL_VERDICTS.SUSPICIOUS) {
    const strong = contributions.filter((c) => c.severity === SEVERITY.SUSPICIOUS && c.ruleId !== 'R12')
    if (strong.length > 0) return `Strong structural deception or active-content indicators were detected: ${strong.map(describe).join('; ')}.`
    const others = contributions.filter((c) => c.ruleId !== 'R12')
    return `Several independent unusual characteristics were detected together (${others.map(describe).join('; ')}), which raises the overall rating to SUSPICIOUS.`
  }

  return `Unusual or higher-risk characteristics require human review: ${contributions.map(describe).join('; ')}. Review priority: ${priorityFor(score)}.`
}

/**
 * Classifies Module 3 findings.
 * @param {Array} findings  findings from riskEngine (assessRisk / assessParsed)
 * @param {{engineErrors?: Array<{ruleId: string}>}} [options]  rule failures reported by the engine
 */
export function classifyFindings(findings, { engineErrors = [] } = {}) {
  if (!Array.isArray(findings)) throw new TypeError('findings must be an array')

  const contributions = buildContributions(findings)
  const hasStrong = findings.some((f) => f.severity === SEVERITY.SUSPICIOUS)

  // Fail safe: a rule that crashed means we cannot honestly say SAFE.
  const incomplete = findings.length === 0 && engineErrors.length > 0
  if (incomplete) {
    const ruleIds = engineErrors.map((e) => e.ruleId).sort()
    contributions.push({
      ruleId: ruleIds[0], ruleIds, title: 'Rule could not be evaluated', severity: SEVERITY.REVIEW,
      points: ENGINE_ERROR_POINTS, reason: `${ruleIds.length} rule(s) failed to run: ${ruleIds.join(', ')}`, findingCount: 0,
    })
  }

  const verdict = hasStrong ? FINAL_VERDICTS.SUSPICIOUS : findings.length > 0 || incomplete ? FINAL_VERDICTS.NEEDS_REVIEW : FINAL_VERDICTS.SAFE
  const rawScore = contributions.reduce((sum, c) => sum + c.points, 0)
  const score = Math.min(SCORE_CAP, rawScore)

  return {
    verdict,
    score,
    findings: [...findings],
    summary: buildSummary(verdict, contributions, engineErrors, score, incomplete),
    safetyNote: SAFETY_NOTES[verdict],
    // Explainability: every point is listed here against the rule that earned it.
    reviewPriority: priorityFor(score),
    contributions,
    rawScore,
    scoreCap: SCORE_CAP,
    capped: rawScore > SCORE_CAP,
  }
}

/** Classifies a full Module 3 assessment (the object returned by assessRisk / assessParsed). */
export function classifyAssessment(assessment) {
  return classifyFindings(assessment.findings, { engineErrors: assessment.engineErrors ?? [] })
}

/** Convenience: parse text locally, run the rules, classify. Never opens or fetches anything. */
export function classifyRisk(input, rules) {
  return classifyAssessment(rules ? assessRisk(input, rules) : assessRisk(input))
}
