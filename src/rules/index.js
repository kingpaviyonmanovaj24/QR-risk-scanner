// Rule registry. Each rule is { id, evaluate(parsed) -> Finding[] } in its own small object.
// Add a rule by exporting it from one of the rule files and listing it there; nothing else changes.
// R12 (multiple indicators) is an escalation across all findings and lives in the engine.
import { urlRules } from './urlRules.js'
import { phishingRules } from './phishingRules.js'
import { downloadRules } from './downloadRules.js'

const ids = new Set()
for (const r of [...urlRules, ...phishingRules, ...downloadRules]) {
  if (ids.has(r.id)) throw new Error(`Duplicate rule id ${r.id}`)
  ids.add(r.id)
}

// Sorted by id so evaluation order, and therefore output order, never varies.
export const rules = Object.freeze(
  [...urlRules, ...phishingRules, ...downloadRules].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
)
