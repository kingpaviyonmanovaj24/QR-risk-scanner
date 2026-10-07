// Rule registry. Each rule will be an independent module shaped like:
//   { id, title, check(parsedUrl) => Finding | null }
// Add a rule by importing it here; nothing else needs to change.
// Module 1 intentionally registers no rules.
export const rules = []
