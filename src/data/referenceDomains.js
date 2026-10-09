// Locally configured reference domains: domains this deployment wants protected from imitation
// (for example an institution's own sites). R05 compares hostnames against this list using
// string logic only. Add or remove entries here; no network lookup is involved.
export const REFERENCE_DOMAINS = Object.freeze(['campus.example', 'portal.example'])
