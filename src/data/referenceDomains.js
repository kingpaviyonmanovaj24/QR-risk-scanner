// Locally configured reference domains: domains this deployment wants protected from imitation
// (for example an institution's own sites). R05 compares hostnames against this list using
// string logic only. Add or remove entries here; no network lookup is involved.
import trustedDomainsRaw from './trustedDomains.json' with { type: 'json' }
import { validateTrustedDomain } from '../utils/similarityUtils.js'

// The JSON file is the single configuration point shared by the legacy rules and
// the structured look-alike detector.
export const REFERENCE_DOMAINS = Object.freeze([
  ...new Set(
    Array.isArray(trustedDomainsRaw) ? trustedDomainsRaw.map(validateTrustedDomain).filter(Boolean) : [],
  ),
])
