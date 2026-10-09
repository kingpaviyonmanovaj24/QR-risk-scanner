// LOOK-ALIKE DOMAIN DETECTOR (Module 6)
//
// Compares a parsed hostname against a configurable list of trusted reference
// domains and returns structured evidence of structural similarities. The
// detector operates entirely offline and never fetches, resolves or navigates
// to any hostname.
//
// This service produces evidence only. Risk classification and final verdicts
// remain the responsibility of the existing rule engine (Module 3) and risk
// classifier (Module 4).

import { REFERENCE_DOMAINS } from '../data/referenceDomains.js'
import { splitDomain } from '../utils/domain.js'
import {
  normalizeLabel,
  desubstitute,
  detectCharSubstitutions,
  detectAddedChar,
  detectRemovedChar,
  detectRepeatedChar,
  detectHyphenInsertion,
  detectConfusables,
  isSubdomainOf,
  containsTrustedAsComponent,
} from '../utils/similarityUtils.js'

// ─── Trusted domain loading ────────────────────────────────────────────────────
// Validate and normalize on load. Malformed entries are silently dropped.
// To add trusted domains, edit src/data/trustedDomains.json.

const TRUSTED_DOMAINS = REFERENCE_DOMAINS.map((domain) => {
  const labels = domain.split('.')
  const { registrable, sld } = splitDomain(labels)
  const normalizedSld = normalizeLabel(sld).normalized
  return { domain, labels, registrable, sld, normalizedSld }
})

/** Similarity type constants. */
export const SIMILARITY_TYPES = Object.freeze({
  CHARACTER_SUBSTITUTION: 'character_substitution',
  ADDED_CHARACTER: 'added_character',
  REMOVED_CHARACTER: 'removed_character',
  REPEATED_CHARACTER: 'repeated_character',
  HYPHEN_INSERTION: 'hyphen_insertion',
  UNICODE_CONFUSABLE: 'unicode_confusable',
  MISLEADING_SUBDOMAIN: 'misleading_subdomain',
})

// ─── Core comparison ───────────────────────────────────────────────────────────

/**
 * Compares a single hostname SLD against a single trusted reference.
 * Returns an array of structured similarity findings (may be empty).
 */
function compareSldToReference(inputSld, inputNormSld, inputHostname, ref) {
  const findings = []

  // Skip exact matches — the reference domain itself should not trigger findings.
  if (inputNormSld === ref.normalizedSld) return findings

  // A. Character substitutions (via desubstitute — digit→letter swaps)
  const variants = desubstitute(inputNormSld)
  if (variants.includes(ref.normalizedSld)) {
    const subs = detectCharSubstitutions(inputNormSld, ref.normalizedSld, inputSld)
    if (subs.length > 0) {
      findings.push({
        similarityType: SIMILARITY_TYPES.CHARACTER_SUBSTITUTION,
        hostname: inputHostname,
        referenceDomain: ref.domain,
        evidence: subs.map((s) => ({ referenceCharacter: s.referenceChar, observedCharacter: s.observedChar })),
        description: `Character substitution${subs.length > 1 ? 's' : ''}: ${subs.map((s) => `${s.referenceChar} → ${s.observedChar}`).join(', ')}.`,
      })
    }
  }

  // B. Repeated character (checked before generic added-char since it is more specific)
  const repeated = detectRepeatedChar(inputNormSld, ref.normalizedSld)
  if (repeated && !findings.length) {
    findings.push({
      similarityType: SIMILARITY_TYPES.REPEATED_CHARACTER,
      hostname: inputHostname,
      referenceDomain: ref.domain,
      evidence: { repeatedCharacter: repeated.repeatedChar, position: repeated.position },
      description: `Repeated character "${repeated.repeatedChar}" at position ${repeated.position}.`,
    })
  }

  // C. Hyphen insertion (checked before generic added-char since it is more specific)
  const hyphen = detectHyphenInsertion(inputNormSld, ref.normalizedSld)
  if (hyphen && !findings.length) {
    findings.push({
      similarityType: SIMILARITY_TYPES.HYPHEN_INSERTION,
      hostname: inputHostname,
      referenceDomain: ref.domain,
      evidence: { position: hyphen.position },
      description: `Hyphen inserted at position ${hyphen.position}, making the label resemble "${ref.sld}".`,
    })
  }

  // D. Added character (generic fallback after more specific checks)
  const added = detectAddedChar(inputNormSld, ref.normalizedSld)
  if (added && !findings.length) {
    findings.push({
      similarityType: SIMILARITY_TYPES.ADDED_CHARACTER,
      hostname: inputHostname,
      referenceDomain: ref.domain,
      evidence: { addedCharacter: added.addedChar, position: added.position },
      description: `Added character "${added.addedChar}" at position ${added.position}.`,
    })
  }

  // E. Removed character
  const removed = detectRemovedChar(inputNormSld, ref.normalizedSld)
  if (removed && !findings.length) {
    findings.push({
      similarityType: SIMILARITY_TYPES.REMOVED_CHARACTER,
      hostname: inputHostname,
      referenceDomain: ref.domain,
      evidence: { removedCharacter: removed.removedChar, position: removed.position },
      description: `Missing character "${removed.removedChar}" from position ${removed.position}.`,
    })
  }

  return findings
}

/**
 * Checks hostname labels for Unicode confusable characters that make the
 * hostname resemble a trusted reference domain.
 */
function checkUnicodeConfusables(hostname, labels) {
  const findings = []
  for (const label of labels) {
    const { normalized, decoded } = normalizeLabel(label)
    if (normalized === decoded && normalized === label) continue  // nothing to detect

    const confusables = detectConfusables(decoded)
    if (confusables.length === 0) continue

    // Check if the normalized label resembles any trusted reference SLD
    for (const ref of TRUSTED_DOMAINS) {
      if (normalized === ref.normalizedSld || desubstitute(normalized).includes(ref.normalizedSld)) {
        findings.push({
          similarityType: SIMILARITY_TYPES.UNICODE_CONFUSABLE,
          hostname,
          referenceDomain: ref.domain,
          evidence: confusables.map((c) => ({
            character: c.char,
            codePoint: c.codePoint,
            latinEquivalent: c.latinEquivalent,
            script: c.script,
          })),
          description: `Unicode confusable character${confusables.length > 1 ? 's' : ''}: ${confusables.map((c) => `${c.script} "${c.char}" (${c.codePoint}) resembles Latin "${c.latinEquivalent}"`).join(', ')}.`,
        })
        break  // one finding per label per reference is sufficient
      }
    }
  }
  return findings
}

/**
 * Checks whether the hostname embeds a trusted domain in a misleading position.
 * For example: campus.example.attacker.test
 */
function checkMisleadingStructure(hostname) {
  const findings = []
  for (const ref of TRUSTED_DOMAINS) {
    if (hostname === ref.domain) continue
    if (isSubdomainOf(hostname, ref.domain)) continue
    if (containsTrustedAsComponent(hostname, ref.domain)) {
      findings.push({
        similarityType: SIMILARITY_TYPES.MISLEADING_SUBDOMAIN,
        hostname,
        referenceDomain: ref.domain,
        evidence: { embeddedDomain: ref.domain },
        description: `Trusted domain "${ref.domain}" appears inside the hostname but is not the actual destination.`,
      })
    }
  }
  return findings
}

// ─── Public API ────────────────────────────────────────────────────────────────

/**
 * Analyzes a hostname for structural similarity to configured trusted domains.
 * Returns an array of structured similarity findings.
 *
 * The detector does not classify risk — it produces evidence for the rule engine.
 *
 * @param {string} hostname  Lowercased hostname from the parsed URL
 * @param {string[]} labels  Hostname labels (split on ".")
 * @returns {Array<object>}  Structured similarity findings
 */
export function detectLookAlikes(hostname, labels) {
  if (!hostname || !Array.isArray(labels) || labels.length < 2) return []

  const findings = []
  const { registrable, sld } = splitDomain(labels)
  const normalizedSld = normalizeLabel(sld).normalized

  // 1. Compare SLD against each trusted reference (R05 territory)
  for (const ref of TRUSTED_DOMAINS) {
    // Skip if the hostname IS a trusted domain or a subdomain of one
    if (registrable === ref.registrable) continue
    if (isSubdomainOf(hostname, ref.domain)) continue

    // Only compare if the TLD suffix matches (e.g., both .example)
    const inputSuffix = registrable.slice(sld.length)
    const refSuffix = ref.registrable.slice(ref.sld.length)
    if (inputSuffix !== refSuffix) continue

    findings.push(...compareSldToReference(sld, normalizedSld, hostname, ref))
  }

  // 2. Check for Unicode confusables in any label (R06 territory)
  findings.push(...checkUnicodeConfusables(hostname, labels))

  // 3. Check for misleading subdomain structures (R06 territory)
  findings.push(...checkMisleadingStructure(hostname))

  return findings
}

/**
 * Returns the current trusted domain list for testing/display.
 * @returns {string[]}
 */
export function getTrustedDomains() {
  return TRUSTED_DOMAINS.map((t) => t.domain)
}
