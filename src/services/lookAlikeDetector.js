// LOOK-ALIKE DOMAIN DETECTOR (Module 6)
//
// Compares a hostname against a configurable list of trusted reference domains and returns
// structured evidence of structural similarities. It operates entirely offline: it only
// compares strings, and never fetches, resolves, or navigates to any hostname.
//
// This service produces evidence only. Risk classification and final verdicts remain the
// responsibility of the rule engine (Module 3) and risk classifier (Module 4). The wording is
// deliberately non-accusatory: a structural similarity is a reason for human review, not proof
// that a domain is malicious.
//
// Each finding keeps the original fields (similarityType, hostname, referenceDomain, evidence,
// description) and adds UI-ready fields: rule, severity, severityLabel, headline, statement,
// recommendation, changeSummary, message and explanation.

import { REFERENCE_DOMAINS } from '../data/referenceDomains.js'
import { splitDomain } from '../utils/domain.js'
import { SEVERITY, VERDICT, VERDICT_LABEL } from '../rules/ruleDefinitions.js'
import {
  normalizeLabel,
  alignSubstitutions,
  detectAddedChar,
  detectRemovedChar,
  detectRepeatedChar,
  detectHyphenInsertion,
  detectHyphenatedName,
  detectConfusables,
  isSubdomainOf,
  containsTrustedAsComponent,
  validateTrustedDomain,
} from '../utils/similarityUtils.js'

/** Similarity type constants. */
export const SIMILARITY_TYPES = Object.freeze({
  CHARACTER_SUBSTITUTION: 'character_substitution',
  ADDED_CHARACTER: 'added_character',
  REMOVED_CHARACTER: 'removed_character',
  REPEATED_CHARACTER: 'repeated_character',
  HYPHEN_INSERTION: 'hyphen_insertion',
  HYPHENATED_NAME: 'hyphenated_name',
  UNICODE_CONFUSABLE: 'unicode_confusable',
  MISLEADING_SUBDOMAIN: 'misleading_subdomain',
})

/** Wording shown with every finding. None of it claims that a domain is malicious. */
export const LOOKALIKE_WORDING = Object.freeze({
  headline: 'Possible look-alike hostname.',
  statement: 'Structural similarity detected.',
  recommendation: 'Human review recommended.',
  disclaimer: 'This may indicate a look-alike hostname, but does not prove that the domain is malicious.',
})

// Names shorter than this are too short for edit-based comparisons to mean anything.
export const MIN_NAME_LENGTH = 4

const ARROW = '\u2192'

// ─── Trusted domain loading ────────────────────────────────────────────────────

/**
 * Validates, normalizes and de-duplicates a list of trusted domains.
 * Malformed entries are dropped. To change the default list, edit src/data/trustedDomains.json.
 */
function buildTrustedRefs(domains) {
  const seen = new Set()
  const refs = []
  for (const entry of Array.isArray(domains) ? domains : []) {
    const domain = validateTrustedDomain(entry)
    if (!domain || seen.has(domain)) continue
    seen.add(domain)
    const labels = domain.split('.')
    const { registrable, sld } = splitDomain(labels)
    refs.push({ domain, labels, registrable, sld, normalizedSld: normalizeLabel(sld).normalized })
  }
  return refs
}

const DEFAULT_REFS = buildTrustedRefs(REFERENCE_DOMAINS)

// ─── Finding construction ──────────────────────────────────────────────────────

/** Adds the UI-ready fields every finding shares. */
function finish(base, { rule, changeSummary, message, lead, caveatIncluded = false }) {
  return {
    ...base,
    rule, // which rule reports it: R05 (look-alike hostname) or R06 (Unicode / misleading structure)
    severity: SEVERITY.REVIEW,
    severityLabel: VERDICT_LABEL[VERDICT.NEEDS_REVIEW],
    headline: LOOKALIKE_WORDING.headline,
    statement: LOOKALIKE_WORDING.statement,
    recommendation: LOOKALIKE_WORDING.recommendation,
    changeSummary,
    message,
    explanation: caveatIncluded ? lead : `${lead} ${LOOKALIKE_WORDING.disclaimer}`, // some leads already carry their own caveat
  }
}

const resembles = (hostname, ref) => `Hostname ${hostname} resembles the configured reference domain ${ref.domain}.`

// ─── Core comparison (R05 territory) ───────────────────────────────────────────

/**
 * Compares one hostname label against one trusted reference name. Returns at most one finding:
 * the most specific kind of difference wins (substitution, repeat, hyphen, added, removed).
 */
function compareLabelToReference(label, hostname, ref) {
  const { decoded } = normalizeLabel(label)
  if (decoded === ref.normalizedSld) return null
  const base = (similarityType, evidence, description) => ({ similarityType, hostname, referenceDomain: ref.domain, evidence, description })
  const make = (parts, extra) => finish(parts, { rule: 'R05', message: resembles(hostname, ref), ...extra })

  // A. Known look-alike character swaps (digit for letter, letter pair for letter)
  const swaps = alignSubstitutions(decoded, ref.normalizedSld)
  if (swaps && swaps.length > 0) {
    const summary = swaps.map((s) => `${s.referenceChar} ${ARROW} ${s.observedChar}`).join(', ')
    return make(
      base(SIMILARITY_TYPES.CHARACTER_SUBSTITUTION, swaps.map((s) => ({ referenceCharacter: s.referenceChar, observedCharacter: s.observedChar })),
        `Character substitution${swaps.length > 1 ? 's' : ''}: ${summary}.`),
      { changeSummary: summary, lead: `A character substitution (${summary}) was detected.` },
    )
  }

  // The remaining checks are edit-based and meaningless for very short names.
  if (ref.normalizedSld.length < MIN_NAME_LENGTH) return null

  // B. Repeated character (more specific than "added")
  const repeated = detectRepeatedChar(decoded, ref.normalizedSld)
  if (repeated) {
    return make(
      base(SIMILARITY_TYPES.REPEATED_CHARACTER, { repeatedCharacter: repeated.repeatedChar, position: repeated.position },
        `Repeated character "${repeated.repeatedChar}" at position ${repeated.position}.`),
      { changeSummary: `repeated "${repeated.repeatedChar}"`, lead: `A repeated character "${repeated.repeatedChar}" was found.` },
    )
  }

  // C. Hyphen inserted into the name (more specific than "added")
  const hyphen = detectHyphenInsertion(decoded, ref.normalizedSld)
  if (hyphen) {
    return make(
      base(SIMILARITY_TYPES.HYPHEN_INSERTION, { position: hyphen.position },
        `Hyphen inserted at position ${hyphen.position}, making the label resemble "${ref.sld}".`),
      { changeSummary: `hyphen at position ${hyphen.position}`, lead: 'A hyphen was inserted, making the hostname resemble a configured reference domain.' },
    )
  }

  // D. Added character
  const added = detectAddedChar(decoded, ref.normalizedSld)
  if (added) {
    return make(
      base(SIMILARITY_TYPES.ADDED_CHARACTER, { addedCharacter: added.addedChar, position: added.position },
        `Added character "${added.addedChar}" at position ${added.position}.`),
      { changeSummary: `added "${added.addedChar}"`, lead: `An extra character "${added.addedChar}" was found.` },
    )
  }

  // E. Removed character
  const removed = detectRemovedChar(decoded, ref.normalizedSld)
  if (removed) {
    return make(
      base(SIMILARITY_TYPES.REMOVED_CHARACTER, { removedCharacter: removed.removedChar, position: removed.position },
        `Missing character "${removed.removedChar}" from position ${removed.position}.`),
      { changeSummary: `missing "${removed.removedChar}"`, lead: `A character "${removed.removedChar}" appears to be missing.` },
    )
  }
  return null
}

/** The reference name joined to other words with hyphens, in any label: campus-login, secure-campus. */
function compareHyphenatedName(label, hostname, ref) {
  if (ref.normalizedSld.length < MIN_NAME_LENGTH) return null
  const found = detectHyphenatedName(normalizeLabel(label).decoded, ref.normalizedSld)
  if (!found) return null
  return finish({
    similarityType: SIMILARITY_TYPES.HYPHENATED_NAME,
    hostname,
    referenceDomain: ref.domain,
    evidence: { label, referenceName: ref.sld, extraWords: found.extraTokens },
    description: `The name "${ref.sld}" is combined with ${found.extraTokens.map((w) => `"${w}"`).join(', ')} using hyphens.`,
  }, {
    rule: 'R05',
    changeSummary: `combined with ${found.extraTokens.join(' + ')}`,
    message: resembles(hostname, ref),
    lead: `The configured name "${ref.sld}" is combined with other words using hyphens ("${label}").`,
  })
}

// ─── Unicode confusables (R06 territory) ───────────────────────────────────────

/** Labels that contain look-alike characters and read as a trusted name once those are mapped to Latin. */
function checkUnicodeConfusables(hostname, labels, refs) {
  const findings = []
  for (const label of labels) {
    const { normalized, decoded } = normalizeLabel(label)
    const confusables = detectConfusables(decoded)
    if (confusables.length === 0) continue

    for (const ref of refs) {
      const swaps = normalized === ref.normalizedSld ? [] : alignSubstitutions(normalized, ref.normalizedSld)
      if (!swaps) continue
      const chars = confusables.map((c) => `${c.script} "${c.char}" (${c.codePoint}) resembles Latin "${c.latinEquivalent}"`).join(', ')
      const extra = swaps.length > 0 ? `, plus ${swaps.map((s) => `${s.referenceChar} ${ARROW} ${s.observedChar}`).join(', ')}` : ''
      findings.push(finish({
        similarityType: SIMILARITY_TYPES.UNICODE_CONFUSABLE,
        hostname,
        referenceDomain: ref.domain,
        evidence: confusables.map((c) => ({ character: c.char, codePoint: c.codePoint, latinEquivalent: c.latinEquivalent, script: c.script })),
        description: `Unicode confusable character${confusables.length > 1 ? 's' : ''}: ${chars}.`,
      }, {
        rule: 'R06',
        changeSummary: confusables.map((c) => `${c.char} (${c.codePoint}) ${ARROW} ${c.latinEquivalent}`).join(', ') + extra,
        message: `Hostname ${hostname} contains look-alike characters and resembles the configured reference domain ${ref.domain}.`,
        lead: `Look-alike characters were detected (${chars}), making the label resemble "${ref.sld}".`,
      }))
      break // one finding per label is sufficient
    }
  }
  return findings
}

// ─── Misleading structure (R06 territory) ──────────────────────────────────────

/**
 * A trusted domain, or its name, used in a position that makes a different domain look related:
 *   campus.example.evil.net   the full trusted domain buried before another domain
 *   campus.evil.net           the trusted name used as a subdomain of another domain
 */
function checkMisleadingStructure(hostname, labels, refs) {
  const findings = []
  const { registrable, subLabels } = splitDomain(labels)
  for (const ref of refs) {
    if (containsTrustedAsComponent(hostname, ref.domain)) {
      findings.push(finish({
        similarityType: SIMILARITY_TYPES.MISLEADING_SUBDOMAIN,
        hostname,
        referenceDomain: ref.domain,
        evidence: { embeddedDomain: ref.domain, form: 'full-domain', registrableDomain: registrable },
        description: `Trusted domain "${ref.domain}" appears inside the hostname but is not the actual destination.`,
      }, {
        rule: 'R06',
        changeSummary: `"${ref.domain}" embedded in the hostname`,
        message: `Hostname "${hostname}" contains "${ref.domain}" as a label component, but "${ref.domain}" is not the actual destination domain.`,
        lead: `The trusted domain "${ref.domain}" appears inside this hostname but is not the registrable domain. This structure can make a hostname look like it belongs to a trusted organization when it does not. Many such hostnames are legitimate; this flags the pattern for review.`,
        caveatIncluded: true,
      }))
    } else if (ref.sld.length >= MIN_NAME_LENGTH && subLabels.includes(ref.sld)) {
      findings.push(finish({
        similarityType: SIMILARITY_TYPES.MISLEADING_SUBDOMAIN,
        hostname,
        referenceDomain: ref.domain,
        evidence: { embeddedDomain: ref.domain, form: 'name-as-subdomain', matchedLabel: ref.sld, registrableDomain: registrable },
        description: `The name "${ref.sld}" is used as a subdomain of "${registrable}", which is a different domain.`,
      }, {
        rule: 'R06',
        changeSummary: `"${ref.sld}" used as a subdomain of ${registrable}`,
        message: `Hostname "${hostname}" uses the configured name "${ref.sld}" as a subdomain of "${registrable}", which is a different domain.`,
        lead: `The name of the configured reference domain "${ref.domain}" appears as a subdomain label of "${registrable}". This structure can make a hostname look like it belongs to a trusted organization when it does not. Many such hostnames are legitimate; this flags the pattern for review.`,
        caveatIncluded: true,
      }))
    }
  }
  return findings
}

// ─── Public API ────────────────────────────────────────────────────────────────

/**
 * Analyzes a hostname for structural similarity to configured trusted domains.
 * Returns an array of structured findings in a deterministic order. Does no I/O.
 *
 * @param {string} hostname  hostname from the parsed URL (case and a trailing dot are tolerated)
 * @param {string[]} [labels]  accepted for compatibility; labels are derived from the hostname
 * @param {{ trustedDomains?: string[] }} [options]  override the trusted list (for tests or other deployments)
 * @returns {Array<object>}
 */
export function detectLookAlikes(hostname, labels, options = {}) {
  if (typeof hostname !== 'string' || hostname === '') return []

  const host = hostname.toLowerCase().replace(/\.$/, '') // a trailing dot is the same host, written fully qualified
  const hostLabels = host.split('.')
  if (hostLabels.length < 2) return []

  const refs = options && Array.isArray(options.trustedDomains) ? buildTrustedRefs(options.trustedDomains) : DEFAULT_REFS
  if (refs.length === 0) return []

  // The hostname IS a trusted domain, or lives under one: nothing to compare.
  if (refs.some((ref) => host === ref.domain || isSubdomainOf(host, ref.domain))) return []

  const { registrable, sld } = splitDomain(hostLabels)
  const suffix = registrable.slice(sld.length)
  const findings = []

  // 1. Name-level look-alikes (same suffix as the trusted domain)
  for (const ref of refs) {
    if (suffix !== ref.registrable.slice(ref.sld.length)) continue
    const hit = compareLabelToReference(sld, host, ref)
    if (hit) findings.push(hit)
  }

  // 2. Trusted name combined with other words using hyphens, in any label and under any suffix
  for (const ref of refs) {
    if (findings.some((f) => f.referenceDomain === ref.domain && f.rule === 'R05')) continue
    for (const label of hostLabels) {
      const hit = compareHyphenatedName(label, host, ref)
      if (hit) { findings.push(hit); break }
    }
  }

  // 3. Unicode look-alike characters, then misleading structure
  findings.push(...checkUnicodeConfusables(host, hostLabels, refs))
  findings.push(...checkMisleadingStructure(host, hostLabels, refs))

  return findings
}

/**
 * Returns the current trusted domain list for testing/display.
 * @returns {string[]}
 */
export function getTrustedDomains() {
  return DEFAULT_REFS.map((t) => t.domain)
}
