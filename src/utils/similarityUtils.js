// SIMILARITY UTILITIES (Module 6)
//
// Reusable, deterministic string normalization, comparison and similarity
// utilities for local look-alike domain detection. All functions are pure and
// never perform I/O, DNS lookups or network requests.

import { CONFUSABLES } from '../data/confusables.js'
import { decodePunycode } from './punycode.js'

// ─── Character substitution map ────────────────────────────────────────────────
// Maps visually similar digit→letter and multi-char→char pairs.
// Each key is the "trick" character, each value is the "real" Latin character.

export const CHAR_SUBSTITUTIONS = Object.freeze({
  '0': 'o',
  '1': 'l',   // also resembles 'i', handled separately
  '3': 'e',
  '5': 's',
})

// '1' can also resemble 'i'; this is the full set including alternates.
export const CHAR_SUB_ALTERNATES = Object.freeze({
  '1': ['l', 'i'],
})

// Multi-character sequences that resemble a single character.
export const MULTI_CHAR_SUBS = Object.freeze({
  rn: 'm',
  vv: 'w',
  cl: 'd',
})

// ─── Normalization ─────────────────────────────────────────────────────────────

/**
 * Normalizes a hostname label by lowercasing, decoding punycode, and mapping
 * Unicode confusables to their Latin equivalents.
 * @param {string} label
 * @returns {{ original: string, normalized: string, decoded: string | null }}
 */
export function normalizeLabel(label) {
  const lower = label.toLowerCase()
  let decoded = lower
  if (lower.startsWith('xn--')) {
    const d = decodePunycode(lower.slice(4))
    decoded = d ?? lower  // keep raw if punycode is invalid
  }
  // Map confusables to Latin equivalents
  const normalized = [...decoded].map((ch) => (Object.hasOwn(CONFUSABLES, ch) ? CONFUSABLES[ch] : ch)).join('')
  return { original: label, normalized, decoded }
}

/**
 * Normalizes a full hostname (dot-separated labels) for comparison.
 * @param {string} hostname
 * @returns {string}  lowercased, punycode-decoded, confusable-mapped hostname
 */
export function normalizeHostname(hostname) {
  return hostname.toLowerCase().split('.').map((label) => normalizeLabel(label).normalized).join('.')
}

// ─── Structural comparison ─────────────────────────────────────────────────────

/**
 * Detects character substitutions between an input label and a reference label.
 * Returns an array of { position, referenceChar, observedChar } objects.
 * Only detects substitutions when labels have the same length.
 * @param {string} input   Normalized input label
 * @param {string} reference  Normalized reference label
 * @param {string} rawInput  Original (un-normalized) input label for evidence display
 * @returns {Array<{ position: number, referenceChar: string, observedChar: string }>}
 */
export function detectCharSubstitutions(input, reference, rawInput) {
  if (input.length !== reference.length) return []
  const subs = []
  for (let i = 0; i < input.length; i++) {
    if (input[i] !== reference[i]) {
      subs.push({ position: i, referenceChar: reference[i], observedChar: rawInput[i] ?? input[i] })
    }
  }
  return subs
}

/**
 * Detects characters added to the input compared to the reference.
 * Returns null if no single-character insertion is found, otherwise the details.
 * @param {string} input
 * @param {string} reference
 * @returns {{ addedChar: string, position: number } | null}
 */
export function detectAddedChar(input, reference) {
  if (input.length !== reference.length + 1) return null
  for (let i = 0; i < input.length; i++) {
    const without = input.slice(0, i) + input.slice(i + 1)
    if (without === reference) return { addedChar: input[i], position: i }
  }
  return null
}

/**
 * Detects a character removed from the input compared to the reference.
 * Returns null if no single-character removal is found, otherwise the details.
 * @param {string} input
 * @param {string} reference
 * @returns {{ removedChar: string, position: number } | null}
 */
export function detectRemovedChar(input, reference) {
  if (input.length !== reference.length - 1) return null
  for (let i = 0; i < reference.length; i++) {
    const without = reference.slice(0, i) + reference.slice(i + 1)
    if (without === input) return { removedChar: reference[i], position: i }
  }
  return null
}

/** Splits a string into runs of the same character: "ccaap" -> [{ch:'c',len:2,start:0}, ...]. */
function runsOf(text) {
  const runs = []
  let index = 0
  for (const ch of text) {
    const last = runs[runs.length - 1]
    if (last && last.ch === ch) last.len += 1
    else runs.push({ ch, len: 1, start: index })
    index += ch.length
  }
  return runs
}

/**
 * Detects a repeated character in the input relative to the reference: the same sequence of
 * characters, but at least one run is longer ("campuss", "colllege", "campusss").
 * @param {string} input
 * @param {string} reference
 * @returns {{ repeatedChar: string, position: number, extra: number } | null}
 *   position is where the longer run starts in the input; extra is how many repeats were added
 */
export function detectRepeatedChar(input, reference) {
  if (input.length <= reference.length) return null
  const a = runsOf(input)
  const b = runsOf(reference)
  if (a.length !== b.length) return null
  let found = null
  for (let k = 0; k < a.length; k++) {
    if (a[k].ch !== b[k].ch || a[k].len < b[k].len) return null
    if (a[k].len > b[k].len && !found) found = { repeatedChar: a[k].ch, position: a[k].start, extra: a[k].len - b[k].len }
  }
  return found
}

/**
 * Detects a suspicious hyphen insertion in the input that makes it resemble
 * the reference label.
 * @param {string} input
 * @param {string} reference
 * @returns {{ position: number } | null}
 */
export function detectHyphenInsertion(input, reference) {
  if (!input.includes('-')) return null
  if (input.length !== reference.length + 1) return null
  for (let i = 0; i < input.length; i++) {
    if (input[i] === '-') {
      const without = input.slice(0, i) + input.slice(i + 1)
      if (without === reference) return { position: i }
    }
  }
  return null
}

/**
 * Detects the reference name joined to other words with hyphens ("campus-login", "secure-campus").
 * A lone leading or trailing hyphen is a plain hyphen insertion and is reported by detectHyphenInsertion.
 * @param {string} input
 * @param {string} reference
 * @returns {{ position: number, extraTokens: string[] } | null}
 */
export function detectHyphenatedName(input, reference) {
  if (!input.includes('-') || input === reference) return null
  const tokens = input.split('-')
  const position = tokens.indexOf(reference)
  if (position === -1) return null
  const extraTokens = tokens.filter((token, k) => k !== position && token !== '')
  return extraTokens.length > 0 ? { position, extraTokens } : null
}

/**
 * Explains how `observed` differs from `reference` using ONLY known look-alike swaps: a digit for a
 * letter (5 for s, 0 for o, 1 for l or i, 3 for e) or a letter pair for one letter (rn for m, vv for w,
 * cl for d). Returns the list of swaps, or null if the strings differ in any other way.
 * @param {string} observed
 * @param {string} reference
 * @returns {Array<{ position: number, referenceChar: string, observedChar: string }> | null}
 */
export function alignSubstitutions(observed, reference) {
  const obs = [...observed]
  const ref = [...reference]
  const swaps = []
  let i = 0
  let j = 0
  while (i < obs.length && j < ref.length) {
    if (obs[i] === ref[j]) { i++; j++; continue }
    const singles = CHAR_SUB_ALTERNATES[obs[i]] ?? (CHAR_SUBSTITUTIONS[obs[i]] ? [CHAR_SUBSTITUTIONS[obs[i]]] : [])
    if (singles.includes(ref[j])) {
      swaps.push({ position: i, referenceChar: ref[j], observedChar: obs[i] })
      i++; j++
      continue
    }
    const pair = Object.keys(MULTI_CHAR_SUBS).find((seq) => MULTI_CHAR_SUBS[seq] === ref[j] && obs.slice(i, i + seq.length).join('') === seq)
    if (!pair) return null
    swaps.push({ position: i, referenceChar: ref[j], observedChar: pair })
    i += pair.length
    j++
  }
  return i === obs.length && j === ref.length ? swaps : null
}

/**
 * Applies the character substitution map (digit→letter) to produce a
 * "de-substituted" variant for comparison with reference labels.
 * @param {string} label
 * @returns {string[]}  Array of possible de-substituted variants (excluding the original)
 */
export function desubstitute(label) {
  // Build base by applying simple subs
  const base = label.replace(/0/g, 'o').replace(/3/g, 'e').replace(/5/g, 's')
  const variants = new Set()

  // Handle '1' as both 'l' and 'i'
  for (const alt of ['l', 'i']) {
    let v = base.replace(/1/g, alt)
    variants.add(v)
    // Also handle multi-char subs
    v = v.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/cl/g, 'd')
    variants.add(v)
  }
  variants.delete(label)
  return [...variants]
}

/**
 * Detects Unicode confusable characters in a label.
 * Returns an array of { char, codePoint, latinEquivalent, script } objects.
 * @param {string} label  The decoded (non-punycode) label
 * @returns {Array<{ char: string, codePoint: string, latinEquivalent: string, script: string }>}
 */
export function detectConfusables(label) {
  const CYRILLIC = /\p{Script=Cyrillic}/u
  const GREEK = /\p{Script=Greek}/u
  const results = []
  for (const ch of label) {
    if (Object.hasOwn(CONFUSABLES, ch)) {
      const script = CYRILLIC.test(ch) ? 'Cyrillic' : GREEK.test(ch) ? 'Greek' : 'non-Latin'
      results.push({
        char: ch,
        codePoint: `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`,
        latinEquivalent: CONFUSABLES[ch],
        script,
      })
    }
  }
  return results
}

// ─── Hostname structure analysis ───────────────────────────────────────────────

/**
 * Checks whether `hostname` is a legitimate subdomain of `domain`.
 * e.g. login.campus.example is a subdomain of campus.example.
 * @param {string} hostname
 * @param {string} domain
 * @returns {boolean}
 */
export function isSubdomainOf(hostname, domain) {
  const h = hostname.toLowerCase()
  const d = domain.toLowerCase()
  if (h === d) return false  // exact match is not "subdomain of"
  return h.endsWith(`.${d}`)
}

/**
 * Checks whether a trusted domain appears as a misleading component inside
 * a longer hostname (not as the actual suffix). For example,
 * campus.example.attacker.test contains campus.example but is not a subdomain of it.
 * @param {string} hostname
 * @param {string} trustedDomain
 * @returns {boolean}
 */
export function containsTrustedAsComponent(hostname, trustedDomain) {
  const h = hostname.toLowerCase()
  const d = trustedDomain.toLowerCase()
  if (h === d) return false
  if (h.endsWith(`.${d}`)) return false   // legitimate subdomain
  // Check if the trusted domain appears as a label boundary component
  const labels = h.split('.')
  const refLabels = d.split('.')
  // Look for the reference labels appearing in sequence within the hostname labels
  // but not at the end (which would make it a subdomain)
  for (let i = 0; i <= labels.length - refLabels.length; i++) {
    const slice = labels.slice(i, i + refLabels.length)
    if (slice.join('.') === d && i + refLabels.length < labels.length) {
      return true
    }
  }
  return false
}

/**
 * Validates and normalizes a trusted domain entry.
 * Returns null for malformed entries.
 * @param {string} entry
 * @returns {string | null}
 */
export function validateTrustedDomain(entry) {
  if (typeof entry !== 'string') return null
  const trimmed = entry.trim().toLowerCase()
  if (trimmed === '') return null
  // Must have at least two labels (e.g. example.com)
  const labels = trimmed.split('.')
  if (labels.length < 2) return null
  // Labels must be non-empty and contain only valid hostname characters
  for (const label of labels) {
    if (label === '' || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(label)) return null
  }
  return trimmed
}
