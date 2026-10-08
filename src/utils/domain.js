import { MULTI_PART_SUFFIXES } from '../data/riskLists.js'

/**
 * Splits parsed hostname labels into parts using a small local suffix list.
 * Heuristic: not a full Public Suffix List.
 */
export function splitDomain(labels) {
  if (labels.length < 2) {
    return { registrable: labels.join('.'), sld: labels[0] ?? '', subLabels: [], tld: labels[0] ?? '' }
  }
  const twoPart = labels.slice(-2).join('.')
  const suffixLen = labels.length >= 3 && MULTI_PART_SUFFIXES.has(twoPart) ? 2 : 1
  return {
    registrable: labels.slice(-(suffixLen + 1)).join('.'),
    sld: labels[labels.length - suffixLen - 1],
    subLabels: labels.slice(0, -(suffixLen + 1)),
    tld: labels[labels.length - 1],
  }
}

/** Lowercase alphanumeric words from text, percent-decoded when possible. */
export function tokenize(text) {
  let s = text
  try { s = decodeURIComponent(text) } catch { /* keep raw text */ }
  return s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean)
}
