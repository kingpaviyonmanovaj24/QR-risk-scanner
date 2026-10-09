// Phishing-pattern rules: R05, R06, R07, R08.
// All checks are string comparisons against small local lists. None of them says a site IS
// malicious; they report that the text resembles something and why that deserves a look.
import { createFinding } from './ruleDefinitions.js'
import { splitDomain, tokenize } from '../utils/domain.js'
import { decodePunycode } from '../utils/punycode.js'
import { osaDistance } from '../utils/editDistance.js'
import { BRANDS } from '../data/brands.js'
import { REFERENCE_DOMAINS } from '../data/referenceDomains.js'
import { CONFUSABLES, INVISIBLE_CHARS } from '../data/confusables.js'
import { SHORTENER_DOMAINS, CREDENTIAL_TERMS } from '../data/riskLists.js'

const codePoint = (ch) => `U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`

// ---------- R05 Look-alike hostname ----------

/** Variants of a token with digit/letter swaps undone: paypa1 -> paypal, arnazon -> amazon. */
function substitutionVariants(token) {
  const base = token.replace(/0/g, 'o').replace(/3/g, 'e').replace(/5/g, 's')
  const out = new Set()
  for (const one of ['l', 'i']) {
    const v = base.replace(/1/g, one)
    out.add(v)
    out.add(v.replace(/rn/g, 'm').replace(/vv/g, 'w'))
  }
  out.delete(token)
  return [...out]
}

/** Which characters differ, e.g. "s \u2192 5", when a look-alike has the same length as the original. */
function describeSwaps(original, lookalike) {
  if (original.length !== lookalike.length) return null
  const pairs = []
  for (let i = 0; i < original.length; i++) {
    const pair = `${original[i]} \u2192 ${lookalike[i]}`
    if (original[i] !== lookalike[i] && !pairs.includes(pair)) pairs.push(pair)
  }
  return pairs.join(', ')
}

/** Look-alikes of the locally configured reference domains (character substitution). */
function referenceDomainFindings(hostname, registrable, sld) {
  const suffix = registrable.slice(sld.length)
  const findings = []
  for (const reference of REFERENCE_DOMAINS) {
    const ref = splitDomain(reference.split('.'))
    if (registrable === ref.registrable) continue // the reference domain itself, or one of its subdomains
    if (suffix !== ref.registrable.slice(ref.sld.length)) continue
    if (!substitutionVariants(sld).includes(ref.sld)) continue
    const swaps = describeSwaps(ref.sld, sld)
    findings.push(createFinding('R05', {
      severity: 'REVIEW',
      evidence: `Hostname ${hostname} resembles the configured reference domain ${ref.registrable}.`,
      explanation: `A character substitution${swaps ? ` (${swaps})` : ''} was detected. This may indicate a look-alike hostname, but does not prove that the domain is malicious.`,
    }))
  }
  return findings
}

function findBrandHit(brand, subLabels, sld, tld) {
  const name = brand.name
  const longName = name.length >= 6
  const places = [...subLabels.map((label) => ({ label, inSld: false })), { label: sld, inSld: true }]
  const tokens = places.flatMap(({ label, inSld }) => label.split('-').filter((t) => t.length >= 4).map((token) => ({ token, label, inSld })))

  for (const { token } of tokens) { // 1. character swaps (strongest signal)
    if (token.includes(name)) continue
    const variant = substitutionVariants(token).find((v) => v === name || (longName && v.includes(name)))
    if (variant) {
      return {
        severity: 'SUSPICIOUS',
        evidence: `Host part "${token}" reads like "${variant}" once look-alike characters are swapped back.`,
      }
    }
  }
  for (const { token } of tokens) { // 2. one-character typos
    if (longName && token.length >= 5 && token !== name && !token.includes(name) && osaDistance(token, name) === 1) {
      return { severity: 'REVIEW', evidence: `Host part "${token}" is one character away from "${name}".` }
    }
  }
  for (const { token, inSld } of tokens) { // 3. brand name placed in the wrong spot
    const matches = token === name || (longName && token.includes(name))
    if (!matches) continue
    if (inSld && token === name && tld.length === 2) continue // e.g. google.de: a country domain, can't judge ownership
    return {
      severity: 'REVIEW',
      evidence: inSld
        ? `The domain name "${token}" contains "${name}" next to other text or a different suffix.`
        : `"${name}" appears as a subdomain label, before the real domain.`,
    }
  }
  return null
}

export const R05 = {
  id: 'R05',
  evaluate(p) {
    if (p.isIP || !p.hostname || p.labels.length < 2) return []
    const { registrable, sld, subLabels, tld } = splitDomain(p.labels)
    const findings = referenceDomainFindings(p.hostname, registrable, sld)
    for (const brand of BRANDS) {
      if (brand.domains.includes(registrable)) continue
      const hit = findBrandHit(brand, subLabels, sld, tld)
      if (!hit) continue
      findings.push(createFinding('R05', {
        severity: hit.severity,
        evidence: `${hit.evidence} Registered domain: "${registrable}", which is not in this tool's local list of ${brand.display} domains.`,
        explanation: `The hostname resembles ${brand.display}. Look-alike names are a common way to borrow a familiar brand's trust, though many are innocent. This is a text comparison only: ownership of the domain was not checked.`,
      }))
    }
    return findings
  },
}

// ---------- R06 Unicode confusables ----------

const SCRIPT = { latin: /\p{Script=Latin}/u, cyrillic: /\p{Script=Cyrillic}/u, greek: /\p{Script=Greek}/u }
const scriptOf = (ch) => (SCRIPT.cyrillic.test(ch) ? 'Cyrillic' : SCRIPT.greek.test(ch) ? 'Greek' : 'Latin')
const isConfusable = (ch) => Object.hasOwn(CONFUSABLES, ch)

function inspectLabel(label) {
  const decoded = label.startsWith('xn--') ? decodePunycode(label.slice(4)) : label
  if (decoded === null) return [`label "${label}" starts with "xn--" but is not valid punycode`]
  const chars = [...decoded]
  const issues = []

  if (INVISIBLE_CHARS.test(decoded)) issues.push('contains invisible characters')

  const lookalikes = chars.filter(isConfusable)
  const hasLatin = SCRIPT.latin.test(decoded)
  const hasCyr = SCRIPT.cyrillic.test(decoded)
  const hasGreek = SCRIPT.greek.test(decoded)
  const mixed = (hasLatin && (hasCyr || hasGreek)) || (hasCyr && hasGreek)
  const spellableInLatin = chars.every((c) => c.charCodeAt(0) < 128 || isConfusable(c))
  if (lookalikes.length > 0 && (mixed || spellableInLatin)) {
    const detail = [...new Set(lookalikes)].map((c) => `${scriptOf(c)} "${c}" (${codePoint(c)}) resembles Latin "${CONFUSABLES[c]}"`).join(', ')
    issues.push(mixed ? `mixes scripts: ${detail}` : `can be written entirely with Latin look-alikes: ${detail}`)
  }

  const skeleton = chars.map((c) => (isConfusable(c) ? CONFUSABLES[c] : c)).join('').normalize('NFD').replace(/\p{M}/gu, '')
  const brand = skeleton === decoded ? null : BRANDS.find((b) => skeleton.split('-').includes(b.name) && !decoded.split('-').includes(b.name))
  if (brand) issues.push(`reads like "${brand.name}" once look-alikes and accents are removed`)
  return issues.length > 0 ? [`${label === decoded ? `label "${decoded}"` : `label "${decoded}" (encoded as "${label}")`} ${issues.join('; ')}`] : []
}

export const R06 = {
  id: 'R06',
  evaluate(p) {
    if (p.isIP || !p.hostname) return []
    const notes = p.labels.flatMap(inspectLabel)
    if (notes.length === 0) return []
    return [createFinding('R06', {
      evidence: notes.join('. ') + '.',
      explanation: 'Some letters from other alphabets look almost identical to Latin letters, so a hostname can look like a familiar name while being a different one. Many international domains are legitimate; this flags the look-alike pattern, not the owner.',
    })]
  },
}

// ---------- R07 Credential / verification wording ----------

export const R07 = {
  id: 'R07',
  evaluate(p) {
    if (!p.path && p.queryParams.length === 0) return []
    const inPath = [...new Set(tokenize(p.path ?? '').filter((t) => CREDENTIAL_TERMS.has(t)))]
    const inQuery = [...new Set(p.queryParams.flatMap((q) => [...tokenize(q.key), ...tokenize(q.value)]).filter((t) => CREDENTIAL_TERMS.has(t)))]
    if (inPath.length === 0 && inQuery.length === 0) return []
    const where = [
      inPath.length ? `path "${p.path}" contains ${inPath.map((t) => `"${t}"`).join(', ')}` : '',
      inQuery.length ? `query contains ${inQuery.map((t) => `"${t}"`).join(', ')}` : '',
    ].filter(Boolean).join('; ')
    return [createFinding('R07', {
      evidence: `The ${where}.`,
      explanation: 'Wording about verifying, confirming or recovering an account is common on sites that ask for passwords or codes, and fake pages copy it. Plenty of real services use it too, so only continue if you started this request yourself.',
    })]
  },
}

// ---------- R08 Shortened link ----------

export const R08 = {
  id: 'R08',
  evaluate(p) {
    if (p.isIP || !p.hostname) return []
    const host = p.hostname.endsWith('.') ? p.hostname.slice(0, -1) : p.hostname
    const match = SHORTENER_DOMAINS.find((d) => host === d || host.endsWith(`.${d}`))
    if (!match) return []
    return [createFinding('R08', {
      evidence: `Host "${host}" belongs to the link-shortening service "${match}".`,
      explanation: 'Shortened links hide their final destination, and this tool does not follow links, so the destination cannot be shown. Use a source you trust to expand it, or ask the sender for the full address.',
    })]
  },
}

export const phishingRules = [R05, R06, R07, R08]
