// URL-structure rules: R01, R02, R03, R04, R11. Each rule is { id, evaluate(parsed) -> Finding[] }.
import { PAYLOAD_TYPES } from '../services/urlParser.js'
import { createFinding, ACTIVE_SCHEMES } from './ruleDefinitions.js'

const SCHEME_NOTES = {
  file: 'It points at a file on a device rather than a website.',
  ftp: 'FTP is an older file-transfer protocol that is usually not encrypted.',
  ftps: 'It is a file-transfer address, not a web page.',
  mailto: 'It would open an email app with a pre-filled address.',
  tel: 'It would start a phone call.',
  wifi: 'It carries Wi-Fi network details, and a phone may offer to join that network.',
  begin: 'It looks like a contact or calendar card rather than a web link.',
  mecard: 'It looks like a contact card rather than a web link.',
  geo: 'It points at a map location, not a web page.',
  sms: 'It would open a text message.',
  smsto: 'It would open a text message.',
}

export const R01 = {
  id: 'R01',
  evaluate(p) {
    if (p.payloadType === PAYLOAD_TYPES.MALFORMED) {
      return [createFinding('R01', {
        evidence: p.errors.join(' '),
        explanation: 'The text could not be read as a complete web link, so where it leads cannot be determined reliably. Unusual formatting is sometimes used to confuse readers or filters, but it can also be a typo or a damaged QR code.',
      })]
    }
    if (p.warnings.length > 0) {
      return [createFinding('R01', {
        evidence: p.warnings.join(' '),
        explanation: 'This link uses notation that browsers quietly reinterpret, so the address you read may differ from where it actually points.',
      })]
    }
    return []
  },
}

export const R02 = {
  id: 'R02',
  evaluate(p) {
    if (p.payloadType !== PAYLOAD_TYPES.NON_WEB_URI || ACTIVE_SCHEMES.has(p.scheme)) return [] // active schemes are R11
    const note = SCHEME_NOTES[p.scheme] ?? 'Another app on the device may handle it instead of a browser.'
    return [createFinding('R02', {
      evidence: `Scheme "${p.scheme}:" is not http or https.`,
      explanation: `This is not an ordinary web link. ${note} Check that this is what you expect from this code or message.`,
    })]
  },
}

export const R03 = {
  id: 'R03',
  evaluate(p) {
    if (p.userinfo === null) return []
    const real = p.hostname ? `The real host is "${p.hostname}".` : 'No valid host could be read.'
    const domainLike = p.userinfo.includes('.') ? ' The text before "@" looks like a domain name.' : ''
    return [createFinding('R03', {
      evidence: `Text before "@": "${p.userinfo}". ${real}${domainLike}`,
      explanation: 'Everything before "@" is login information and is not the destination. Placing a familiar-looking name there makes it easy to overlook the real host. The format is legal but rarely used by ordinary links.',
    })]
  },
}

export const R04 = {
  id: 'R04',
  evaluate(p) {
    if (!p.isIP) return []
    const evidence = p.ipVersion === 6
      ? `Host is the IPv6 address "${p.hostname}".`
      : p.isObfuscatedIP
        ? `Host "${p.hostname}" is an IPv4 address written in a non-standard form (it equals ${p.ipAddress}).`
        : `Host is the IPv4 address "${p.hostname}".`
    return [createFinding('R04', {
      evidence,
      explanation: 'Established services normally use a domain name. A bare address hides who runs the site, and it is also how some local devices and test servers are reached, so this is a prompt to verify the source rather than a verdict.',
    })]
  },
}

export const R11 = {
  id: 'R11',
  evaluate(p) {
    // Browsers ignore tabs/newlines inside a scheme, so strip every character <= space before checking.
    const compact = [...p.input].filter((c) => c.charCodeAt(0) > 32).join('').toLowerCase()
    const withColon = /^(javascript|vbscript|data):/.exec(compact)
    const bareKeyword = withColon ? null : /^(javascript|vbscript)(?=[^a-z0-9.\-/])/.exec(p.input.toLowerCase())
    if (!withColon && !bareKeyword) return []
    const evidence = withColon
      ? `Scheme "${withColon[1]}:" is used to carry active content.`
      : `Text starts with "${bareKeyword[1]}" but has no ":" separator, so it is not a valid link.`
    return [createFinding('R11', {
      evidence,
      explanation: 'Schemes such as javascript: and data: carry code or embedded pages instead of pointing to a website, and some apps will run them. This tool only reads the text and has not run it.',
    })]
  },
}

export const urlRules = [R01, R02, R03, R04, R11]
