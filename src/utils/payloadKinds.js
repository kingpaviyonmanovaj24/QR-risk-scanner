// Names what KIND of non-web payload a QR code or pasted text carries (Wi-Fi details, a phone
// number, a contact card, ...). Display only: this never decides risk, and it only reads text.
// Returns null for ordinary web links and for anything it does not recognise.

const BY_SCHEME = Object.freeze({
  wifi: 'Wi-Fi network details',
  mailto: 'Email address',
  matmsg: 'Email message',
  tel: 'Phone number',
  sms: 'Text message',
  smsto: 'Text message',
  mms: 'Text message',
  mmsto: 'Text message',
  geo: 'Map location',
  mecard: 'Contact card (MECARD)',
  file: 'Local file path',
  ftp: 'File transfer address',
  ftps: 'File transfer address',
  sftp: 'File transfer address',
  javascript: 'Script (active content)',
  vbscript: 'Script (active content)',
  data: 'Embedded data',
  otpauth: 'Authenticator app setup',
  upi: 'UPI payment request',
  bitcoin: 'Cryptocurrency payment request',
  market: 'App store link',
  intent: 'Android app intent',
})

/**
 * @param {{ payloadType?: string, scheme?: string|null, input?: string }} parsed  output of parseUrl
 * @returns {string|null}
 */
export function identifyPayloadKind(parsed) {
  if (!parsed || parsed.payloadType !== 'non_web_uri' || !parsed.scheme) return null
  const text = typeof parsed.input === 'string' ? parsed.input : ''

  if (parsed.scheme === 'begin') { // vCard and calendar cards start with "BEGIN:"
    if (/^begin:vcard\b/i.test(text)) return 'Contact card (vCard)'
    if (/^begin:(vcalendar|vevent)\b/i.test(text)) return 'Calendar event'
    return null
  }
  return Object.hasOwn(BY_SCHEME, parsed.scheme) ? BY_SCHEME[parsed.scheme] : null
}

