// Pure string/number helpers for IP literals. No DNS, no network, no URL objects.

/**
 * Parses a host the way browsers read IPv4, including the obfuscated forms
 * (decimal integer "2130706433", hex "0x7f.1", octal "0177.0.0.1").
 * Returns null when the text is not an IPv4 address in any browser-accepted form.
 * `standard` is true only for plain dotted-decimal like "192.0.2.10".
 */
export function parseIPv4(host) {
  const parts = host.split('.')
  if (parts.length > 4 || parts.some((p) => p === '')) return null

  const nums = []
  for (const p of parts) {
    if (/^0x[0-9a-f]*$/i.test(p)) nums.push({ v: p.length === 2 ? 0 : parseInt(p, 16), std: false })
    else if (/^0[0-7]+$/.test(p)) nums.push({ v: parseInt(p, 8), std: false })
    else if (/^(0|[1-9]\d*)$/.test(p)) nums.push({ v: Number(p), std: true })
    else return null
  }

  const last = nums[nums.length - 1].v
  if (last >= 256 ** (5 - nums.length)) return null
  if (nums.slice(0, -1).some((n) => n.v > 255)) return null

  let value = last
  nums.slice(0, -1).forEach((n, i) => { value += n.v * 256 ** (3 - i) })
  const octets = [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255]

  return {
    address: octets.join('.'),
    standard: parts.length === 4 && nums.every((n) => n.std),
  }
}

/** Syntax check for an IPv6 literal (without the surrounding brackets). */
export function isValidIPv6(text) {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) return false

  let s = text
  const lastColon = s.lastIndexOf(':')
  const tail = s.slice(lastColon + 1)
  if (tail.includes('.')) {
    const v4 = parseIPv4(tail)
    if (!v4 || !v4.standard) return false
    s = s.slice(0, lastColon + 1) + '0:0' // an embedded IPv4 counts as two groups
  }

  const halves = s.split('::')
  if (halves.length > 2) return false
  const toGroups = (h) => (h === '' ? [] : h.split(':'))
  const groups = [...toGroups(halves[0]), ...(halves.length === 2 ? toGroups(halves[1]) : [])]
  if (!groups.every((g) => /^[0-9a-f]{1,4}$/i.test(g))) return false
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8
}
