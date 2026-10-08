// RFC 3492 decoder, pure string math. Lets us read what an "xn--" label really says.
const BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700

function adapt(delta, numPoints, first) {
  let d = first ? Math.floor(delta / DAMP) : delta >> 1
  d += Math.floor(d / numPoints)
  let k = 0
  while (d > ((BASE - TMIN) * TMAX) >> 1) { d = Math.floor(d / (BASE - TMIN)); k += BASE }
  return k + Math.floor(((BASE - TMIN + 1) * d) / (d + SKEW))
}

const digitOf = (c) => (c >= 48 && c <= 57 ? c - 22 : c >= 97 && c <= 122 ? c - 97 : c >= 65 && c <= 90 ? c - 65 : BASE)

/** Decodes a label WITHOUT its "xn--" prefix. Returns null when it is not valid punycode. */
export function decodePunycode(input) {
  const out = []
  let basic = input.lastIndexOf('-')
  if (basic < 0) basic = 0
  for (let j = 0; j < basic; j++) {
    if (input.charCodeAt(j) >= 0x80) return null
    out.push(input.charCodeAt(j))
  }
  let i = 0, n = 128, bias = 72
  for (let idx = basic > 0 ? basic + 1 : 0; idx < input.length;) {
    const oldi = i
    let w = 1
    for (let k = BASE; ; k += BASE) {
      if (idx >= input.length) return null
      const digit = digitOf(input.charCodeAt(idx++))
      if (digit >= BASE) return null
      i += digit * w
      const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias
      if (digit < t) break
      w *= BASE - t
    }
    const len = out.length + 1
    bias = adapt(i - oldi, len, oldi === 0)
    n += Math.floor(i / len)
    i %= len
    if (n > 0x10ffff) return null
    out.splice(i++, 0, n)
  }
  return String.fromCodePoint(...out)
}
