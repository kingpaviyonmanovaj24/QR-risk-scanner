// Syntax-only hostname checks. Never resolves anything.

/**
 * Validates a (non-IP) hostname. Returns { labels, errors }.
 * One trailing dot (fully qualified form) is tolerated.
 */
export function checkHostname(hostname) {
  const errors = []
  const name = hostname.endsWith('.') ? hostname.slice(0, -1) : hostname

  if (name === '') return { labels: [], errors: ['Hostname is empty.'] }
  if (name.length > 253) errors.push('Hostname is longer than 253 characters.')

  const labels = name.split('.')
  for (const label of labels) {
    if (label === '') errors.push('Hostname contains an empty label (consecutive or leading dots).')
    else if (label.length > 63) errors.push(`Hostname label "${label.slice(0, 20)}..." is longer than 63 characters.`)
    else if (!/^[a-z0-9_\-\u0080-\uffff]+$/.test(label)) errors.push(`Hostname label "${label}" contains invalid characters.`)
  }
  return { labels, errors }
}
