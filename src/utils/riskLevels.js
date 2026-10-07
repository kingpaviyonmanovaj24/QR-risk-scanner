// Shared visual vocabulary for risk levels and finding severities.
export const RISK_LEVELS = {
  high:   { label: 'High risk',   verdict: 'Do not open',       text: 'text-danger',  border: 'border-danger',  bg: 'bg-danger/10',  dot: 'bg-danger' },
  medium: { label: 'Medium risk', verdict: 'Open with caution', text: 'text-caution', border: 'border-caution', bg: 'bg-caution/10', dot: 'bg-caution' },
  low:    { label: 'Low risk',    verdict: 'No red flags found', text: 'text-safe',    border: 'border-safe',    bg: 'bg-safe/10',    dot: 'bg-safe' },
}

export const SEVERITY_LABELS = { high: 'High', medium: 'Medium', low: 'Low' }
