import { RISK_LEVELS, SEVERITY_LABELS } from '../utils/riskLevels.js'

export default function FindingsList({ findings }) {
  return (
    <section className="rounded-lg border border-line bg-panel p-4" aria-label="Findings">
      <h2 className="mb-3 font-semibold">Why it was flagged ({findings.length})</h2>
      <ul className="space-y-3">
        {findings.map((f) => (
          <li key={f.id} className="flex gap-3">
            <span className={`mt-1.5 h-2.5 w-2.5 shrink-0 rounded-full ${RISK_LEVELS[f.severity].dot}`} aria-hidden="true" />
            <div>
              <p className="font-medium">
                {f.title} <span className={`text-sm ${RISK_LEVELS[f.severity].text}`}>{SEVERITY_LABELS[f.severity]}</span>
              </p>
              <p className="text-sm text-mist">{f.detail}</p>
            </div>
          </li>
        ))}
      </ul>
    </section>
  )
}
