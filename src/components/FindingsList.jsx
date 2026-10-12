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
              {f.details?.referenceDomain && (
                <div className="mt-2 rounded-md border border-line bg-deep p-2 text-xs">
                  <dl className="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1">
                    <dt className="text-mist">Reference domain</dt>
                    <dd className="break-all font-mono">{f.details.referenceDomain}</dd>
                    <dt className="text-mist">Observed hostname</dt>
                    <dd className="break-all font-mono">{f.details.hostname}</dd>
                    <dt className="text-mist">Difference</dt>
                    <dd className="break-all font-mono">{f.details.changeSummary}</dd>
                  </dl>
                  <p className="mt-2 text-mist">{f.details.statement} {f.details.recommendation}</p>
                </div>
              )}
              {f.details?.rows && (
                <dl className="mt-2 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1 rounded-md border border-line bg-deep p-2 text-xs">
                  {f.details.rows.map((row) => (
                    <div key={row.label} className="contents">
                      <dt className="text-mist">{row.label}</dt>
                      <dd className="break-all font-mono">{row.value}</dd>
                    </div>
                  ))}
                </dl>
              )}
            </div>
          </li>
        ))}
      </ul>
    </section>
  )
}
