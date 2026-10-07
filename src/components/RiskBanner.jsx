import { RISK_LEVELS } from '../utils/riskLevels.js'

export default function RiskBanner({ level, score, summary }) {
  const s = RISK_LEVELS[level]
  return (
    <section className={`rounded-lg border-l-8 ${s.border} ${s.bg} p-4`} aria-label="Risk verdict">
      <div className="flex items-baseline justify-between gap-4">
        <h2 className={`text-xl font-bold ${s.text}`}>{s.label}: {s.verdict}</h2>
        <p className="font-mono text-sm text-mist">Score {score}/100</p>
      </div>
      <p className="mt-1 text-paper">{summary}</p>
    </section>
  )
}
