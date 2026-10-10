const FIELDS = [
  ['Scheme', 'scheme'],
  ['Host', 'host'],
  ['Port', 'port'],
  ['Path', 'path'],
  ['Query', 'query'],
  ['Fragment', 'fragment'],
]

// Every value is rendered as inert text. Never wrap it in <a>.
export default function ParsedURLCard({ parsed, payload }) {
  const isWeb = !payload || payload.type === 'web_url'
  return (
    <section className="rounded-lg border border-line bg-panel p-4" aria-label="URL breakdown">
      <h2 className="mb-3 font-semibold">{isWeb ? 'How the link is built' : 'How the payload is read'}</h2>
      {payload?.typeLabel && (
        <p className="mb-3 text-sm">
          <span className="text-mist">Payload type: </span>
          <span className="font-medium">{payload.typeLabel}{payload.kind ? ` · ${payload.kind}` : ''}</span>
        </p>
      )}
      <dl className="space-y-2">
        {FIELDS.map(([label, key]) => (
          <div key={key} className="grid grid-cols-[5rem_1fr] gap-3 text-sm">
            <dt className="text-mist">{label}</dt>
            <dd className="break-all font-mono">{parsed[key] || <span className="text-mist/60">none</span>}</dd>
          </div>
        ))}
      </dl>
    </section>
  )
}
