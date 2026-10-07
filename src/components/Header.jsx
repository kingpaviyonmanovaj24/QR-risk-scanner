const STEPS = ['Scan', 'Analyze', 'Explain', "Don't open"]

export default function Header() {
  return (
    <header className="border-b border-line bg-deep">
      <div className="mx-auto flex max-w-5xl flex-col gap-4 px-4 py-6 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="text-2xl font-bold tracking-tight sm:text-3xl">Offline QR &amp; Link Risk Scanner</h1>
          <p className="mt-1 text-mist">Find out why a link looks risky, without ever visiting it.</p>
        </div>
        <ol className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm font-medium text-mist" aria-label="How it works">
          {STEPS.map((step, i) => (
            <li key={step} className="flex items-center gap-2">
              <span className={i === STEPS.length - 1 ? 'rounded bg-danger px-2 py-0.5 text-ink' : 'rounded border border-line px-2 py-0.5'}>
                {step}
              </span>
              {i < STEPS.length - 1 && <span aria-hidden="true" className="text-line">/</span>}
            </li>
          ))}
        </ol>
      </div>
    </header>
  )
}
