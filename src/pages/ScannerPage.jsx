import { useState } from 'react'
import Header from '../components/Header.jsx'
import InputSelector from '../components/InputSelector.jsx'
import QRUploader from '../components/QRUploader.jsx'
import URLInput from '../components/URLInput.jsx'
import RiskBanner from '../components/RiskBanner.jsx'
import ParsedURLCard from '../components/ParsedURLCard.jsx'
import FindingsList from '../components/FindingsList.jsx'
import { analyzeInput } from '../services/scanService.js'

export default function ScannerPage() {
  const [mode, setMode] = useState('url')
  const [result, setResult] = useState(null)

  return (
    <div className="min-h-screen">
      <Header />
      <main className="mx-auto max-w-5xl px-4 py-6">
        <p className="mb-6 rounded-lg border border-safe/60 bg-safe/10 px-4 py-3 font-medium text-safe" role="note">
          Analysis is performed locally. The destination is never opened.
        </p>

        <div className="grid gap-6 lg:grid-cols-[2fr_3fr]">
          <div className="space-y-4">
            <InputSelector mode={mode} onChange={setMode} />
            {mode === 'qr'
              ? <QRUploader onResult={setResult} />
              : <URLInput onSubmit={(i) => setResult(analyzeInput(i))} />
            }
          </div>

          <div className="space-y-4" aria-live="polite">
            {result ? (
              <>
                <RiskBanner level={result.riskLevel} score={result.score} summary={result.summary} />
                {result.safetyNote && (
                  <p className="rounded-lg border border-line bg-panel px-4 py-3 text-sm text-mist">{result.safetyNote}</p>
                )}
                <ParsedURLCard parsed={result.parsed} payload={{ type: result.payloadType, typeLabel: result.payloadTypeLabel, kind: result.payloadKind }} />
                {result.findings.length > 0 && <FindingsList findings={result.findings} />}
              </>
            ) : (
              <div className="flex h-full min-h-48 items-center justify-center rounded-lg border border-dashed border-line p-6 text-center text-mist">
                Upload a QR image or paste a link to see a risk breakdown here.
              </div>
            )}
          </div>
        </div>
      </main>
    </div>
  )
}
