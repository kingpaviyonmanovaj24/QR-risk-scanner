const OPTIONS = [
  { id: 'qr', label: 'Upload QR image', hint: 'Check a code from a photo or screenshot' },
  { id: 'url', label: 'Paste URL', hint: 'Check a link you received' },
]

export default function InputSelector({ mode, onChange }) {
  return (
    <div role="tablist" aria-label="Choose input type" className="grid grid-cols-2 gap-2">
      {OPTIONS.map((o) => {
        const active = mode === o.id
        return (
          <button
            key={o.id}
            role="tab"
            aria-selected={active}
            onClick={() => onChange(o.id)}
            className={`rounded-lg border p-3 text-left transition-colors ${
              active ? 'border-caution bg-panel' : 'border-line bg-deep hover:bg-panel/60'
            }`}
          >
            <span className="block font-semibold">{o.label}</span>
            <span className="mt-0.5 block text-sm text-mist">{o.hint}</span>
          </button>
        )
      })}
    </div>
  )
}
