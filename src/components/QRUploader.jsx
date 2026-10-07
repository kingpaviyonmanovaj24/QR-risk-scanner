import { useState } from 'react'

// Module 1: collects a file name only. The file is never read or decoded.
export default function QRUploader({ onSubmit }) {
  const [fileName, setFileName] = useState('')

  return (
    <div className="space-y-3">
      <label
        htmlFor="qr-file"
        className="flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed border-line bg-deep px-4 py-10 text-center hover:border-mist focus-within:border-caution"
      >
        <span className="font-semibold">{fileName || 'Choose a QR code image'}</span>
        <span className="mt-1 text-sm text-mist">PNG, JPG or WebP. The image stays on this device.</span>
        <input
          id="qr-file"
          type="file"
          accept="image/*"
          className="sr-only"
          onChange={(e) => setFileName(e.target.files?.[0]?.name ?? '')}
        />
      </label>
      <button
        onClick={() => onSubmit({ type: 'qr', fileName })}
        disabled={!fileName}
        className="w-full rounded-lg bg-caution px-4 py-2.5 font-semibold text-ink disabled:cursor-not-allowed disabled:opacity-40"
      >
        Analyze QR code
      </button>
    </div>
  )
}
