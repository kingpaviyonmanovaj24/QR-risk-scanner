import { useState, useRef, useEffect } from 'react'
import { decodeQRImage } from '../services/qrDecoder.js'
import { analyzePayload } from '../services/scanService.js'

// Module 5: accepts a QR image, decodes it locally, and passes the
// extracted payload through the existing analysis pipeline.
//
// The parent holds the visible result. Whenever the selected image changes, or a decode
// fails, the uploader tells the parent to clear it (onResult(null)) so a verdict can never
// stay on screen next to a different image.
export default function QRUploader({ onResult }) {
  const [fileName, setFileName] = useState('')
  const [preview, setPreview] = useState(null)
  const [decodedPayload, setDecodedPayload] = useState(null)
  const [payloadInfo, setPayloadInfo] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const fileRef = useRef(null)

  // Release the local preview URL when it is replaced or the component goes away.
  useEffect(() => () => { if (preview) URL.revokeObjectURL(preview) }, [preview])

  function reset() {
    setError(null)
    setDecodedPayload(null)
    setPayloadInfo(null)
    onResult?.(null)
  }

  function handleFileChange(e) {
    const file = e.target.files?.[0]
    setFileName(file?.name ?? '')
    reset()
    // Show a local preview of the selected image.
    setPreview(file && file.type.startsWith('image/') ? URL.createObjectURL(file) : null)
  }

  async function handleDecode() {
    const file = fileRef.current?.files?.[0]
    if (!file) { setError('Please select a QR code image first.'); return }

    setLoading(true)
    reset()

    try {
      const decoded = await decodeQRImage(file)
      // The user picked a different image while this one was decoding: drop the outdated outcome.
      if (fileRef.current?.files?.[0] !== file) return

      if (decoded.error) {
        setError(decoded.error)
        return
      }

      setDecodedPayload(decoded.payload)
      // Run the payload through the existing analysis pipeline.
      const result = analyzePayload(decoded.payload)
      setPayloadInfo({ typeLabel: result.payloadTypeLabel, kind: result.payloadKind })
      onResult?.(result)
    } catch {
      setError('An unexpected error occurred during decoding.')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="space-y-3">
      <h3 className="text-lg font-semibold">Scan QR Code Safely</h3>

      <label
        htmlFor="qr-file"
        className="flex cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed border-line bg-deep px-4 py-10 text-center hover:border-mist focus-within:border-caution"
      >
        {preview
          ? <img src={preview} alt="Selected QR code" className="mb-2 max-h-40 rounded" />
          : null
        }
        <span className="font-semibold">{fileName || 'Choose a QR code image'}</span>
        <span className="mt-1 text-sm text-mist">PNG, JPG or WebP. The image stays on this device.</span>
        <input
          id="qr-file"
          ref={fileRef}
          type="file"
          accept="image/*"
          className="sr-only"
          onChange={handleFileChange}
        />
      </label>

      <button
        onClick={handleDecode}
        disabled={!fileName || loading}
        className="w-full rounded-lg bg-caution px-4 py-2.5 font-semibold text-ink disabled:cursor-not-allowed disabled:opacity-40"
      >
        {loading ? 'Decoding…' : 'Decode & Analyze'}
      </button>

      {error && (
        <p className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" role="alert">
          {error}
        </p>
      )}

      {decodedPayload != null && (
        <div className="rounded-lg border border-line bg-deep p-3">
          <p className="mb-1 text-xs font-medium uppercase tracking-wide text-mist">
            Decoded payload{payloadInfo?.typeLabel ? ` · ${payloadInfo.typeLabel}` : ''}{payloadInfo?.kind ? ` · ${payloadInfo.kind}` : ''}
          </p>
          <p className="break-all font-mono text-sm">{decodedPayload}</p>
        </div>
      )}
    </div>
  )
}
