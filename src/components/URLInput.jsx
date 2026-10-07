import { useState } from 'react'

export default function URLInput({ onSubmit }) {
  const [value, setValue] = useState('')

  return (
    <div className="space-y-3">
      <label htmlFor="url-text" className="block font-semibold">Link to check</label>
      <textarea
        id="url-text"
        rows={4}
        value={value}
        onChange={(e) => setValue(e.target.value)}
        placeholder="Paste the full link here"
        spellCheck={false}
        className="w-full resize-none rounded-lg border border-line bg-deep p-3 font-mono text-sm placeholder:text-mist/60"
      />
      <button
        onClick={() => onSubmit({ type: 'url', text: value })}
        disabled={!value.trim()}
        className="w-full rounded-lg bg-caution px-4 py-2.5 font-semibold text-ink disabled:cursor-not-allowed disabled:opacity-40"
      >
        Analyze link
      </button>
    </div>
  )
}
