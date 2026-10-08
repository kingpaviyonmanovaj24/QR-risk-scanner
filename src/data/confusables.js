// Non-Latin letters that are commonly drawn almost identically to a Latin letter.
// Deliberately conservative: a short, well-known subset.
export const CONFUSABLES = Object.freeze({
  // Cyrillic
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'p', '\u0441': 'c', '\u0445': 'x',
  '\u0443': 'y', '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u04bb': 'h',
  '\u051b': 'q', '\u051d': 'w', '\u04cf': 'l',
  // Greek
  '\u03bf': 'o', '\u03bd': 'v', '\u03b1': 'a', '\u03c1': 'p', '\u03b9': 'i', '\u03ba': 'k',
  '\u03c5': 'u', '\u03c7': 'x',
})

// Zero-width, bidi-control and other invisible characters.
// eslint-disable-next-line no-misleading-character-class -- each code point is meant to match individually
export const INVISIBLE_CHARS = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/u
