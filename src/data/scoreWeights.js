// Score weights for the final classifier (Module 4). Edit points here to tune scoring.
//
// Every point in a score comes from one entry below, keyed "<ruleId>:<severity>", so a score can
// always be traced back to the rule that produced it. The score is a review-priority index,
// not a probability, and it is never produced by a model or an outside service.
//
// Design constraints (enforced by tests that try every combination of rules):
//   - SAFE              -> score 0
//   - NEEDS REVIEW      -> 1..59   (review-level rules from a single category can never reach 60)
//   - SUSPICIOUS        -> 60..100 (every strong rule is worth >= 60; R12 corroboration lifts
//                                   any cross-category pair of review rules to >= 65)

export const SCORE_CAP = 100

export const SCORE_BANDS = Object.freeze({
  SAFE: Object.freeze({ min: 0, max: 0 }),
  'NEEDS REVIEW': Object.freeze({ min: 1, max: 59 }),
  SUSPICIOUS: Object.freeze({ min: 60, max: 100 }),
})

// Used when a finding names a rule/severity pair that has no entry below.
export const FALLBACK_WEIGHTS = Object.freeze({
  REVIEW: Object.freeze({ points: 10, reason: 'Unrecognized review-level rule, counted at the default weight' }),
  SUSPICIOUS: Object.freeze({ points: 60, reason: 'Unrecognized strong rule, counted at the default weight' }),
})

// Cost of a rule that crashed while evaluating (applied only when nothing else was found).
export const ENGINE_ERROR_POINTS = 10

const w = (points, reason) => Object.freeze({ points, reason })

export const SCORE_WEIGHTS = Object.freeze({
  // Review-level indicators
  'R01:REVIEW': w(15, 'The text could not be read as a complete, standard link'),
  'R02:REVIEW': w(15, 'The scheme is not http or https'),
  'R04:REVIEW': w(20, 'The host is a bare IP address rather than a domain name'),
  'R05:REVIEW': w(15, 'The hostname resembles a reference domain or well-known brand'),
  'R06:REVIEW': w(15, 'The hostname contains look-alike Unicode characters'),
  'R07:REVIEW': w(10, 'The link contains credential or verification wording'),
  'R08:REVIEW': w(10, 'The link uses a shortening service, so the destination is hidden'),
  'R09:REVIEW': w(15, 'The link looks like a file download'),
  'R10:REVIEW': w(25, 'The file type is an executable or an archive'),
  // Strong indicators: deception or active content
  'R03:SUSPICIOUS': w(60, 'Text before "@" can disguise the real host'),
  'R05:SUSPICIOUS': w(60, 'The hostname swaps characters to imitate a well-known brand'),
  'R11:SUSPICIOUS': w(80, 'The scheme carries active content (script or embedded page)'),
  // Corroboration: independent indicators from different categories
  'R12:SUSPICIOUS': w(40, 'Independent indicators from different categories appear together'),
})
