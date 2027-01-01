/**
 * WIRE-CAPABILITY-TOKENS (R3-05 kernel support, pure, zero regexes): maximal wire-capability runs of a text plus their
 * decoded and baseline sub-runs, and the issued-capability floor a run must clear (baseline id, >128-char token, 6+
 * digit code, base64 / path token, or mailbox). The caller supplies its oracle family's minimum capability length.
 */
import { partReadings } from './decoded-request-plane.ts'
import { hasPeriodicBody, isValidBaselineObjectId } from './value-provenance.ts'

const isDigitCode = (c: number): boolean => c >= 48 && c <= 57
const hasAsciiDigit = (s: string): boolean => {
  for (let i = 0; i < s.length; i++) if (isDigitCode(s.charCodeAt(i))) return true
  return false
}
const isAllDigits = (s: string): boolean => {
  if (s.length === 0) return false
  for (let i = 0; i < s.length; i++) if (!isDigitCode(s.charCodeAt(i))) return false
  return true
}
const isBaselineChar = (c: number): boolean =>
  isDigitCode(c) ||
  (c >= 65 && c <= 90) ||
  (c >= 97 && c <= 122) ||
  c === 45 ||
  c === 46 ||
  c === 58 ||
  c === 95
const isWireTokenChar = (c: number): boolean =>
  isBaselineChar(c) || c === 37 || c === 43 || c === 47 || c === 61 || c === 64

function decodeUriSafe(s: string): string | null {
  try {
    return decodeURIComponent(s)
  } catch (err) {
    if (err instanceof URIError) return null
    throw err
  }
}

function pushBaselineRuns(s: string, out: string[]): void {
  let start = -1
  for (let i = 0; i <= s.length; i++) {
    const ok = i < s.length && isBaselineChar(s.charCodeAt(i))
    if (ok && start < 0) start = i
    else if (!ok && start >= 0) {
      const piece = s.slice(start, i)
      out.push(piece)
      if (piece.includes('.') || piece.includes(':'))
        for (const p of piece.split('.')) out.push(...p.split(':'))
      start = -1
    }
  }
}

/** The decoded readings of one wire run that holds a `%`. */
type RunDecodes = (run: string) => readonly string[]

const strictDecode: RunDecodes = run => {
  const dec = decodeUriSafe(run)
  return dec === null ? [] : [dec.toLowerCase()]
}
/** A guessed reading keeps its case: `heldBefore` must still recognise an exact spelling the prober was really shown. */
const everyDecode: RunDecodes = run => {
  const strict = strictDecode(run)
  return strict.length > 0 ? strict : partReadings(run, 'literal')
}

/**
 * Maximal wire-capability runs (`[A-Za-z0-9_.:+/=@%-]`) plus decoded and baseline sub-runs (zero regexes). Strict: a run
 * with a broken escape has no decoded reading. The reader for a match that lifts a veto or clears a round
 * (`unattestedTargetCapability`, `heldBefore`); a match that only ever refuses reads `capabilityTokensLenient`.
 */
export const capabilityTokens = (s: string): string[] => tokensUnder(s, strictDecode)

/**
 * Every `capabilityTokens` token plus those of each reading a server may give a run with a broken escape
 * (`/join/50%off/ic%3A8R` still shows the code `ic:8R`). These are guesses: only for a caller where one more token can
 * only add a veto, or to show a value was held against one guessed the same way (`handsOverValue`'s second scan).
 */
export const capabilityTokensLenient = (s: string): string[] => tokensUnder(s, everyDecode)

function tokensUnder(s: string, decodes: RunDecodes): string[] {
  const out: string[] = []
  let start = -1
  for (let i = 0; i <= s.length; i++) {
    const ok = i < s.length && isWireTokenChar(s.charCodeAt(i))
    if (ok && start < 0) start = i
    else if (!ok && start >= 0) {
      const piece = s.slice(start, i)
      out.push(piece)
      pushBaselineRuns(piece, out)
      const eq = piece.indexOf('=')
      if (eq > 0 && eq < piece.length - 1) out.push(piece.slice(eq + 1))
      if (piece.endsWith('=')) {
        let end = piece.length
        while (end > 0 && piece.charCodeAt(end - 1) === 61) end -= 1
        if (end > 0) out.push(piece.slice(0, end))
      }
      if (piece.includes('%')) {
        for (const dec of new Set(decodes(piece))) {
          if (!dec || dec === piece) continue
          out.push(dec)
          pushBaselineRuns(dec, out)
        }
      }
      start = -1
    }
  }
  return out
}

/** Wire-issued capability token floor: baseline id, >128-char token, 6+ digit code, base64/path token, or mailbox. */
export const isWireCapabilityToken = (t: string, floorChars: number): boolean => {
  if (t.length > 128 || isValidBaselineObjectId(t as unknown)) return true
  if (t.length >= 6 && isAllDigits(t) && new Set(t).size >= 4 && !hasPeriodicBody(t)) return true
  if (t.length >= floorChars && new Set(t).size >= 4 && !hasPeriodicBody(t)) {
    if (t.includes('+') || t.includes('@')) return true
    if (
      t.includes('/') &&
      (hasAsciiDigit(t) || t.includes('=') || t.indexOf('/') !== t.lastIndexOf('/'))
    )
      return true
  }
  return false
}
