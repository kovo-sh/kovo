/**
 * c60-9eb05ce9a4 (KIS sanitization): a recorded body's digest stand-ins (bytes the host only hashed, never read) survive
 * sanitization verbatim on every plane (text bodies, JSON leaves, header values). A stand-in is a host digest
 * (`sha256` hex + byte length), never a raw value, and it is the kernel's only mark that a slot was unread: redacting it
 * (`"api_token":"[redacted]"`) or fingerprinting it whole (`kis-fp:<digest>`) turns hashed bytes into observed text, so
 * a sanitized capsule could seal a create the live kernel admitted as unread and replay a rejected FP as confirmed.
 *
 * Stand-ins are located only through the one body-observation codec (`decodeRecordedBody` / `observedCustodyText`);
 * this module never spells the stand-in grammar (`scripts/static-invariants/no-binary-body-standin-regex.mts`).
 * Pure, synchronous, zero I/O.
 */
import {
  type BodyObservation,
  type DigestBodyObservation,
  decodeRecordedBody,
  observedCustodyText,
} from '../../core/http/body-observation.ts'

/** One exact slice of a recorded text: a run of digest stand-ins (kept verbatim) or the text between runs. */
export interface StandInSegment {
  readonly standIn: boolean
  readonly text: string
}

/**
 * A length-preserving copy the codec decodes leaf by leaf: NUL and `-` never occur in a stand-in (hex, digits, the
 * bracketed wrapper words), so masking them keeps every stand-in in place and the decode off its whole-body `lossy`
 * arms (a NUL byte, a transfer-encoding part head).
 */
const decodableCopy = (text: string): string => text.split('\0').join(' ').split('-').join(' ')

const leavesOf = (obs: BodyObservation): readonly BodyObservation[] =>
  obs.kind === 'parts' ? obs.parts : [obs]

const sameDigests = (obs: BodyObservation, run: readonly DigestBodyObservation[]): boolean => {
  const leaves = leavesOf(obs)
  return (
    leaves.length === run.length &&
    leaves.every(
      (l, i) => l.kind === 'digest' && l.sha256 === run[i]!.sha256 && l.bytes === run[i]!.bytes,
    )
  )
}

function standInRunEnd(
  copy: string,
  at: number,
  run: readonly DigestBodyObservation[],
  next: string | null,
): number {
  const fits = (end: number): boolean => sameDigests(decodeRecordedBody(copy.slice(at, end)), run)
  if (next === null) {
    if (fits(copy.length)) return copy.length
  } else {
    for (let q = copy.indexOf(next, at + 1); q >= 0; q = copy.indexOf(next, q + 1))
      if (fits(q)) return q
  }
  throw new TypeError('KIS digest stand-in run does not re-decode at its recorded position')
}

/**
 * `text` as exact consecutive slices (their concatenation is `text`): digest stand-in runs and the text around them. A
 * text without a stand-in is one text segment.
 */
export function digestStandInSegments(text: string): readonly StandInSegment[] {
  if (observedCustodyText(text) !== null) return [{ standIn: false, text }]
  const copy = decodableCopy(text)
  const leaves = leavesOf(decodeRecordedBody(copy))
  const out: StandInSegment[] = []
  let at = 0
  for (let i = 0; i < leaves.length;) {
    const leaf = leaves[i]!
    if (leaf.kind === 'text') {
      out.push({ standIn: false, text: text.slice(at, at + leaf.text.length) })
      at += leaf.text.length
      i++
      continue
    }
    const run: DigestBodyObservation[] = []
    for (let l = leaves[i]; l?.kind === 'digest'; l = leaves[++i]) run.push(l)
    if (run.length === 0) throw new TypeError(`KIS stand-in decode yielded a ${leaf.kind} leaf`)
    const next = leaves[i]
    const end = standInRunEnd(copy, at, run, next?.kind === 'text' ? next.text : null)
    out.push({ standIn: true, text: text.slice(at, end) })
    at = end
  }
  if (at !== text.length)
    throw new TypeError('KIS stand-in segments do not cover the recorded text')
  return out
}

/** Every digest stand-in run in `text`, verbatim (shielded from `redact()` like a host-minted canary). */
export const digestStandInRuns = (text: string): readonly string[] =>
  digestStandInSegments(text)
    .filter(s => s.standIn)
    .map(s => s.text)

/**
 * A credential-slot value through `seal` with its digest stand-ins kept verbatim: only the text around them is sealed
 * (fingerprinted), so the slot stays unread on replay and its equality with every other spelling of it survives.
 */
export function sealKeepingStandIns(v: string, seal: (text: string) => string): string {
  const segs = digestStandInSegments(v)
  if (segs.length === 1 && !segs[0]!.standIn) return seal(v)
  return segs.map(s => (s.standIn ? s.text : seal(s.text))).join('')
}
