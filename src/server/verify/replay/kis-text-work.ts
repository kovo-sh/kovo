/**
 * The part of KIS redaction that reads one text and nothing of its capsule. Every proof of a run seals the run's whole
 * exchange history again, so this work repeats on the same texts; one {@link kisTextMemo} per run does it once. What
 * depends on the capsule (its canaries, its credentials, their seals) is never an input here, so it can never be reused
 * by another capsule: `redactKeepingCanaries` hands in text whose canaries are already shield tokens.
 *
 * Every function is a pure function of the text it is given, so a memo changes no output. Synchronous, zero I/O.
 */
import { redact } from '../../redact.ts'
import { KIS_TEXT_MEMO_MAX_BYTES } from '../../run-safety-budgets.ts'
import { digestStandInRuns } from './kis-digest-stand-ins.ts'
import { sealedSpansOf } from './kis-fingerprint.ts'

export interface KisTextWork {
  /** `redact()` with no named secret. */
  readonly redact: (text: string) => string
  /** The runs of `text` no redaction may rewrite in any capsule: digest stand-ins, then already sealed values. */
  readonly keptRuns: (text: string) => readonly string[]
}

/** Each text worked from scratch. */
export const DIRECT_TEXT_WORK: KisTextWork = Object.freeze({
  redact: (text: string) => redact(text),
  keptRuns: (text: string) => [
    ...digestStandInRuns(text),
    ...sealedSpansOf(text).map(([start, end]) => text.slice(start, end)),
  ],
})

const BYTES_PER_CHAR = 2
const bytesOf = (text: string): number => text.length * BYTES_PER_CHAR

/**
 * {@link DIRECT_TEXT_WORK} remembered per text, for the lifetime of its one owner (a run's kernel-snapshot port). It
 * admits texts until it holds `maxBytes`, then works new ones from scratch: a run's history is re-read in the same order
 * by every proof, so evicting an old text would only lose the next proof's first hit.
 */
export function kisTextMemo(maxBytes: number = KIS_TEXT_MEMO_MAX_BYTES): KisTextWork {
  let held = 0
  const remembered = <V>(
    work: (text: string) => V,
    sizeOf: (value: V, text: string) => number,
  ): ((text: string) => V) => {
    const known = new Map<string, V>()
    return text => {
      const hit = known.get(text)
      if (hit !== undefined) return hit
      const value = work(text)
      const size = bytesOf(text) + sizeOf(value, text)
      if (held + size <= maxBytes) {
        held += size
        known.set(text, value)
      }
      return value
    }
  }
  return {
    redact: remembered(DIRECT_TEXT_WORK.redact, (out, text) => (out === text ? 0 : bytesOf(out))),
    keptRuns: remembered(DIRECT_TEXT_WORK.keptRuns, runs =>
      runs.reduce((n, run) => n + bytesOf(run), 0),
    ),
  }
}
