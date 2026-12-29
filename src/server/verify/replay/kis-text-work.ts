/**
 * The part of KIS persistence that reads one recorded source and nothing of its capsule. Every proof of a run seals the
 * run's whole exchange history again and reads it back, so this work repeats on the same sources; one {@link kisTextMemo}
 * per run does it once. What depends on the capsule (its canaries, its credentials, their seals) is never an input here,
 * so it can never be reused by another capsule: `redactKeepingCanaries` hands in text whose canaries are already shield
 * tokens, and `collectingSeal` never remembers a reading that a canary of its capsule could change.
 *
 * Every remembered value is a pure function of its source, so a memo changes no output. Synchronous, zero I/O of its own.
 */
import { isStringOneByteRepresentation } from 'node:v8'
import { redact } from '../../redact.ts'
import { KIS_TEXT_MEMO_MAX_BYTES } from '../../run-safety-budgets.ts'
import { tryParseJson } from '../coding-prove/prove-handle-subst.ts'
import { digestStandInRuns } from './kis-digest-stand-ins.ts'
import { sealedSpansOf } from './kis-fingerprint.ts'
import { type KisBodyDigester, VerifiedKisBody } from './kis-v3-store-codec.ts'

export interface KisTextWork {
  /** `redact()` with no named secret. */
  readonly redact: (text: string) => string
  /** The runs of `text` no redaction may rewrite in any capsule: digest stand-ins, then already sealed values. */
  readonly keptRuns: (text: string) => readonly string[]
  /** Whether the whole text is one JSON document. */
  readonly isJson: (text: string) => boolean
  /**
   * The credentials `read` finds in `source`, read as `grain`. `read` must depend on those two alone. A recorded object
   * is known by its identity: the host never changes one after it is recorded.
   */
  readonly credentials: (
    grain: string,
    source: string | object,
    read: () => readonly string[],
  ) => readonly string[]
  /** The SHA-256 of a body a capsule cites: the same bodies are cited again by every later proof of the run. */
  readonly digested: KisBodyDigester
  /**
   * One stored `kis_exchanges` body, through `read` until it was digest-verified once: a row is content-addressed and
   * never rewritten. An absent or corrupt body is never remembered.
   */
  readonly storedBody: (
    runId: string,
    sha256: string,
    read: () => string | null,
  ) => VerifiedKisBody | null
}

/** Each source worked from scratch. */
export const DIRECT_TEXT_WORK: KisTextWork = Object.freeze({
  redact: (text: string) => redact(text),
  keptRuns: (text: string) => [
    ...digestStandInRuns(text),
    ...sealedSpansOf(text).map(([start, end]) => text.slice(start, end)),
  ],
  isJson: (text: string) => tryParseJson(text) !== undefined,
  credentials: (_grain: string, _source: string | object, read: () => readonly string[]) => read(),
  digested: VerifiedKisBody.of,
  storedBody: (_runId: string, sha256: string, read: () => string | null) => {
    const body = read()
    return body === null ? null : VerifiedKisBody.verify(sha256, body)
  },
})

/** Below this, looking a text up saves nothing worth the entry it would hold. */
const MEMO_MIN_TEXT_BYTES = 16
/** Whether working `text` anew costs about as much as remembering it. */
export const isTrivialText = (text: string): boolean => text.length < MEMO_MIN_TEXT_BYTES

/** What the engine holds for `text`: one byte per character, two once any character is outside Latin-1. */
const bytesOf = (text: string): number =>
  isStringOneByteRepresentation(text) ? text.length : text.length * 2
const listBytesOf = (texts: readonly string[]): number =>
  texts.reduce((n, text) => n + bytesOf(text), 0)

/** What is known of one source. */
interface Known {
  redacted?: string
  keptRuns?: readonly string[]
  isJson?: boolean
  credentials?: Map<string, readonly string[]>
}

/**
 * {@link DIRECT_TEXT_WORK} remembered per source, for the lifetime of its one owner (a run's kernel-snapshot port). It
 * admits values until it holds `maxBytes`, then works new ones from scratch: a run's history is re-read in the same order
 * by every proof, so evicting an old text would only lose the next proof's first hit. Room goes to costly work alone: a
 * trivial text is never held, and a cheap reading never makes the memo hold a source it does not hold already.
 */
export function kisTextMemo(maxBytes: number = KIS_TEXT_MEMO_MAX_BYTES): KisTextWork {
  let held = 0
  const admits = (bytes: number): boolean => {
    if (held + bytes > maxBytes) return false
    held += bytes
    return true
  }
  const texts = new Map<string, Known>()
  const objects = new WeakMap<object, Known>()
  /** By content: a capsule's body and the row read back for it are one entry, charged once. */
  const digests = new Map<string, VerifiedKisBody>()
  const bodies = new Map<string, VerifiedKisBody>()
  const knownOf = (source: string | object): Known | undefined =>
    typeof source === 'string' ? texts.get(source) : objects.get(source)
  /** Keep what `keep` writes on the entry of `source`, when there is room for it. */
  const remember = (source: string | object, bytes: number, keep: (known: Known) => void): void => {
    const existing = knownOf(source)
    const own = existing === undefined && typeof source === 'string' ? bytesOf(source) : 0
    if (!admits(own + bytes)) return
    const known = existing ?? {}
    keep(known)
    if (existing !== undefined) return
    if (typeof source === 'string') texts.set(source, known)
    else objects.set(source, known)
  }
  const digested: KisBodyDigester = body => {
    const hit = digests.get(body)
    if (hit !== undefined) return hit
    const found = DIRECT_TEXT_WORK.digested(body)
    if (admits(bytesOf(body))) digests.set(body, found)
    return found
  }
  return {
    redact: text => {
      if (isTrivialText(text)) return DIRECT_TEXT_WORK.redact(text)
      const hit = knownOf(text)?.redacted
      if (hit !== undefined) return hit
      const redacted = DIRECT_TEXT_WORK.redact(text)
      remember(text, redacted === text ? 0 : bytesOf(redacted), k => (k.redacted = redacted))
      return redacted
    },
    keptRuns: text => {
      if (isTrivialText(text)) return DIRECT_TEXT_WORK.keptRuns(text)
      const hit = knownOf(text)?.keptRuns
      if (hit !== undefined) return hit
      const runs = DIRECT_TEXT_WORK.keptRuns(text)
      remember(text, listBytesOf(runs), k => (k.keptRuns = runs))
      return runs
    },
    isJson: text => {
      const known = knownOf(text)
      if (known === undefined) return DIRECT_TEXT_WORK.isJson(text)
      return (known.isJson ??= DIRECT_TEXT_WORK.isJson(text))
    },
    credentials: (grain, source, read) => {
      const hit = knownOf(source)?.credentials?.get(grain)
      if (hit !== undefined) return hit
      const found = read()
      remember(source, bytesOf(grain) + listBytesOf(found), k =>
        (k.credentials ??= new Map()).set(grain, found),
      )
      return found
    },
    digested,
    storedBody: (runId, sha256, read) => {
      const key = `${runId}\0${sha256}`
      const hit = bodies.get(key)
      if (hit !== undefined) return hit
      const body = read()
      if (body === null) return null
      const verified = VerifiedKisBody.verify(sha256, body, digested)
      if (digests.has(verified.body) && admits(bytesOf(key))) bodies.set(key, verified)
      return verified
    },
  }
}
