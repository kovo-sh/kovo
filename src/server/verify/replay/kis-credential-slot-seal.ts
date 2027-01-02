/**
 * recall-386d20d15a (KIS sanitization): the seal of one credential-slot value (`pass`, `otp`, `password`, ...). A value
 * that carries no host canary is one fingerprint. A value that embeds one (a differential operand built on the slot's
 * baseline, a minted marker inside a longer text) is kernel evidence as well as a possible secret, so it is sealed piece
 * by piece: each canary verbatim, each other credential value of the capsule as its own fingerprint (an operand still
 * carries its baseline), everything else fingerprinted. No byte the host did not mint is kept, except one lone space.
 *
 * Every piece maps injectively and word boundaries around a piece are kept, so arms that differ outside the canaries
 * still differ on replay. Pure, idempotent, zero I/O.
 */
import { isTokenShaped } from '../../../secret-redaction.ts'
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { booleanCarrierRejection } from '../../kernel/support/boolean-pair.ts'
import { isSensitiveCredentialKey } from '../../redact.ts'
import type { SpelledCandidates } from './kis-credential-index.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import {
  fingerprintOf,
  isScrubPlaceholder,
  sealCredential,
  sealedSpansOf,
} from './kis-fingerprint.ts'
import { isShieldableMint } from './kis-wire-fidelity.ts'

/** Short credential keys KIS fingerprints beyond the canonical predicate; kept out of it because `pass` / `otp` also
 * name counters and numeric fields that redaction elsewhere must keep (e.g. `{ pass, fail }` gate tallies). Residual
 * heuristic (debt): applied only to structurally parsed string values, never as a pattern over raw text. */
const KIS_SHORT_CREDENTIAL_KEY_RE = /^(?:pass|pwd|otp)$/i
/** The member a qualified field name addresses (`user.token`, `user[password]`, `otp[]`); a plain name is its own. */
const memberNameOf = (k: string): string =>
  k.includes('.') || k.includes('[') || k.includes(']')
    ? (k
        .replaceAll(']', '')
        .replaceAll('[', '.')
        .split('.')
        .findLast(member => member !== '') ?? k)
    : k
export const isShortCredentialKey = (k: string): boolean =>
  KIS_SHORT_CREDENTIAL_KEY_RE.test(memberNameOf(k))
export const isKisCredentialKey = (k: string): boolean =>
  isSensitiveCredentialKey(memberNameOf(k)) || isShortCredentialKey(k)

/** Seals one credential-slot value. */
export type CredentialSlotSeal = (value: string) => string

type Piece =
  | { readonly kind: 'kept'; readonly text: string }
  | { readonly kind: 'credential'; readonly text: string }
  | { readonly kind: 'other'; readonly text: string }

/** A word character exactly as the kernel's one tokenizer reads it. */
const isWord = (c: string | undefined): boolean => c !== undefined && unicodeTokens(c).length > 0
const lastChar = (s: string): string | undefined => [...s.slice(-2)].at(-1)
const firstChar = (s: string): string | undefined => [...s.slice(0, 2)][0]

/** `text` spelled at `at`, never as the inside of a longer word. */
const delimitedAt = (v: string, text: string, at: number): boolean =>
  v.startsWith(text, at) &&
  !(isWord(lastChar(v.slice(0, at))) && isWord(firstChar(text))) &&
  !(isWord(lastChar(text)) && isWord(firstChar(v.slice(at + text.length))))

/** A canary at `at`: a short operand word (`isShieldableMint`) only as a whole word. */
const canaryAt = (v: string, canary: string, at: number): boolean =>
  isShieldableMint(canary) ? v.startsWith(canary, at) : delimitedAt(v, canary, at)

function carriesCanary(v: string, canaries: readonly string[]): boolean {
  return canaries.some(c => {
    for (let at = v.indexOf(c); at >= 0; at = v.indexOf(c, at + 1))
      if (canaryAt(v, c, at)) return true
    return false
  })
}

/** `v` as exact consecutive pieces; at each position a sealed fingerprint, else the longest known value, wins. */
function piecesOf(
  v: string,
  canaries: readonly string[],
  credentials: readonly string[],
): readonly Piece[] {
  const out: Piece[] = []
  let open = 0
  let at = 0
  const sealedEnd = new Map(sealedSpansOf(v))
  const known = (): Piece | null => {
    const sealed = sealedEnd.get(at)
    if (sealed !== undefined) return { kind: 'kept', text: v.slice(at, sealed) }
    const canary = canaries.find(c => canaryAt(v, c, at))
    const credential = credentials.find(c => c !== v && delimitedAt(v, c, at))
    if (credential !== undefined && credential.length > (canary?.length ?? 0))
      return { kind: 'credential', text: credential }
    return canary === undefined ? null : { kind: 'kept', text: canary }
  }
  while (at < v.length) {
    const piece = known()
    if (piece === null) {
      at++
      continue
    }
    if (at > open) out.push({ kind: 'other', text: v.slice(open, at) })
    out.push(piece)
    at += piece.text.length
    open = at
  }
  if (at > open) out.push({ kind: 'other', text: v.slice(open) })
  return out
}

/** The fingerprint of the text between known values, spaced where that text set them apart as words. */
function sealBetween(text: string): string {
  if (text === ' ') return text
  const edge = (c: string | undefined): string => (isWord(c) ? '' : ' ')
  return `${edge(firstChar(text))}${fingerprintOf(text)}${edge(lastChar(text))}`
}

const longestFirst = (values: Iterable<string>): readonly string[] =>
  [...new Set(values)].filter(v => v !== '').sort((a, b) => b.length - a.length || (a < b ? -1 : 1))

/**
 * The slot seal of one capsule: `canaries` are its shielded host mints, `credentials` its recorded slot values. A
 * baseline the kernel rejects as a query clause (`booleanCarrierRejection`) is never sealed as a scalar an operand
 * carries: its fingerprint would read as a plain literal and could confirm a round the live kernel rejected.
 */
export function credentialSlotSeal(
  canaries: readonly string[],
  credentials: Iterable<string>,
): CredentialSlotSeal {
  const minted = longestFirst(canaries)
  const known = longestFirst(credentials).filter(v => booleanCarrierRejection(v) === null)
  const seal: CredentialSlotSeal = value =>
    minted.includes(value) || isScrubPlaceholder(value)
      ? value
      : sealKeepingStandIns(value, text =>
          carriesCanary(text, minted)
            ? piecesOf(text, minted, known)
                .map(p =>
                  p.kind === 'kept'
                    ? p.text
                    : p.kind === 'credential'
                      ? seal(p.text)
                      : sealBetween(p.text),
                )
                .join('')
            : sealCredential(text, seal),
        )
  return seal
}

/**
 * The credential values of a capsule that may be sealed outside their own slot. A short value or a bare decimal is as
 * likely an object id. `verbatim` holds the values kept as they are beside the wire planes (personas, claims, signed
 * database reads): sealing one on the wire alone would split them.
 */
export const sealableCredentials = (
  values: Iterable<string>,
  canaries: readonly string[],
  verbatim: ReadonlySet<string>,
): readonly string[] =>
  longestFirst(values).filter(
    v =>
      isShieldableMint(v) &&
      !isBareDecimal(v) &&
      !verbatim.has(v) &&
      sealedSpansOf(v).length === 0 &&
      !isScrubPlaceholder(v) &&
      !carriesCanary(v, canaries),
  )

/**
 * The {@link sealableCredentials} sealed wherever they are spelled. A value is a credential in its slot whatever it looks
 * like; inside any other text only a token-shaped one is evidence of the same secret (a plain word is a label).
 */
export const travellingCredentials = (sealable: readonly string[]): readonly string[] =>
  sealable.filter(isTokenShaped)

const isBareDecimal = (v: string): boolean => [...v].every(c => c >= '0' && c <= '9')

/** One reading of a text: its characters and where each one starts (and the last one ends) in the recorded text. */
interface TextView {
  readonly text: string
  readonly at: readonly number[] | null
}

const hexByte = (text: string, at: number): number => {
  const digits = text.slice(at, at + 2)
  const byte = digits.length === 2 && !digits.includes('+') ? Number(`0x${digits}`) : Number.NaN
  return Number.isInteger(byte) ? byte : -1
}

/** The text with one layer of ASCII percent-encoding read off it; `null`: it carries none. */
function percentDecodedText(text: string): string | null {
  let out = ''
  let from = 0
  for (let i = text.indexOf('%'); i >= 0;) {
    const byte = hexByte(text, i + 1)
    const isEscape = byte >= 0 && byte <= 0x7f
    if (isEscape) {
      out += text.slice(from, i) + String.fromCharCode(byte)
      from = i + 3
    }
    i = text.indexOf('%', isEscape ? i + 3 : i + 1)
  }
  return from === 0 ? null : out + text.slice(from)
}

/** Where each character of the decoded `text` starts (and the last one ends) in the recorded text. */
function percentDecodedAt(text: string, outer: readonly number[] | null): readonly number[] {
  const at: number[] = []
  for (let i = 0; i < text.length; i++) {
    at.push(outer === null ? i : outer[i]!)
    const byte = text[i] === '%' ? hexByte(text, i + 1) : -1
    if (byte >= 0 && byte <= 0x7f) i += 2
  }
  at.push(outer === null ? text.length : outer[text.length]!)
  return at
}

type Span = readonly [start: number, end: number]
const overlaps = (spans: readonly Span[], [start, end]: Span): boolean =>
  spans.some(([s, e]) => s < end && e > start)

/** Every `[start, end)` where `needle` is spelled in `text`. */
function spellings(text: string, needle: string): Span[] {
  const out: Span[] = []
  for (let i = text.indexOf(needle); i >= 0; i = text.indexOf(needle, i + needle.length))
    out.push([i, i + needle.length])
  return out
}

/**
 * `text` with every one of the travelling `credentials` (`spelledIn`: the ones a text spells) replaced by its slot seal,
 * in whatever percent-encoding depth it is spelled (a seal has one spelling at every depth). Host canaries and sealed
 * values are never cut into.
 */
export function sealTravellingCredentials(
  text: string,
  credentials: readonly string[],
  spelledIn: SpelledCandidates,
  canaries: readonly string[],
  seal: CredentialSlotSeal,
): string {
  if (credentials.length === 0) return text
  const read: { readonly text: string; readonly spelled: readonly string[] }[] = []
  for (let v: string | null = text; v !== null; v = percentDecodedText(v))
    read.push({ text: v, spelled: spelledIn(v) })
  if (read.every(v => v.spelled.length === 0)) return text
  const views: { readonly view: TextView; readonly spelled: readonly string[] }[] = []
  for (const { text: seen, spelled } of read) {
    const last = views.at(-1)?.view
    const at = last === undefined ? null : percentDecodedAt(last.text, last.at)
    views.push({ view: { text: seen, at }, spelled })
  }
  const kept: Span[] = [
    ...sealedSpansOf(text),
    ...canaries.filter(isShieldableMint).flatMap(c => spellings(text, c)),
  ]
  const hits: { readonly span: Span; readonly value: string }[] = []
  for (const { view, spelled } of views) {
    const { at } = view
    for (const value of spelled)
      for (const [s, e] of spellings(view.text, value)) {
        const span: Span = at === null ? [s, e] : [at[s]!, at[e]!]
        if (overlaps(kept, span)) continue
        kept.push(span)
        hits.push({ span, value })
      }
  }
  let out = ''
  let from = 0
  for (const { span, value } of hits.sort((a, b) => a.span[0] - b.span[0])) {
    out += text.slice(from, span[0]) + seal(value)
    from = span[1]
  }
  return out + text.slice(from)
}
