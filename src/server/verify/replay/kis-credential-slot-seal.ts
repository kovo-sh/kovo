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
import { unicodeTokens } from '../../core/text/unicode-tokens.ts'
import { booleanCarrierRejection } from '../../kernel/support/boolean-pair.ts'
import { sealKeepingStandIns } from './kis-digest-stand-ins.ts'
import { isShieldableMint } from './kis-wire-fidelity.ts'

/** Seals one credential-slot value. */
export type CredentialSlotSeal = (value: string) => string

type Piece =
  | { readonly kind: 'kept'; readonly text: string }
  | { readonly kind: 'credential'; readonly text: string }
  | { readonly kind: 'other'; readonly text: string }

export const FINGERPRINT_PREFIX = 'kis-fp:'
const FINGERPRINT_CHARS = FINGERPRINT_PREFIX.length + 16
const isLowerHex = (c: string): boolean => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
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

/** The already sealed `kis-fp:<sha256/64>` at `at` (sealing a sealed capsule changes nothing). */
function fingerprintAt(v: string, at: number): string | undefined {
  if (!v.startsWith(FINGERPRINT_PREFIX, at)) return undefined
  const sealed = v.slice(at, at + FINGERPRINT_CHARS)
  const digest = [...sealed.slice(FINGERPRINT_PREFIX.length)]
  return sealed.length === FINGERPRINT_CHARS && digest.every(isLowerHex) ? sealed : undefined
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
  const known = (): Piece | null => {
    const sealed = fingerprintAt(v, at)
    if (sealed !== undefined) return { kind: 'kept', text: sealed }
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
function sealBetween(text: string, fingerprint: CredentialSlotSeal): string {
  if (text === ' ') return text
  const edge = (c: string | undefined): string => (isWord(c) ? '' : ' ')
  return `${edge(firstChar(text))}${fingerprint(text)}${edge(lastChar(text))}`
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
  fingerprint: CredentialSlotSeal,
): CredentialSlotSeal {
  const minted = longestFirst(canaries)
  const known = longestFirst(credentials).filter(v => booleanCarrierRejection(v) === null)
  const seal: CredentialSlotSeal = value =>
    minted.includes(value)
      ? value
      : sealKeepingStandIns(value, text =>
          carriesCanary(text, minted)
            ? piecesOf(text, minted, known)
                .map(p =>
                  p.kind === 'kept'
                    ? p.text
                    : p.kind === 'credential'
                      ? seal(p.text)
                      : sealBetween(p.text, fingerprint),
                )
                .join('')
            : fingerprint(text),
        )
  return seal
}
