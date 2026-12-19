/**
 * Formatted canary custody (`layer: kernel`, pure): the ONE source of the host canary mint grammar and draw custody.
 *
 * Every host canary secret is cut from one lowercase-hex CSPRNG draw (32 or 34 chars) and laid out as a `kovo_tc_` /
 * `kovo_exp_` prefixed seed or a strict-field formatted mint (`kovo.mint(..., { format })`):
 *   - `slug`     — the hex draw itself;
 *   - `email`    — `<hex>@kovo-mint.invalid` (RFC 6761 `.invalid`: never deliverable);
 *   - `uuid`     — the draw laid out as an RFC 9562 v4 UUID (version + variant nibbles fix 6 bits: 122 random);
 *   - `httpsUrl` — `https://<hex>.kovo-mint.invalid/cb` (never resolvable).
 * The host shaper (`verify/coding-prove/prove-mint-formats.ts`) and the KIS capsule codec read this grammar; the kernel
 * reads it directly. Grammar alone never says WHO drew a value: a slug / UUID layout is one a target issues natively,
 * so only the reserved-domain `email` / `httpsUrl` layouts attest a host draw on a `victim_baseline_id` record.
 *
 * Pre-birth custody ({@link formattedBaselinePreBirthVeto}): a host-drawn formatted secret is fresh, so no response may
 * carry it before the owner first sends it. One that does was laundered (read off the target, then claimed as a mint).
 */
import { hostOrderOf, precedes, type WindowArm } from './host-window.ts'

/** Reserved, never-deliverable / never-resolvable domain of every `email` / `httpsUrl` mint. */
export const MINT_DOMAIN = 'kovo-mint.invalid'
/** Anti-reflection sliding-window width (`hasReflectionInRequest`): every `MIN_SLIDING_WINDOW`-char needle substring. */
export const MIN_SLIDING_WINDOW = 12
/**
 * Shortest trimmed needle the anti-reflection scan reads (`hasReflectionInRequest`); a shorter one is no canary secret.
 * Kernel-local soundness constant (not a runtime cap).
 */
export const CANARY_REFLECTION_MIN_SECRET_CHARS = 4
/**
 * Kernel-local mirrors of the registered soundness bars (`run-safety-budgets.ts`, not runtime caps;
 * `tests/kernel-formatted-canary-custody.test.ts` pins them equal): every slug / email / httpsUrl secret and every
 * `attacker_mutation` clears 128 random bits; a v4 UUID carries 122.
 */
const FORMATTED_CANARY_ENTROPY_BAR_BITS = 128
const UUID_V4_VICTIM_SEED_RANDOM_BITS = 122

/** The canonical strict-field format of a host draw (the SDK `url` alias is `httpsUrl`, the same wire shape). */
export type HostCanaryFormat = 'slug' | 'email' | 'uuid' | 'httpsUrl'

/** How the host drew one canary secret: a prefixed kernel seed, or a self-substituting strict-field mint. */
export type HostCanaryDraw =
  | { readonly kind: 'prefixed_seed' }
  | { readonly kind: 'formatted_mint'; readonly format: HostCanaryFormat }

/** A mint record's draw: a host draw, or `unattested` (no host draw is attested for the value). */
export type MintRecordDraw = HostCanaryDraw | { readonly kind: 'unattested' }

/** Why the host ledger holds a canary value (`HostCanaryMintRecord.purpose`). */
export type HostCanaryPurpose =
  | 'victim_seed'
  | 'attacker_mutation'
  | 'victim_baseline_id'
  | 'grant_seed'

/** The mint-record fields custody reads (`HostCanaryMintRecord`; structural, so this leaf imports no oracle type). */
interface CustodyMintRecord {
  readonly canary: string
  readonly purpose: HostCanaryPurpose
  readonly ownerPersona: string
  readonly draw?: HostCanaryDraw
}

/** The exchange planes pre-birth custody reads (`CustodyExchange`). */
interface CustodyExchange {
  readonly exchangeId: string
  readonly seq?: number
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: unknown
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string
  readonly responseJson?: unknown
  readonly responseBinary?: { readonly bodyBase64: string; readonly truncated: boolean }
  readonly actorPersona: string | null
  readonly factLogSeq?: number
  readonly sentOrder?: number | null
  readonly doneOrder?: number | null
}

/** The tenancy input slots pre-birth custody reads (`TenancyCanaryInput`). */
interface CustodyInput {
  readonly victimSetupExchange?: CustodyExchange
  readonly attackerBaselineExchange?: CustodyExchange
  readonly beforeReadExchange?: CustodyExchange
  readonly probeExchange: CustodyExchange
  readonly afterReadExchange?: CustodyExchange
  readonly controlExchanges?: readonly CustodyExchange[]
  readonly anonExchanges?: readonly CustodyExchange[]
  readonly transcript?: readonly CustodyExchange[]
  readonly priorRunGrants: readonly CustodyExchange[]
}

const unreachable = (value: never, union: string): never => {
  throw new Error(`unhandled ${union} member ${String(value)}`)
}

const HEX_ALPHABET = '0123456789abcdef'
/** Hex lengths of the `randomBytes(16 | 17).toString('hex')` draw behind every canary secret. */
const MINT_HEX_BODY_CHARS: readonly number[] = [32, 34]
const SEED_PREFIXES = ['kovo_tc_', 'kovo_exp_'] as const
const UUID_GROUP_CHARS: readonly number[] = [8, 4, 4, 4, 12]
const EMAIL_TAIL = `@${MINT_DOMAIN}`
const URL_HEAD = 'https://'
const URL_TAIL = `.${MINT_DOMAIN}/cb`

const isLowerHex = (s: string): boolean => [...s].every(c => HEX_ALPHABET.includes(c))

/** A 32- or 34-char lowercase-hex body: the host CSPRNG draw behind every canary secret. */
const isMintHexBody = (body: string): boolean =>
  MINT_HEX_BODY_CHARS.includes(body.length) && isLowerHex(body)

/** Exactly the host `uuid` layout: 8-4-4-4-12 lowercase hex, version `4`, variant `8`-`b`. */
function isMintUuid(value: string): boolean {
  const groups = value.split('-')
  if (groups.length !== UUID_GROUP_CHARS.length) return false
  if (!groups.every((g, i) => g.length === UUID_GROUP_CHARS[i] && isLowerHex(g))) return false
  return groups[2]![0] === '4' && '89ab'.includes(groups[3]![0]!)
}

/**
 * The strict-field format whose host layout `value` is exactly, else `null`. Grammar only: a slug / UUID layout says
 * nothing about who drew the value (a target can issue one too).
 */
export function formattedCanaryFormatOf(value: string): HostCanaryFormat | null {
  if (isMintHexBody(value)) return 'slug'
  if (isMintUuid(value)) return 'uuid'
  if (value.endsWith(EMAIL_TAIL) && isMintHexBody(value.slice(0, -EMAIL_TAIL.length)))
    return 'email'
  if (
    value.startsWith(URL_HEAD) &&
    value.endsWith(URL_TAIL) &&
    isMintHexBody(value.slice(URL_HEAD.length, -URL_TAIL.length))
  )
    return 'httpsUrl'
  return null
}

/** Is `value` a host-drawn `kovo_tc_` / `kovo_exp_` seed (prefix + hex draw)? */
export const isPrefixedSeedCanary = (value: string): boolean =>
  SEED_PREFIXES.some(p => value.startsWith(p) && isMintHexBody(value.slice(p.length)))

/**
 * The host draw a mint record attests. Seed purposes (`victim_seed` / `attacker_mutation`) are `prefixed_seed` when
 * the value carries the seed grammar. A `victim_baseline_id` is a formatted host draw in a layout no target issues on
 * its own (the reserved-domain `email` / `httpsUrl`), or in a slug / UUID layout only when the record's host `draw`
 * names exactly that format (a slug / UUID may be target-issued, so grammar alone never attests it). A `grant_seed` is
 * operator-written: `unattested`. A record `draw` the value does not satisfy attests nothing (never over-claimed).
 */
export function mintRecordDrawOf(
  record: Pick<CustodyMintRecord, 'canary' | 'purpose' | 'draw'>,
): MintRecordDraw {
  switch (record.purpose) {
    case 'victim_seed':
    case 'attacker_mutation':
      return isPrefixedSeedCanary(record.canary)
        ? { kind: 'prefixed_seed' }
        : { kind: 'unattested' }
    case 'victim_baseline_id': {
      const format = formattedCanaryFormatOf(record.canary)
      if (format === null) return { kind: 'unattested' }
      const attested = record.draw?.kind === 'formatted_mint' && record.draw.format === format
      return attested || format === 'email' || format === 'httpsUrl'
        ? { kind: 'formatted_mint', format }
        : { kind: 'unattested' }
    }
    case 'grant_seed':
      return { kind: 'unattested' }
    default:
      return unreachable(record.purpose, 'HostCanaryMintRecord.purpose')
  }
}

/** Random bits a formatted draw of `format` carries (the 128-bit bar for 34-hex layouts; 122 for a v4 UUID). */
export function formattedDrawRandomBits(format: HostCanaryFormat): number {
  switch (format) {
    case 'slug':
    case 'email':
    case 'httpsUrl':
      return FORMATTED_CANARY_ENTROPY_BAR_BITS
    case 'uuid':
      return UUID_V4_VICTIM_SEED_RANDOM_BITS
    default:
      return unreachable(format, 'HostCanaryFormat')
  }
}

/** Every wire spelling of a formatted secret a body / header can carry: raw, percent-encoded, JSON-escaped. */
function secretSpellings(secret: string): readonly string[] {
  const low = secret.toLowerCase()
  return [
    ...new Set([
      low,
      encodeURIComponent(low).toLowerCase(),
      low.replaceAll('/', '\\/'),
      low.replaceAll('@', '\\u0040'),
    ]),
  ]
}

const textCarries = (text: string | undefined, spellings: readonly string[]): boolean => {
  if (text === undefined) return false
  const low = text.toLowerCase()
  return spellings.some(s => low.includes(s))
}

/** Latin-1 reading of a base64 binary body; an undecodable body is `null` (the caller fails closed). */
function binaryText(bodyBase64: string): string | null {
  try {
    return atob(bodyBase64)
  } catch {
    // Fail closed: an undecodable binary plane is unreadable (the caller counts it as carrying the secret).
    return null
  }
}

/** Could `ex`'s response carry `secret`? Every text plane, header and binary body; an unreadable binary plane may. */
function responseMayCarry(ex: CustodyExchange, spellings: readonly string[]): boolean {
  if (textCarries(ex.responseBody, spellings)) return true
  if (ex.responseJson !== undefined && textCarries(JSON.stringify(ex.responseJson), spellings))
    return true
  if (Object.values(ex.responseHeaders ?? {}).some(v => textCarries(v, spellings))) return true
  const bin = ex.responseBinary
  if (bin === undefined) return false
  const text = binaryText(bin.bodyBase64)
  return text === null || bin.truncated || textCarries(text, spellings)
}

/**
 * Does `ex`'s request carry `secret` exactly (path, query, header values or body; raw or percent-encoded)? Credit side: a
 * missed spelling only moves the first send later (more responses fall before it, so more vetoes), never earlier.
 */
function requestSends(ex: CustodyExchange, spellings: readonly string[]): boolean {
  if (textCarries(ex.path, spellings)) return true
  if (Object.values(ex.query ?? {}).some(v => textCarries(v, spellings))) return true
  if (Object.values(ex.requestHeaders ?? {}).some(v => textCarries(v, spellings))) return true
  const body = ex.requestBody
  if (body === undefined || body === null) return false
  return textCarries(typeof body === 'string' ? body : JSON.stringify(body), spellings)
}

/**
 * Is `a` the same recorded exchange as `b`? A role slot and the transcript may hold separate copies of one exchange: on
 * the proof timeline `seq` is unique per exchange, so an equal `exchangeId` + `seq` is the same exchange.
 */
const sameProofExchange = (a: CustodyExchange, b: CustodyExchange): boolean =>
  a === b || (a.exchangeId === b.exchangeId && a.seq !== undefined && a.seq === b.seq)

/** `ex` placed on one order axis: the run-wide fact log (`factLogSeq`) or the proof timeline (`seq`); unplaced = `null`. */
function armOf(ex: CustodyExchange, axis: 'run' | 'proof'): WindowArm | null {
  const seq = axis === 'run' ? ex.factLogSeq : ex.seq
  return seq === undefined ? null : { seq, hostOrder: hostOrderOf(ex.sentOrder, ex.doneOrder) }
}

/**
 * Is `ex` the first send itself, or was it surely sent after `send` completed (`host-window.ts` `precedes`)? The
 * run-wide fact log orders any pair; the proof timeline orders proof exchanges only. Anything else (an unplaced arm, a
 * concurrent or straddling pair) is never "after": fail closed, the response counts as pre-birth.
 */
function surelyAfterSend(
  ex: CustodyExchange,
  send: CustodyExchange,
  sameTimeline: boolean,
): boolean {
  if (sameTimeline && sameProofExchange(ex, send)) return true
  const [runSend, runEx] = [armOf(send, 'run'), armOf(ex, 'run')]
  if (runSend !== null && runEx !== null) return precedes(runSend, runEx)
  if (!sameTimeline) return false
  const [proofSend, proofEx] = [armOf(send, 'proof'), armOf(ex, 'proof')]
  return proofSend !== null && proofEx !== null && precedes(proofSend, proofEx)
}

/** Every proof exchange of a tenancy input once (role slots + transcript, copies folded), in no particular order. */
function proofExchanges(input: CustodyInput): readonly CustodyExchange[] {
  const slots = [
    input.victimSetupExchange,
    input.attackerBaselineExchange,
    input.beforeReadExchange,
    input.probeExchange,
    input.afterReadExchange,
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ]
  const out: CustodyExchange[] = []
  for (const x of slots) if (x !== undefined && !out.some(o => sameProofExchange(o, x))) out.push(x)
  return out
}

/**
 * Pre-birth non-existence of a host-drawn formatted baseline secret (`true` = veto). Engages only on a record whose
 * draw is a `formatted_mint` ({@link mintRecordDrawOf}). The first owner send is the earliest (completion-ordered)
 * exchange of the mint's owner persona whose request carries the secret; with none the secret was never born in this
 * proof (veto). Every proof response not surely completed after that send, and every run-wide `priorRunGrants`
 * response not fact-log ordered after it, must not carry the secret: a GET (or GET -> POST) that read it first launders
 * a target-held value as a mint. The first send's own response and every later one are exempt, so a 400 -> 201 retry
 * of the owner create still passes.
 */
export function formattedBaselinePreBirthVeto(
  input: CustodyInput,
  record: CustodyMintRecord,
): boolean {
  if (mintRecordDrawOf(record).kind !== 'formatted_mint') return false
  const spellings = secretSpellings(record.canary)
  const proof = proofExchanges(input)
  const sends = proof.filter(
    ex => ex.actorPersona === record.ownerPersona && requestSends(ex, spellings),
  )
  const firstSend = sends.find(s => sends.every(o => surelyAfterSend(o, s, true)))
  if (firstSend === undefined) return true
  const preBirth = (ex: CustodyExchange, sameTimeline: boolean): boolean =>
    !surelyAfterSend(ex, firstSend, sameTimeline) && responseMayCarry(ex, spellings)
  return (
    proof.some(ex => preBirth(ex, true)) || input.priorRunGrants.some(ex => preBirth(ex, false))
  )
}
