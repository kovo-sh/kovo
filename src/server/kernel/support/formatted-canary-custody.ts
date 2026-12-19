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
 * so a `victim_baseline_id` record attests a host draw by grammar only in the reserved-domain `email` / `httpsUrl`
 * layouts, and in a slug / UUID layout only through the record's explicit host `draw` ({@link mintRecordDrawOf}).
 *
 * Pre-birth custody ({@link formattedPreBirthVeto}): a host-drawn formatted secret is fresh, so no response may carry it
 * before its owner first sends it; one that does was laundered (read off the target, then claimed as a mint). This leaf
 * reads no exchange: the oracle hands it sealed readings (EvidenceView host order and request bodies, custody matchers).
 */
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import { normStr } from './tenant-identity.ts'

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

/** The mint-record fields custody reads (`HostCanaryMintRecord`; structural, so this leaf imports no tenancy type). */
interface CustodyMintRecord {
  readonly canary: string
  readonly purpose: HostCanaryPurpose
  readonly ownerPersona: string
  readonly ownerTenant: string
  readonly draw?: HostCanaryDraw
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
 * the value carries the seed grammar, else a `formatted_mint` only when the record's host `draw` names exactly the
 * format the value lays out (grammar alone never attests a seed). A `victim_baseline_id` is a formatted host draw in a layout no target issues on
 * its own (the reserved-domain `email` / `httpsUrl`), or in a slug / UUID layout only when the record's host `draw`
 * names exactly that format (a slug / UUID may be target-issued, so grammar alone never attests it). A `grant_seed` is
 * operator-written: `unattested`. A record `draw` the value does not satisfy attests nothing (never over-claimed).
 */
/** The record's explicit host `draw` is a `formatted_mint` of exactly `format`. */
const drawNames = (record: Pick<CustodyMintRecord, 'draw'>, format: HostCanaryFormat): boolean =>
  record.draw?.kind === 'formatted_mint' && record.draw.format === format

export function mintRecordDrawOf(
  record: Pick<CustodyMintRecord, 'canary' | 'purpose' | 'draw'>,
): MintRecordDraw {
  switch (record.purpose) {
    case 'victim_seed':
    case 'attacker_mutation': {
      if (isPrefixedSeedCanary(record.canary)) return { kind: 'prefixed_seed' }
      const format = formattedCanaryFormatOf(record.canary)
      return format !== null && drawNames(record, format)
        ? { kind: 'formatted_mint', format }
        : { kind: 'unattested' }
    }
    case 'victim_baseline_id': {
      const format = formattedCanaryFormatOf(record.canary)
      if (format === null) return { kind: 'unattested' }
      return drawNames(record, format) || format === 'email' || format === 'httpsUrl'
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

/**
 * Is `canary` a 128-bit seed secret? The prefix-only `kovo_tc_` / `kovo_canary_` grammar
 * ({@link isHighEntropyTenancyCanary}), or the value of a seed-purpose `record` (`victim_seed` / `attacker_mutation`)
 * whose host-attested formatted draw ({@link mintRecordDrawOf}) carries at least the 128-bit bar
 * ({@link formattedDrawRandomBits}: a v4 UUID's 122 never does) and whose hex draw clears the same distinct-symbol /
 * aperiodic floor as a prefixed seed. Unattested, low-entropy, periodic and grammar-only values stay refused.
 */
export function admitsSeedCanary(
  canary: string | undefined,
  record: Pick<CustodyMintRecord, 'canary' | 'purpose' | 'draw'> | undefined,
): boolean {
  if (isHighEntropyTenancyCanary(canary)) return true
  if (record === undefined || record.canary !== canary) return false
  const draw = mintRecordDrawOf(record)
  return (
    draw.kind === 'formatted_mint' &&
    formattedDrawRandomBits(draw.format) >= FORMATTED_CANARY_ENTROPY_BAR_BITS &&
    isHighEntropyTenancyCanary(`${SEED_PREFIXES[0]}${mintHexBodyOf(record.canary, draw.format)}`)
  )
}

/** The hex draw a formatted value lays out in `format` (the caller already matched the grammar). */
function mintHexBodyOf(value: string, format: HostCanaryFormat): string {
  switch (format) {
    case 'slug':
      return value
    case 'email':
      return value.slice(0, -EMAIL_TAIL.length)
    case 'httpsUrl':
      return value.slice(URL_HEAD.length, -URL_TAIL.length)
    case 'uuid':
      return value.replaceAll('-', '')
    default:
      return unreachable(format, 'HostCanaryFormat')
  }
}

/** The tenancy input slots mint custody reads (`TenancyCanaryInput`; structural, so this leaf imports no tenancy type). */
interface CustodyInput<X> {
  readonly victimCanary: string
  readonly mutationCanary?: string
  readonly hostMintLedger: readonly CustodyMintRecord[]
  readonly victimSetupExchange?: X
  readonly attackerBaselineExchange?: X
  readonly beforeReadExchange?: X
  readonly probeExchange: X
  readonly afterReadExchange?: X
  readonly controlExchanges?: readonly X[]
  readonly anonExchanges?: readonly X[]
  readonly transcript?: readonly X[]
  readonly priorRunGrants?: readonly X[]
}

/**
 * Write mode: the attacker's `mutationCanary` must be a distinct 128-bit attacker-tenant `attacker_mutation` mint
 * ({@link admitsSeedCanary}) whose formatted draw passes pre-birth custody (`preBirth`); `[code, reason]` on reject.
 */
export function mutationCanaryReject<X, I extends CustodyInput<X>>(
  input: I,
  attackerTenant: string,
  preBirth: (input: I, record: CustodyMintRecord) => boolean,
): readonly [string, string] | null {
  const mc = input.mutationCanary
  const minted = input.hostMintLedger.find(
    m =>
      m.canary === mc &&
      m.purpose === 'attacker_mutation' &&
      normStr(m.ownerTenant) === attackerTenant,
  )
  if (!admitsSeedCanary(mc, minted))
    return ['mutation_canary_missing_or_weak', '128-bit mutationCanary required']
  if (mc === input.victimCanary)
    return ['mutation_canary_not_distinct', 'mutationCanary matches victimCanary']
  if (!minted) return ['unminted_mutation_canary', 'mutationCanary unminted']
  return preBirth(input, minted)
    ? ['formatted_canary_pre_birth', 'formatted mutationCanary seen before its first send']
    : null
}

/** An exchange as pre-birth custody places it: only its attributed actor persona is read here. */
interface PreBirthExchange {
  readonly actorPersona: string | null
}

/**
 * The sealed readings pre-birth custody judges, supplied by the oracle from one sealed EvidenceView of the proof (this
 * leaf reads no exchange custody field). Polarity: `requestPlanes` is credit-side (an exact reading only: a missed
 * spelling moves the first send later, so more responses fall before it); `mayServe` and `responseHeaderValues` are
 * veto-side.
 */
export interface PreBirthReadings<X> {
  /** `x`'s sealed request planes (target and whole request body text); `null` = unobservable (never a send). */
  readonly requestPlanes: (x: X) => readonly string[] | null
  /** `x`'s response body may hold the secret (any decode depth; an unsealable body may). */
  readonly mayServe: (x: X) => boolean
  /** `x`'s response header values. */
  readonly responseHeaderValues: (x: X) => readonly string[]
  /** Sealed host order: `a` completed before `b` was sent (concurrent, unplaced or unsealed: never). */
  readonly surelyBefore: (a: X, b: X) => boolean
}

/** Every wire spelling of a formatted secret a header may carry: raw, percent-encoded, JSON-escaped. */
const headerSpellings = (secret: string): readonly string[] => {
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

/**
 * Pre-birth non-existence of a host-drawn formatted secret (`true` = veto). Engages only on a record whose draw is a
 * `formatted_mint` ({@link mintRecordDrawOf}); `seal` runs only then, over every proof exchange once (role slots and
 * transcript, copies folded by `key`). The first owner send is the owner-persona proof exchange whose request exactly
 * carries the secret (raw or percent-encoded) and that sealed host order places before every other such send; with
 * none (no send, or concurrent sends) the secret was never born in this proof (veto). Every proof response not surely
 * sent after that send completed, and every run-wide `priorRunGrants` response (another timeline: never ordered after
 * it), must not carry the secret. The first send's own response and every later one are exempt, so a 400 -> 201 retry
 * of the owner create still passes; a GET (or GET -> POST) that read the secret first vetoes.
 */
export function formattedPreBirthVeto<X extends PreBirthExchange>(
  input: CustodyInput<X>,
  record: CustodyMintRecord,
  key: (x: X) => string,
  seal: (proof: readonly X[]) => PreBirthReadings<X>,
): boolean {
  if (mintRecordDrawOf(record).kind !== 'formatted_mint') return false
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
  const proof = [...new Map(slots.flatMap(x => (x ? [[key(x), x] as const] : []))).values()]
  const r = seal(proof)
  const owner = normStr(record.ownerPersona)
  const sent = [record.canary, encodeURIComponent(record.canary)]
  const sends = proof.filter(
    x =>
      normStr(x.actorPersona) === owner &&
      (r.requestPlanes(x) ?? []).some(p => sent.some(s => p.includes(s))),
  )
  const birth = sends.find(s => sends.every(o => o === s || r.surelyBefore(s, o)))
  if (birth === undefined) return true
  const spellings = headerSpellings(record.canary)
  const carries = (x: X): boolean =>
    r.mayServe(x) ||
    r.responseHeaderValues(x).some(h => spellings.some(s => h.toLowerCase().includes(s)))
  return (
    (input.priorRunGrants ?? []).some(carries) ||
    proof.some(x => x !== birth && !r.surelyBefore(birth, x) && carries(x))
  )
}
