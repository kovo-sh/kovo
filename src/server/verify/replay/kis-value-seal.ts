/**
 * The ONE seal every recorded plane of a capsule is sanitized against (headers, JSON, forms, multipart, queries, URL
 * paths). A first walk ({@link collectingSeal}) reads the credentials out of the slots that name them; the second walk
 * runs under {@link capsuleValueSealOf}, which writes the same fingerprint wherever one of those values is spelled.
 *
 * A credential that is also the handle of an object (`share_token`, then `PATCH /shares/<token>`) is a whole path segment
 * of a recorded request. Such a value is sealed as a whole URL component on every plane, whatever it looks like, so the
 * issuance and the request that presents it stay bound on replay. A plain word the capsule's own operation spells is a
 * route word, never a handle, unless the probe's declared route takes it as a parameter. A token-shaped one is sealed even then: an operation the host could not template spells the
 * concrete token, and sealing its slot alone would hide from the kernel that the server handed it to the prober. Pure, idempotent, zero I/O.
 */
import {
  parseSourceOperationKey,
  operationPartsOf,
  splitLeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { JWT_RE, KNOWN_CREDENTIAL_TOKEN_RE } from '../../../secret-redaction.ts'
import { decodeComponentOrNull } from '../../kernel/wire-leaves.ts'
import { spelledCandidatesOf } from './kis-credential-index.ts'
import {
  credentialSlotSeal,
  type CredentialSlotSeal,
  sealableCredentials,
  sealTravellingCredentials,
  travellingCredentials,
} from './kis-credential-slot-seal.ts'
import { userPassHalvesOf } from './kis-fingerprint.ts'
import { labelledTokensOf } from './kis-scrubbed-tokens.ts'
import { isTrivialText, type KisTextWork } from './kis-text-work.ts'
import {
  type BinarySecretScanResult,
  isShieldableMint,
  redactKeepingCanaries,
  scanKisBytes,
  type ShieldedLabels,
} from './kis-wire-fidelity.ts'

declare const SEALED_CREDENTIAL_TEXT: unique symbol
/** Text whose named credential values are sealed. Only such text may reach the free-text scrub, which erases equality. */
export type SealedCredentialText = string & { readonly [SEALED_CREDENTIAL_TEXT]: true }
/** The one mint of the brand: called where a plane's named fields were just sealed. */
export const sealedCredentialText = (text: string): SealedCredentialText =>
  text as SealedCredentialText

/** How one whole recorded source is read. */
export type KisSourceGrain =
  /** A body that is no form, under its declared content type. */
  | { readonly kind: 'body'; readonly declared: string }
  /** A decoded value (`requestJson`, `responseJson`), every string leaf of it. */
  | { readonly kind: 'value' }
  /** A plane of `name=value` pairs, whose reading asks `redact()` what it would cut: a canary in it can change that. */
  | { readonly kind: 'form' }
  | { readonly kind: 'url' }

/** What every recorded value of one capsule is sanitized against. */
export interface CapsuleValueSeal {
  /** Whether this walk's output is kept; the first walk only reads. */
  readonly isKept: boolean
  /**
   * `work` over one whole recorded source, under this seal. The first walk keeps no output, so there it reads each
   * source once per run: `work` must be a function of `grain`, `source` and the seal it is handed.
   */
  readonly rewrite: <T extends string | object>(
    grain: KisSourceGrain,
    source: T,
    work: (seal: CapsuleValueSeal) => T,
  ) => T
  /** Host-minted values kept verbatim (`capsuleShieldedCanariesOf`). */
  readonly canaries: readonly string[]
  /** The capsule-independent work, which may be shared between capsules. */
  readonly texts: KisTextWork
  /** A credential-slot value -> its fingerprint, host canaries embedded in it verbatim. */
  readonly sealSlot: CredentialSlotSeal
  /** Text with each credential of the capsule it spells replaced by that credential's fingerprint. */
  readonly sealText: (text: string) => SealedCredentialText
  /** Canary-shielded `redact()` (already sealed values survive it). */
  readonly redact: (
    text: SealedCredentialText,
    keep?: readonly string[],
    labels?: ShieldedLabels,
  ) => string
  /** What a secret scan of recorded bytes finds: only `clean` ones persist. */
  readonly scanBytes: (bytes: Uint8Array) => BinarySecretScanResult
  /** Whether a header value is a credential: one by its own name (`isNamed`), or by its name on another exchange. */
  readonly isCredentialLine: (value: string, isNamed: boolean) => boolean
}

/** The credentials the first walk read. */
export interface CollectedCredentials {
  readonly slotValues: Set<string>
  /** Whole header values (scheme included) that are a credential on some exchange. */
  readonly headerLines: Set<string>
}

/** The tokens `text` spells in a shape `redact()` scrubs. */
const tokensOf = (text: string): readonly string[] => [
  // @syntactic-regex: redaction `JWT_RE` — a shape `redact()` scrubs
  ...(text.includes('eyJ') ? [...text.matchAll(JWT_RE)].map(([token]) => token) : []),
  // @syntactic-regex: redaction `KNOWN_CREDENTIAL_TOKEN_RE` — a shape `redact()` scrubs
  ...[...text.matchAll(KNOWN_CREDENTIAL_TOKEN_RE)].map(([token]) => token),
  ...labelledTokensOf(text),
]
/** A key relayed as half of a user-pass credential is a credential wherever else it is spelled. */
const slotValuesOf = (value: string): readonly string[] => [value, ...userPassHalvesOf(value)]

/** Whether a canary `source` spells can change what a reading of it as `grain` finds. */
function canaryDecides(
  grain: KisSourceGrain,
  source: string | object,
  canaries: readonly string[],
): boolean {
  switch (grain.kind) {
    case 'form':
    case 'url':
      return (
        typeof source !== 'string' || canaries.some(c => isShieldableMint(c) && source.includes(c))
      )
    case 'body':
    case 'value':
      return false
    default:
      return assertNever(grain, 'KisSourceGrain')
  }
}
const grainKeyOf = (grain: KisSourceGrain): string =>
  grain.kind === 'body' ? `body ${grain.declared}` : grain.kind

/**
 * The first walk's seal: records every credential, changes nothing. A whole source is read once per run (`texts`), from
 * scratch and under no canary; one whose reading a canary of this capsule decides is read again for this capsule.
 */
export function collectingSeal(
  canaries: readonly string[],
  out: CollectedCredentials,
  isMasked: (value: string) => boolean,
  texts: KisTextWork,
): CapsuleValueSeal {
  const add = (values: readonly string[]): void => {
    for (const value of values) out.slotValues.add(value)
  }
  const once = (grain: string, text: string, read: (text: string) => readonly string[]): void =>
    add(isTrivialText(text) ? read(text) : texts.credentials(grain, text, () => read(text)))
  return {
    ...readingSeal(canaries, add, texts),
    rewrite: (grain, source, work) => {
      if (canaryDecides(grain, source, canaries)) work(readingSeal(canaries, add, texts))
      else
        add(
          texts.credentials(grainKeyOf(grain), source, () => {
            const found = new Set<string>()
            work(readingSeal([], values => values.forEach(v => found.add(v)), texts))
            return [...found]
          }),
        )
      return source
    },
    sealSlot: v => (once('slot', v, slotValuesOf), v),
    sealText: v => (once('tokens', v, tokensOf), sealedCredentialText(v)),
    isCredentialLine: (value, isNamed) => {
      if (isNamed && !out.headerLines.has(value) && !isMasked(value)) out.headerLines.add(value)
      return isNamed
    },
  }
}

/** The seal one source is read under: hands `add` every credential, changes nothing, remembers no part of the source. */
function readingSeal(
  canaries: readonly string[],
  add: (values: readonly string[]) => void,
  texts: KisTextWork,
): CapsuleValueSeal {
  const seal: CapsuleValueSeal = {
    isKept: false,
    rewrite: (_grain, _source, work) => work(seal),
    canaries,
    texts,
    // A binary body is no credential slot: this walk reads nothing in it.
    scanBytes: () => ({ kind: 'clean' }),
    sealSlot: v => (add(slotValuesOf(v)), v),
    sealText: v => (add(tokensOf(v)), sealedCredentialText(v)),
    redact: v => v,
    isCredentialLine: (_value, isNamed) => isNamed,
  }
  return seal
}

/** The path of a recorded request target, without its query and fragment. */
const pathOf = (target: string): string => target.split('#', 1)[0]!.split('?', 1)[0]!

/** Every decoded path segment of the recorded request targets. */
export const decodedPathSegmentsOf = (targets: Iterable<string>): ReadonlySet<string> =>
  new Set([...targets].flatMap(t => pathOf(t).split('/')).map(s => decodeComponentOrNull(s) ?? s))

/** The segments an operation template spells literally (`PATCH /shares/{id}` -> `shares`); none without a template. */
function routeLiteralsOf(opId: string | null): readonly string[] {
  const { method, path } = splitLeadOperationKey(opId ?? '')
  const key = parseSourceOperationKey(`${method || 'GET'} ${path}`)
  if (key === null) return []
  return operationPartsOf(key)
    .template.split('/')
    .filter(s => s !== '' && !s.startsWith(':'))
}

/** `text` with every whole URL component (between `/ ? & = #`) that is one of `handles` replaced by its seal. */
function sealHandles(text: string, handles: ReadonlySet<string>, seal: CredentialSlotSeal): string {
  if (handles.size === 0) return text
  // @syntactic-regex: rfc RFC 3986 §3.3 / §3.4 component delimiters
  const components = text.split(/([/?&=#])/)
  return components
    .map(c => {
      const decoded = decodeComponentOrNull(c) ?? c
      return handles.has(decoded) ? seal(decoded) : c
    })
    .join('')
}

/** The second walk's seal of one capsule. */
export function capsuleValueSealOf(capsule: {
  readonly canaries: readonly string[]
  readonly collected: CollectedCredentials
  /** Values a host record beside the wire planes keeps as they are. */
  readonly verbatim: ReadonlySet<string>
  /** {@link decodedPathSegmentsOf} the capsule's recorded requests. */
  readonly pathSegments: ReadonlySet<string>
  /** What the probe sent in the parameters of its declared route: never a route word, though the operation spells it. */
  readonly parameters: ReadonlySet<string>
  readonly opId: string | null
  readonly texts: KisTextWork
}): CapsuleValueSeal {
  const { canaries, collected, pathSegments, opId, texts } = capsule
  const { slotValues, headerLines } = collected
  const sealable = sealableCredentials(slotValues, canaries, capsule.verbatim)
  const sealableIn = spelledCandidatesOf(sealable)
  const travelling = travellingCredentials(sealable)
  const travellingIn = spelledCandidatesOf(travelling)
  const routeWords = new Set(routeLiteralsOf(opId))
  const isHandle = (v: string): boolean =>
    pathSegments.has(v) && (!routeWords.has(v) || capsule.parameters.has(v))
  const handles = new Set(sealable.filter(isHandle))
  const sealValue = credentialSlotSeal(canaries, slotValues)
  // One principal's credential rides most exchanges of a run: this capsule seals each value once.
  const sealedSlots = new Map<string, string>()
  const sealSlot: CredentialSlotSeal = value => {
    const known = sealedSlots.get(value)
    if (known !== undefined) return known
    const sealed = sealValue(value)
    sealedSlots.set(value, sealed)
    return sealed
  }
  const seal: CapsuleValueSeal = {
    isKept: true,
    rewrite: (_grain, _source, work) => work(seal),
    canaries,
    texts,
    scanBytes: bytes => scanKisBytes(bytes, canaries, texts),
    sealSlot,
    sealText: v => {
      // Unescaped text that spells no sealable value holds no handle and no travelling credential.
      if (!v.includes('%') && sealableIn(v).length === 0) return sealedCredentialText(v)
      const handled = sealHandles(v, handles, sealSlot)
      return sealedCredentialText(
        sealTravellingCredentials(handled, travelling, travellingIn, canaries, sealSlot),
      )
    },
    redact: (v, keep = [], labels = 'kept') =>
      redactKeepingCanaries(v, [...keep, ...canaries], [], texts, labels),
    isCredentialLine: (value, isNamed) => isNamed || headerLines.has(value),
  }
  return seal
}
