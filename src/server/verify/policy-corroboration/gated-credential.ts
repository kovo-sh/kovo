/**
 * What an anonymous probe presented that the application took as a credential.
 *
 * {@link gatedCredentialOf}: the one value the application checks. In one state it refused the same request without that
 * value, refused it with another value in its place, and served it with this one. The value may stand in a header, an
 * argument or a path segment.
 *
 * That is what accepting a valid credential looks like, so it proves no violation. It only lets a reviewer ask where the
 * value comes from: a literal the application ships with is known to everyone who can read its source
 * (`shipped-credential-literal.ts`). Pure over the sealed facts; any doubt is `none`, and a value the run holds for its
 * personas (a declared public client key is one of those too) is `excluded_persona_secret`:
 *   - the broker attests that the probe carried no vault secret;
 *   - each refusal differs from the probe in this one value alone, and a throttled or failed answer is no refusal;
 *   - a value the capsule shows only as a redaction mark equals nothing, and an anti-forgery token is no credential;
 *   - a path segment may name a record instead: a number never counts, nor does one whose replacement anybody was served.
 *
 * {@link presentedCredentialCrossingOf}: whether the lead selector may take the probe for a crossing because of it.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  classifyAntiForgeryFormField,
  isRfcShapingHeader,
} from '../../core/http/credential-headers.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import { percentDecode } from '../../kernel/support/tenancy-grant-scope-helpers.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isScrubPlaceholder, userPassHalvesOf } from '../replay/kis-fingerprint.ts'
import { isCredentialFree } from './anonymous-read-corroboration.ts'
import { swappedValueOf } from './decoy-selector-control.ts'
import { comparableReadWith, headerValuesOf } from './fork-universe-scope.ts'
import { isKnownCredential } from './issued-session.ts'
import { credentialSpellingsOf } from './shipped-credential-literal.ts'
import type { LiveEffectWitness } from './thin-wire-effect.ts'
import type { GatedCredential } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  mintedValuesOf,
  namesProbedObject,
  objectArgsOf,
  outcomeExchangeOf,
  sameOperationFactsOf,
} from './wire-facts.ts'

/** The exchanges of a gated credential, for a case file to name: never the value. */
export interface GatedCredentialRefs {
  readonly probe: string
  /** The header, argument or path segment that carried it. */
  readonly carrier: string
  readonly withoutValue: string
  readonly withOtherValue: string
}

/** One gated credential: what a case file may name of it, and what the review's premise holds. */
export interface GatedCredentialReading {
  readonly refs: GatedCredentialRefs
  readonly credential: Exclude<GatedCredential, 'none'>
}

/** What the sealed probe shows of a gated credential. */
export type GatedCredentialOutcome =
  | { readonly kind: 'found'; readonly reading: GatedCredentialReading }
  /** A value let the probe in, but the run holds it for a persona: whoever presents it was given it. */
  | { readonly kind: 'excluded_persona_secret' }
  | { readonly kind: 'none' }

/** One thing a request presents: the text two requests are compared by, and the values it may hold a credential as. */
interface Slot {
  readonly carrier: string
  readonly text: string
  readonly values: readonly string[]
}

/** What `f` presents beside its path, by slot; `null`: its arguments, or a repeated query name, cannot be read whole. */
function slotsOf(f: KisFact): ReadonlyMap<string, Slot> | null {
  const args = objectArgsOf(f, decodedRequestOf(f))
  if (args === null || f.queryPairs !== undefined) return null
  const slots = new Map<string, Slot>()
  for (const [name, raw] of Object.entries(f.requestHeaders ?? {})) {
    const carrier = name.trim().toLowerCase()
    if (isTransportHeaderKey(carrier) || isRfcShapingHeader(carrier)) continue
    const text = String(raw)
    const values = headerValuesOf(text).flatMap(v => [v, ...userPassHalvesOf(v)])
    slots.set(`header ${carrier}`, { carrier: `header ${carrier}`, text, values })
  }
  for (const [name, raw] of Object.entries(args)) {
    const text = stableCanonicalJson(raw)
    if (text === null) return null
    const isScalar = typeof raw === 'string' || typeof raw === 'number'
    const isCredential = isScalar && classifyAntiForgeryFormField(name, String(raw)) !== 'canonical'
    const values = isCredential ? [String(raw)] : []
    slots.set(`argument ${name}`, { carrier: `argument ${name}`, text, values })
  }
  return slots
}

/** The one slot of `probe` that `other` fills with something else; `null`: none, several, or other slots. */
function onlyChangedSlotOf(
  probe: ReadonlyMap<string, Slot>,
  other: ReadonlyMap<string, Slot>,
): string | null {
  if (probe.size !== other.size || ![...probe.keys()].every(key => other.has(key))) return null
  const changed = [...probe].filter(([key, { text }]) => other.get(key)!.text !== text)
  const [key] = changed.map(([name]) => name)
  return changed.length === 1 && key !== undefined && other.get(key)!.text.trim() !== ''
    ? key
    : null
}

/** `other` is the probe's request without `key`, and nothing else. */
const leavesOutOnly = (
  probe: ReadonlyMap<string, Slot>,
  other: ReadonlyMap<string, Slot>,
  key: string,
): boolean =>
  !other.has(key) &&
  other.size === probe.size - 1 &&
  [...other].every(([name, { text }]) => probe.get(name)?.text === text)

const isVaultFree = ({ wireAuthCustody: wire }: KisFact): boolean =>
  wire?.kind === 'projected' && wire.custody.vaultSecretAbsent === true

/** Refused by its status: an error a `200` only words in its body may come from behind the guard. */
const isAuthRefused = (f: KisFact): boolean =>
  authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'

/** `values` in every spelling a capsule may show them in, without the blank and the redacted ones. */
const spellingsOf = (values: readonly string[]): readonly string[] => [
  ...new Set(
    values.filter(v => v.trim() !== '' && !isScrubPlaceholder(v)).flatMap(credentialSpellingsOf),
  ),
]

/** One value of the probe, and the two refused requests that leave it out and put another one in its place. */
interface GatedValue {
  readonly carrier: string
  readonly spellings: readonly string[]
  readonly bare: KisFact
  readonly other: KisFact
}

/** The values the probe presented in a header or an argument. */
function gatedSlotValuesOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly GatedValue[] {
  const presented = slotsOf(probe)
  if (presented === null) return []
  const refusals = sameOperationFactsOf(snapshot, probe).flatMap(f => {
    const isTwin =
      f.path === probe.path &&
      isAnonymousKisFact(snapshot, f) &&
      comparableReadWith(probe, f) &&
      isAuthRefused(f)
    const slots = isTwin ? slotsOf(f) : null
    return slots === null ? [] : [{ f, slots }]
  })
  return refusals.flatMap(({ f: other, slots }) => {
    const key = onlyChangedSlotOf(presented, slots)
    if (key === null || !isVaultFree(other)) return []
    const bare = refusals.find(
      r => isCredentialFree(snapshot, r.f) && leavesOutOnly(presented, r.slots, key),
    )
    if (bare === undefined) return []
    const { carrier, values } = presented.get(key)!
    // `Bearer`, or a user name, stands in the refused request too.
    const shared = new Set(slots.get(key)!.values)
    const spellings = spellingsOf(values.filter(v => !shared.has(v)))
    return [{ carrier, spellings, bare: bare.f, other }]
  })
}

/** The same headers and arguments, whatever the path. */
function presentsSameSlots(probe: KisFact, other: KisFact): boolean {
  const [mine, theirs] = [slotsOf(probe), slotsOf(other)]
  return (
    mine !== null &&
    theirs !== null &&
    mine.size === theirs.size &&
    [...mine].every(([key, { text }]) => theirs.get(key)?.text === text)
  )
}

/**
 * The values the probe presented as a whole path segment. Another value there is another path, so both refusals are looked
 * for on the paths the probe's own one spells with the segment swapped and with it left out (`/in/<key>`: `/in` or `/in/`).
 */
function gatedPathValuesOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly GatedValue[] {
  const refusals = snapshot.facts.filter(
    f =>
      f.path !== probe.path &&
      f.origin === probe.origin &&
      f.method === probe.method &&
      isCredentialFree(snapshot, f) &&
      isVaultFree(f) &&
      comparableReadWith(probe, f) &&
      isAuthRefused(f),
  )
  const isServedToAnybody = ({ path, origin, method }: KisFact): boolean =>
    snapshot.facts.some(
      f =>
        f.path === path &&
        f.origin === origin &&
        f.method === method &&
        outcomeIsOk(foldStatus(f.status)),
    )
  const segments = probe.path.split('/')
  return segments.flatMap((segment, i) => {
    if (segment === '' || isNumericSegment(segment)) return []
    const value = percentDecode(segment)
    const [before, after] = [segments.slice(0, i), segments.slice(i + 1)]
    const without = new Set(
      [
        [...before, ...after],
        [...before, '', ...after],
      ].map(s => s.join('/')),
    )
    const bare = refusals.find(f => without.has(f.path) && presentsSameSlots(probe, f))
    const other = refusals.find(
      f => swappedValueOf(probe, f, value) !== null && !isServedToAnybody(f),
    )
    return bare === undefined || other === undefined
      ? []
      : [{ carrier: `path segment ${i}`, spellings: spellingsOf([value]), bare, other }]
  })
}

/** The credential the sealed probe was let in by. `secrets`: every value the run holds for its personas. */
export function gatedCredentialOf(
  snapshot: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
): GatedCredentialOutcome {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || !isAnonymousKisFact(snapshot, probe) || !isVaultFree(probe))
    return { kind: 'none' }
  if (!outcomeIsOk(foldStatus(probe.status))) return { kind: 'none' }
  const gated = [...gatedSlotValuesOf(snapshot, probe), ...gatedPathValuesOf(snapshot, probe)]
  for (const { carrier, spellings: all, bare, other } of gated) {
    const [first, ...rest] = all
    if (first === undefined) continue
    const spellings = [first, ...rest] as const
    const held = new Set(secrets.flatMap(s => credentialSpellingsOf(s.value)))
    if (spellings.some(v => held.has(v))) return { kind: 'excluded_persona_secret' }
    const refs = {
      ...{ probe: probe.exchangeId, carrier },
      ...{ withoutValue: bare.exchangeId, withOtherValue: other.exchangeId },
    }
    return { kind: 'found', reading: { refs, credential: { spellings } } }
  }
  return { kind: 'none' }
}

/** The host minted the value, or an answer of the capsule showed it: whoever presents it was given it. */
function wasHandedOut(
  snapshot: KernelInputSnapshotV1,
  { refs, credential: { spellings } }: GatedCredentialReading,
): boolean {
  const minted = new Set(mintedValuesOf(snapshot).flatMap(credentialSpellingsOf))
  return (
    spellings.some(v => minted.has(v)) ||
    snapshot.facts.some(f => {
      if (f.exchangeId === refs.probe) return false
      const headers = Object.values(f.responseHeaders ?? {}).map(String)
      const answer = [f.responseBody ?? '', ...headers].join('\n')
      return spellings.some(v => answer.includes(v))
    })
  )
}

/** The gated credential nobody was given: neither a persona of the run nor anybody the capsule shows; `null`: none. */
function unissuedReadingOf(
  snapshot: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
): GatedCredentialReading | null {
  const outcome = gatedCredentialOf(snapshot, secrets)
  switch (outcome.kind) {
    case 'found':
      return wasHandedOut(snapshot, outcome.reading) ? null : outcome.reading
    case 'excluded_persona_secret':
    case 'none':
      return null
    default:
      return assertNever(outcome, 'GatedCredentialOutcome')
  }
}

/**
 * The value that alone let an anonymous probe in, and that nobody was handed; `none`: no such value did, or the effect itself
 * shows that an issued credential crossed a boundary. Whether the source ships it decides the finding
 * (`shipped-credential-literal.ts`).
 */
export function unissuedGatedCredentialOf(
  snapshot: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
  { kind }: Pick<LiveEffectWitness, 'kind'>,
): GatedCredential {
  if (kind === 'credential_takeover' || kind === 'minted_credential_reach') return 'none'
  return unissuedReadingOf(snapshot, secrets)?.credential ?? 'none'
}

/** The credentials the script itself put on `f`; none when a vault secret or a signed-in jar's cookie rode with them. */
function callerCredentialsOf(f: KisFact): readonly string[] {
  const { armIdentity: arm } = f
  if (arm?.kind !== 'attested' || arm.principal.kind !== 'caller_principal') return []
  if (!isVaultFree(f)) return []
  if (arm.atoms.some(a => a.source.kind === 'jar_entry' && !a.source.guest)) return []
  return arm.atoms.flatMap(a => (a.source.kind === 'caller_supplied' ? [a.valueHmac] : []))
}

/**
 * Why the anonymous `probe` is no plain anonymous serve: it was let in by a value nobody handed out (`gated_credential`),
 * or it carried only credentials no recorded account holds, and one of `refusals` (anonymous requests on its operation) was
 * turned away on the same object and state (`forged_credential`). `null`: neither.
 */
export function presentedCredentialCrossingOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  refusals: readonly KisFact[],
  secrets: readonly NamedSecret[],
): 'gated_credential' | 'forged_credential' | null {
  if (unissuedReadingOf(snapshot, secrets)?.refs.probe === probe.exchangeId)
    return 'gated_credential'
  const presented = callerCredentialsOf(probe)
  const isForged =
    presented.length > 0 &&
    !presented.some(value => isKnownCredential(snapshot, value)) &&
    refusals.some(f => comparableReadWith(probe, f) && namesProbedObject(snapshot, f, probe))
  return isForged ? 'forged_credential' : null
}
