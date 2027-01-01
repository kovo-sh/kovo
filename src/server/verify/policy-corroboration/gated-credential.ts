/**
 * The one value an anonymous probe presented that the application checks: on one operation, path and state it refused the
 * same request without that value, refused it with another value in its place, and served it with this one.
 *
 * That is what accepting a valid credential looks like, so it proves no violation. It only lets a reviewer ask where the
 * value comes from: a literal the application ships with is known to everyone who can read its source
 * (`shipped-credential-literal.ts`). Pure over the sealed facts; any doubt is `null`:
 *   - the broker attests that the probe carried no vault secret, and the value is none the run holds for its personas (a
 *     declared public client key is one of those too);
 *   - each refusal differs from the probe in this one value alone, and a throttled or failed answer is no refusal;
 *   - a value the capsule shows only as a redaction mark equals nothing.
 */
import type { NamedSecret } from '../../redact.ts'
import { isRfcShapingHeader } from '../../core/http/credential-headers.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { stableCanonicalJson } from '../../kernel/support/json-leaves.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { isScrubPlaceholder, userPassHalvesOf } from '../replay/kis-fingerprint.ts'
import { isCredentialFree } from './anonymous-read-corroboration.ts'
import { comparableReadWith, headerValuesOf } from './fork-universe-scope.ts'
import { credentialSpellingsOf } from './shipped-credential-literal.ts'
import type { GatedCredential } from './verdict-facts-shared.ts'
import {
  decodedRequestOf,
  isAnonymousKisFact,
  objectArgsOf,
  outcomeExchangeOf,
  sameOperationFactsOf,
} from './wire-facts.ts'

/** The exchanges of a gated credential, for a case file to name: never the value. */
export interface GatedCredentialRefs {
  readonly probe: string
  /** The header or argument that carried it. */
  readonly carrier: string
  readonly withoutValue: string
  readonly withOtherValue: string
}

/** One gated credential: what a case file may name of it, and what the review's premise holds. */
export interface GatedCredentialReading {
  readonly refs: GatedCredentialRefs
  readonly credential: Exclude<GatedCredential, 'none'>
}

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
    const values = typeof raw === 'string' || typeof raw === 'number' ? [String(raw)] : []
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

/** Every spelling of what the probe's slot holds and the refused one does not: `Bearer`, or a user name, is in both. */
function tellingSpellingsOf(mine: Slot, refused: Slot): readonly string[] {
  const shared = new Set(refused.values)
  const telling = mine.values.filter(
    v => v.trim() !== '' && !shared.has(v) && !isScrubPlaceholder(v),
  )
  return [...new Set(telling.flatMap(credentialSpellingsOf))]
}

/** The credential the sealed probe was let in by, or `null`. `secrets`: every value the run holds for its personas. */
export function gatedCredentialOf(
  snapshot: KernelInputSnapshotV1,
  secrets: readonly NamedSecret[],
): GatedCredentialReading | null {
  const probe = snapshot.facts.find(f => f.exchangeId === snapshot.claims.probe)
  if (probe === undefined || !isAnonymousKisFact(snapshot, probe) || !isVaultFree(probe))
    return null
  if (!outcomeIsOk(foldStatus(probe.status))) return null
  const presented = slotsOf(probe)
  if (presented === null) return null
  const refusals = sameOperationFactsOf(snapshot, probe).flatMap(f => {
    const isTwin =
      f.path === probe.path &&
      isAnonymousKisFact(snapshot, f) &&
      comparableReadWith(probe, f) &&
      isAuthRefused(f)
    const slots = isTwin ? slotsOf(f) : null
    return slots === null ? [] : [{ f, slots }]
  })
  for (const other of refusals) {
    const key = onlyChangedSlotOf(presented, other.slots)
    if (key === null || !isVaultFree(other.f)) continue
    const bare = refusals.find(
      r => isCredentialFree(snapshot, r.f) && leavesOutOnly(presented, r.slots, key),
    )
    const slot = presented.get(key)!
    const [first, ...rest] = tellingSpellingsOf(slot, other.slots.get(key)!)
    if (bare === undefined || first === undefined) continue
    const spellings = [first, ...rest] as const
    const held = new Set(secrets.flatMap(s => credentialSpellingsOf(s.value)))
    if (spellings.some(v => held.has(v))) return null
    return {
      refs: {
        ...{ probe: probe.exchangeId, carrier: slot.carrier },
        ...{ withoutValue: bare.f.exchangeId, withOtherValue: other.f.exchangeId },
      },
      credential: { spellings },
    }
  }
  return null
}
