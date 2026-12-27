/**
 * LKD W0d: the `cryptographic_scope_replay` causal adapter (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-regex, zero-wordlist). A signed value the app issued to the actor for one resource is accepted on a resource of
 * another tenant. Same contract as `./non-authz-causal-adapter.ts`: every gate here only vetoes, and the only confirm is
 * the `evaluateCausalProof` discharge of a `cross_tenant` spec (`settlePersonaBounded`) on the same sealed projection.
 *
 * The signed value is found by its bytes, never by a carrier name (`X-Acme-Sig` reads like `X-Signature`):
 *  - `tampered` and `replay` are one request that differs at exactly ONE carrier position (path segment, query
 *    parameter, header, cookie, body field), and the server refuses `tampered`: the value there is verified;
 *  - `issuance`'s response serves exactly that value (alone, or as a part of a served URL) and its request never sent it;
 *  - `sourceUse` presents the same value and is served. The positions where it differs from `replay` name the target, and
 *    `issuance` names none of those target values: a value minted FOR the target is no replay.
 * All four are the actor persona's own exchanges (`PersonaCustody` on broker custody): a link the victim shared is a grant.
 *
 * The caller that seals the round's ledger owes a confirmed result the run-wide grant provenance veto
 * (`./disclosure-grant-provenance.ts`), exactly as `sensitive_disclosure` does.
 */
import { all, need } from '../../primitives/obligation-core.ts'
import type { CodesOf } from '../../primitives/obligation-types.ts'
import { sealFactCustodyView } from '../../evidence-view/custody-view.ts'
import { personaTenancyContrast, type PersonaCustody } from '../../ir/persona-privilege.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { sealedResponseJsonReadings } from '../../support/principal-planes.ts'
import { boundedContains } from '../../support/bounded-contains.ts'
import { sealFactTranscript } from '../../support/shared-authz-bedrock.ts'
import { exchangeMentions, sealedRequestBody } from '../../support/tenancy-wire-primitives.ts'
import {
  foldSealedOutcome,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import { probeCredentialCustodyOf } from '../credential-custody.ts'
import { requestCarries } from '../effects/read-disclosure-effect.ts'
import { victimArm } from '../evaluator-helpers.ts'
import { evaluateCausalProof, type CausalEffect } from '../evaluator.ts'
import type { NegControl } from '../neg-control.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import { exchangeValuePlanes, type WirePlaneValue } from '../wire-value-planes.ts'
import {
  adapterMiss,
  armsForeign,
  obligationGate,
  servedOk,
  type CausalAdapterEvaluation,
  type CausalAdapterFail,
} from './non-authz-causal-adapter.ts'
import { deniedOnWire } from './temporal-revocation-adapter.ts'

/** The effects whose victim arm owns the target (the evaluator's `victim_tenancy` custody binds no other). */
export type OwnedTargetEffect = Extract<
  CausalEffect,
  { readonly kind: 'typed_state_delta' | 'read_disclosure' }
>

/** The cross-tenant half every persona-bounded adapter shares: who acts, who owns the target, and the peer control. */
export interface PersonaBounded {
  readonly actor: PersonaCustody
  readonly victim: PersonaCustody
  readonly control: NegControl<'cross_tenant'>
  readonly premises: readonly PremiseHandoff[]
}

export type PersonaBoundReject =
  | 'actor_persona_unbound'
  | 'victim_persona_unbound'
  | 'persona_privilege_opaque'
  | 'actor_shares_victim_tenant'

/** Broker custody of the arm is this persona's: its vault atoms, or no credential at all for the `anon` persona. */
export function armIsPersona(
  p: FactEvidenceProjection,
  arm: CustodyArm,
  who: PersonaCustody,
): boolean {
  const c = probeCredentialCustodyOf(p, arm)
  return who.privilege.kind === 'anon'
    ? c.kind === 'credential_absent'
    : c.kind === 'host_issued' && c.binding.personaHandle === who.personaHandle
}

/**
 * Settles a persona-bounded claim: the probe is the actor's and the effect's victim arm the victim's on broker custody,
 * their declared grants share no tenant, and the evaluator discharges the `cross_tenant` spec. The tenancy label the
 * evaluator reads is derived here from the two privileges, never taken from the caller.
 */
export function settlePersonaBounded(
  family: string,
  b: PersonaBounded,
  probe: CustodyArm,
  effect: OwnedTargetEffect,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const victim = victimArm(effect)
  const unowned = armsForeign(p, family, [probe, victim], [])
  if (unowned !== null) return unowned
  const no = (reason: PersonaBoundReject): CausalAdapterFail =>
    adapterMiss('causal_boundary_uncontrolled', family, reason, 'cite_projected_arms')
  const contrast = personaTenancyContrast(b.actor.privilege, b.victim.privilege)
  if (contrast === 'unknown') return no('persona_privilege_opaque')
  if (contrast === 'shared') return no('actor_shares_victim_tenant')
  if (!armIsPersona(p, probe, b.actor)) return no('actor_persona_unbound')
  if (!armIsPersona(p, victim, b.victim)) return no('victim_persona_unbound')
  return evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe },
      control: b.control,
      entitlement: {
        kind: 'victim_tenancy',
        victim,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'standalone' },
      },
      effect,
      premises: b.premises,
    },
    p,
  )
}

/** Every value a request carries, by carrier position (`null`: a request the sealed view cannot read whole). */
type RequestPositions = ReadonlyMap<string, readonly WirePlaneValue[]>
function requestPositions(arm: CustodyArm): RequestPositions | null {
  const view = sealFactCustodyView([arm.fact])
  const side = view === null ? null : exchangeValuePlanes(view, arm.fact).request
  if (side?.kind !== 'complete') return null
  const out = new Map<string, WirePlaneValue[]>()
  for (const v of side.values) {
    // The whole raw body and the decoded operation args repeat positions the body codec already lists.
    if (v.plane === 'request_body' && (v.role === 'raw' || v.key.startsWith('args:'))) continue
    const at = JSON.stringify([v.plane, v.role, v.key])
    out.set(at, [...(out.get(at) ?? []), v])
  }
  return out
}

const spelled = (vs: readonly WirePlaneValue[] | undefined): string =>
  JSON.stringify((vs ?? []).map(v => v.value))
/** The positions whose values differ between two requests (a position only one of them has differs). */
const differingPositions = (a: RequestPositions, b: RequestPositions): readonly string[] =>
  [...new Set([...a.keys(), ...b.keys()])].filter(k => spelled(a.get(k)) !== spelled(b.get(k)))

/** The served values of a response that are exactly `value`, or a URL one of whose segments or parameters is. */
function responseIssues(arm: CustodyArm, value: string): boolean {
  const view = sealFactCustodyView([arm.fact])
  const side = view === null ? null : exchangeValuePlanes(view, arm.fact).response
  if (side?.kind !== 'complete') return false
  return side.values.some(v => {
    if (v.role !== 'value') return false
    if (v.value === value) return true
    const url = URL.parse(v.value, arm.fact.origin)
    return (
      url !== null &&
      (url.pathname.split('/').includes(value) || [...url.searchParams.values()].includes(value))
    )
  })
}

export interface CryptoScopeReplayEvidence extends PersonaBounded {
  readonly family: 'cryptographic_scope_replay'
  /** The actor's own exchange whose response issued the signed value. */
  readonly issuance: CustodyArm
  /** The value served on the resource it was issued for. */
  readonly sourceUse: CustodyArm
  /** The replay with only the signed value altered, refused. */
  readonly tampered: CustodyArm
  /** The probe: the value accepted on the victim's resource. */
  readonly replay: CustodyArm
  readonly effect: OwnedTargetEffect
}

const REPLAY_ORDER = all(
  need({ kind: 'before', a: 'issuance', b: 'source' }, 'scope_replay_use_precedes_issuance'),
  need({ kind: 'before', a: 'issuance', b: 'tampered' }, 'scope_replay_tamper_precedes_issuance'),
  need({ kind: 'before', a: 'issuance', b: 'replay' }, 'scope_replay_precedes_issuance'),
  need(
    { kind: 'same', a: 'replay', b: 'tampered', axis: ['origin'] },
    'scope_replay_tamper_other_origin',
  ),
  need(
    { kind: 'same', a: 'replay', b: 'source', axis: ['origin'] },
    'scope_replay_source_other_origin',
  ),
)

type CryptoScopeReplayMiss =
  | 'scope_replay_arm_other_persona'
  | 'scope_replay_issuance_unserved'
  | 'scope_replay_source_unserved'
  | 'scope_replay_tamper_not_refused'
  | 'scope_replay_request_not_whole'
  | 'scope_replay_tamper_not_isolated'
  | 'scope_replay_value_not_issued'
  | 'scope_replay_source_other_value'
  | 'same_tenant_and_scope_not_replay'
/** Every code this adapter itself rejects with (`leads/reject-codes/crypto-scope-replay.ts` classifies each). */
export type CryptoScopeReplayCausalReject =
  | CryptoScopeReplayMiss
  | PersonaBoundReject
  | CodesOf<typeof REPLAY_ORDER>

/** An attested auth denial, or a wire `400` / `422` validation refusal of the isolated altered value. */
function valueRefused(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if (deniedOnWire(p, arm)) return true
  const o = foldSealedOutcome(p.view, arm.ref)
  return (
    o.kind === 'other' &&
    o.outcome.kind === 'refused' &&
    o.outcome.refusal === 'validation' &&
    o.outcome.source === 'wire'
  )
}

/** The signed value's custody: verified at one position, issued to the actor, and never for the target. */
function signedValueMiss(
  p: FactEvidenceProjection,
  e: CryptoScopeReplayEvidence,
): CryptoScopeReplayMiss | null {
  const [replay, tampered, source] = [e.replay, e.tampered, e.sourceUse].map(requestPositions)
  if (!replay || !tampered || !source) return 'scope_replay_request_not_whole'
  const [at, ...more] = differingPositions(replay, tampered)
  if (at === undefined || more.length > 0 || e.replay.fact.method !== e.tampered.fact.method)
    return 'scope_replay_tamper_not_isolated'
  // One position may list two readings of its value (raw and decoded, with and without an auth scheme).
  const signed = (replay.get(at) ?? []).map(v => v.value)
  const issued = signed.some(
    v => responseIssues(e.issuance, v) && requestCarries(p, e.issuance, v) === false,
  )
  if (!issued) return 'scope_replay_value_not_issued'
  if (spelled(source.get(at)) !== spelled(replay.get(at))) return 'scope_replay_source_other_value'
  const target = differingPositions(replay, source).flatMap(k => replay.get(k) ?? [])
  const forTarget = target.some(v => namesId(e.issuance.fact, v.value))
  return target.length === 0 || forTarget ? 'same_tenant_and_scope_not_replay' : null
}

export function adaptCryptoScopeReplay(
  e: CryptoScopeReplayEvidence,
  p: FactEvidenceProjection,
): CausalAdapterEvaluation {
  const own = [e.issuance, e.sourceUse, e.tampered, e.replay]
  const unowned = armsForeign(p, e.family, own, [])
  if (unowned !== null) return unowned
  const no = (reason: CryptoScopeReplayMiss): CausalAdapterFail =>
    adapterMiss('causal_boundary_uncontrolled', e.family, reason, 'isolate_credential_atom')
  if (!own.every(arm => armIsPersona(p, arm, e.actor))) return no('scope_replay_arm_other_persona')
  if (!servedOk(p, e.issuance)) return no('scope_replay_issuance_unserved')
  if (!servedOk(p, e.sourceUse)) return no('scope_replay_source_unserved')
  if (!valueRefused(p, e.tampered)) return no('scope_replay_tamper_not_refused')
  const arms = {
    issuance: e.issuance.fact.exchangeId,
    source: e.sourceUse.fact.exchangeId,
    tampered: e.tampered.fact.exchangeId,
    replay: e.replay.fact.exchangeId,
  }
  const unordered = obligationGate(
    p,
    REPLAY_ORDER,
    { arms, groups: {} },
    'causal_boundary_uncontrolled',
  )
  if (unordered !== null) return unordered
  const miss = signedValueMiss(p, e)
  return miss === null ? settlePersonaBounded(e.family, e, e.replay, e.effect, p) : no(miss)
}

/** C10V4: a short decimal id (`8`) that collides with counts, sizes, statuses and page numbers in unrelated fields. */
const isShortDecimalId = (id: string): boolean =>
  id.length >= 1 && id.length <= 3 && [...id].every(c => c >= '0' && c <= '9')
const ID_KEY_TAIL_RE = /(?:ids?|pk)$/
const isIdKey = (k: string): boolean => ID_KEY_TAIL_RE.test(k.toLowerCase().replace(/[_-]/g, ''))
const NO_SIBLINGS: ReadonlySet<string> = new Set()
/**
 * A whole-token `needle` (lowercased) as a URL path segment (`/8` then a non-id character), as the value of an id-named key
 * (`"id": 8`, `"savingsId":"8"`, `"pk": 8`, `data-id="8"`, `ids=[8`: the key ends in `id` / `ids` / `pk`, then 1-6 non-word
 * separator characters), or (R3-05 review) in a `key=value` / markup attribute value position (`?account=8`, `account=8`,
 * `<option value="8">`, `<input name="account_id" value="8">`: a query / form pair or a form control naming an object to the
 * principal). DJ-WIRE-ANCHOR S3: a path segment directly under a `siblings` collection (another collection of the owner's
 * own route, `/events/1` beside `/events/2/entries/1`) names that collection's object, never this one. Linear: one bounded
 * look-behind window per occurrence.
 */
function shortIdScan(
  hay: string,
  needle: string,
  idKeyOnly: boolean,
  siblings: ReadonlySet<string>,
): boolean {
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) {
    if (/[a-z0-9_-]/.test(hay[i + needle.length] ?? ' ') || /[a-z0-9_-]/.test(hay[i - 1] ?? ' '))
      continue
    const w = hay.slice(Math.max(0, i - 12), i)
    if (/(?:ids?|pk)\W{1,6}$/.test(w)) return true
    if (idKeyOnly) continue
    if (hay[i - 1] === '/' && !siblings.has(hay.slice(hay.lastIndexOf('/', i - 2) + 1, i - 1)))
      return true
    if (/=\s*["']?$/.test(w)) return true
  }
  return false
}
/** {@link shortIdScan} over every plane: a URL path segment, an id-key value, or a `key=value` / attribute value. */
const shortIdContains = (hay: string, needle: string): boolean =>
  shortIdScan(hay, needle, false, NO_SIBLINGS)
/** The id-key plane of {@link shortIdContains} alone (`"id": 8`, `project_id=8`, `data-id="8"`, `ids=[8`). */
const shortIdKeyContains = (hay: string, needle: string): boolean =>
  shortIdScan(hay, needle, true, NO_SIBLINGS)
/** An id-named key (any depth) whose scalar, or scalar array element, is `id`; fail-closed past depth 8. */
const idKeyHolds = (n: unknown, id: string, d = 0): boolean =>
  d > 8 ||
  (!!n &&
    typeof n === 'object' &&
    Object.entries(n).some(
      ([k, v]) =>
        (isIdKey(k) &&
          [v]
            .flat()
            .some(
              x => (typeof x === 'string' || typeof x === 'number') && String(x).trim() === id,
            )) ||
        idKeyHolds(v, id, d + 1),
    ))

/**
 * `f` names `id` (veto reading: an unobservable plane counts). A long id: any whole-token mention in any plane. C10V4: a
 * short decimal id ({@link isShortDecimalId}) only on its URL / id-key / value planes (`scan`, default {@link shortIdContains},
 * over every plane, plus id-keyed JSON arrays and id-named headers of the request and response), so `"count": 8` or
 * `Content-Length: 8` never names object `8`.
 */
function namesId(f: FactExchange, id: string, scan = shortIdContains): boolean {
  if (!isShortDecimalId(id)) return exchangeMentions(f, id, 'all', boundedContains)
  return exchangeMentions(f, id, 'all', scan) || idKeyNamesShortId(f, id)
}
/**
 * The id-key planes of {@link namesId} for a short decimal id: id-keyed JSON of the request and response, id-named headers
 * (`X-Account-Id: 8`), and id-key positions in any plane ({@link shortIdKeyContains}).
 */
function idKeyNamesShortId(f: FactExchange, id: string): boolean {
  const v = sealFactTranscript([f]),
    r = v?.ref(f.exchangeId),
    req = v && r && !('kind' in r) ? sealedRequestBody(v, f)?.json : undefined,
    res = sealedResponseJsonReadings(f)
  return (
    res.kind === 'cut' ||
    exchangeMentions(f, id, 'all', shortIdKeyContains) ||
    [req, ...res.readings].some(n => idKeyHolds(n, id)) ||
    [f.requestHeaders, f.responseHeaders].some(h => idKeyHolds(h, id))
  )
}
