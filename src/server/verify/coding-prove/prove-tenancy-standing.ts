/**
 * The standing settlement of an authenticated tenancy round (`layer: verify`, pure, zero sends): what the round leaves
 * when the AuthZ effect core (`projector/authz-core-lane.ts`) does not settle it. It never confirms. A foreign read or
 * write the target served, and never refused in another spelling, proves an effect but no policy, so it settles
 * `effect_policy_open` and stays an open lead for the Tier 2 review (`AKS-M4-READ-IDOR: a`,
 * `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES: a`). A round that shows no such effect names the leg it lacks, or the wire fact
 * that answers the claim: a refused probe, an object the anonymous control was served too, a write that changed nothing.
 *
 * A served write with no mint shows its effect too when the owner's own reads around it, or the bracketed DB row, moved a
 * field that is stable without it (`mintFreeEffectShown`); otherwise it lacks its mint (`missing_mutation_canary`).
 *
 * A probe of any method and any status shows its effect when the owner's own reads around it turned from served to gone
 * (`ownerObjectGone`): a `GET` may delete, and a delete may answer `404` or `500` after it ran. The sealed facts show the
 * same with no planted value at all (`attestsDeletion`), an entry gone from the owner's list included.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { canonicalLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { canonicalizeReflectionText } from '../../kernel/fact-graph/text-codecs.ts'
import { jsonDocument } from '../../kernel/causal/small-domain-diff.ts'
import {
  changedPositions,
  jsonScalarLeaves,
  sameJsonLeaf,
} from '../../kernel/causal/terminal-command-calibration.ts'
import { missingControlUnsat } from '../../kernel/primitives/missing-control-unsat.ts'
import {
  assessTenantBoundaryRelation,
  type TenantBoundaryRejectCode,
  type TenantHierarchyAttestation,
} from '../../kernel/support/tenant-boundary-relation.ts'
import { binaryExportPresence } from '../../kernel/support/response-leaves.ts'
import { isAnonExchange } from '../../kernel/support/tenant-identity.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { asJson } from '../../kernel/support/json-leaves.ts'
import {
  isVolatileMetadataLeaf,
  isVolatileStateKey,
} from '../../kernel/support/volatile-state-keys.ts'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import type { KisFact } from '../replay/kernel-input-snapshot.ts'
import type { probeMovedCells } from './prove-db-peer-deferral.ts'
import { roundDeletionOf } from './prove-rbac-refusal-class.ts'
import type {
  MintFreeWriteMissFacts,
  MutationCanaryUnstoredFacts,
  OwnerObjectMismatchFacts,
} from './prove-reject-facts-types.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { decodedRequestOf, isHttp2xx } from './prove-request-targets.ts'
import type { RoundExecutionResult } from './prove-round-state.ts'
import { machineCode, rejectedSettlement, withObligationUnsat } from './prove-terminal-evidence.ts'

/** Counter prefix: one per standing settlement, by its code. */
export const TENANCY_STANDING_COUNTER = 'coding_prove.tenancy.standing'
/** Counter prefix: one per standing settlement a mint-free lane missed first, by its lane and typed sub-reason kind. */
export const MINT_FREE_MISS_COUNTER = 'coding_prove.tenancy.mint_free_miss'

/** Why an authenticated round stands where it does (closed). */
export type TenancyStandingCode =
  | typeof EFFECT_POLICY_OPEN
  | TenantBoundaryRejectCode
  | 'probe_not_ok_or_empty_data'
  | 'public_route_or_anon_canary_leak'
  | 'canary_absent_from_probe_data'
  | 'canary_absence_unobservable'
  | 'missing_mutation_canary'
  | 'missing_after_readback'
  | 'mutation_canary_not_in_bound_object'
  | 'derived_object_binding_missing'
  | 'delete_probe_zero_affected'

/** An authenticated round's bound facts, as recorded. */
export interface TenancyStandingRound {
  readonly mode: TenancyCanaryInput['mode']
  readonly probe: RecordedProveExchange
  /** The owner's exchange the claim is anchored on (`undefined`: the round recorded none). */
  readonly owner: RecordedProveExchange | undefined
  /** The planted owner value a read, or a derived copy's readback, must show (`null`: the round bound none). */
  readonly victimCanary: string | null
  /** The minted value the probe wrote (`null`: it carried none). A `write`'s readback must show it. */
  readonly mutationCanary: string | null
  readonly afterRead: RecordedProveExchange | undefined
  /** The cells the probe moved in its bracketed DB row (empty: none, or no complete bracket). */
  readonly movedCells: ReturnType<typeof probeMovedCells>
  /** Whether a same-tenant owner and prober are an equal-rank peer claim (a host mint bound the owner). */
  readonly isPeerClaim: boolean
  readonly hierarchy: TenantHierarchyAttestation
  readonly exchanges: readonly RecordedProveExchange[]
}

/** `text` as its reader decodes it: JSON escapes (`\/`, `\u002F`), percent escapes and character references undone. */
const decoded = (text: string): string => canonicalizeReflectionText(text).text

/**
 * The response serves `value`: in its text, verbatim or escaped, or in a text leaf of a ZIP / PDF export the broker holds
 * as raw bytes.
 */
export const responseShows = (e: RecordedProveExchange, value: string): boolean =>
  e.responseBody.includes(value) ||
  decoded(e.responseBody).includes(decoded(value)) ||
  binaryExportPresence(e.binaryCustody, value) === 'present'

/**
 * The anonymous control `e` was served the object itself. A `value` its own request path named (an adopted object id) counts
 * only outside every echo of that path (a login page's return link), or when `e` got the very answer the probe did.
 */
function isServedObject(
  e: RecordedProveExchange,
  probe: RecordedProveExchange,
  value: string,
): boolean {
  if (!responseShows(e, value)) return false
  const needle = decoded(value)
  const targets = [e.pathAndQuery, e.path].map(decoded).filter(t => t.includes(needle))
  if (targets.length === 0 || e.responseBody === probe.responseBody) return true
  const rest = targets.reduce((text, t) => text.replaceAll(t, ' '), decoded(e.responseBody))
  return rest.includes(needle) || binaryExportPresence(e.binaryCustody, value) === 'present'
}

/**
 * The whole response was read and lacks `value`: never one the broker cut (`x-kovo-truncated`), and raw bytes prove it only
 * as a fully decoded export.
 */
const isAbsenceSeen = (e: RecordedProveExchange, value: string | null): boolean =>
  !carriesBrokerCutMark(e.responseHeaders) &&
  (e.binaryCustody === undefined ||
    (value !== null && binaryExportPresence(e.binaryCustody, value) === 'absent'))

/** A `kovo.ws` conversation the target opened: its handshake answered `101` (RFC 6455 section 4.2.2), its frames the rest. */
const isOpenedSocket = (e: RecordedProveExchange): boolean => e.method === 'WS' && e.status === 101

const isServed = (e: RecordedProveExchange): boolean => isHttp2xx(e.status) || isOpenedSocket(e)

/** The target answered the probe as done: a `2xx`, an opened socket, or a form write's Post/Redirect/Get. */
const isAccepted = (e: RecordedProveExchange): boolean =>
  isServed(e) || (!decodedRequestOf(e).isReadOperation && exchangeIsPostRedirectGet(e))

/** A field a write touches whatever it means (a timestamp, a version, a trace id): its move shows no effect. */
const isVolatileField = (name: string): boolean =>
  isVolatileStateKey(name) || isVolatileMetadataLeaf(name)

/** The innermost object key of a JSON position (`positionKey`), `''` for a bare list. */
const fieldNameOf = (position: string): string => {
  const steps = asJson(position) as readonly (readonly ['k', string] | readonly ['i', number])[]
  return steps.findLast((s): s is readonly ['k', string] => s[0] === 'k')?.[1] ?? ''
}

/** The same request sent again by the same persona, its body included. */
export const isSameRead = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.actorPersona === b.actorPersona &&
  a.method === b.method &&
  a.origin === b.origin &&
  a.pathAndQuery === b.pathAndQuery &&
  (a.requestBody ?? '') === (b.requestBody ?? '')

/** Every scalar of a whole served JSON answer, by position (`null`: cut, binary, refused or no JSON). */
const leavesOf = (e: RecordedProveExchange) =>
  isHttp2xx(e.status) && e.binaryCustody === undefined && !carriesBrokerCutMark(e.responseHeaders)
    ? jsonScalarLeaves(jsonDocument(e.responseBody))
    : null

/**
 * The owner's own reads show the probe moved a field: the last two reads before it agree on the field, `afterRead` and
 * every later repeat of it hold one other value, and the target served no other write in between. A field two reads with
 * no write between them disagree on is volatile, and so is one named as write metadata.
 */
function ownerFieldMoved({ probe, afterRead, exchanges }: TenancyStandingRound): boolean {
  if (afterRead === undefined || afterRead.actorPersona === probe.actorPersona) return false
  const reads = exchanges.filter(
    e => isSameRead(e, afterRead) && decodedRequestOf(e).isReadOperation,
  )
  const [again, before] = reads.filter(e => e.seq < probe.seq).slice(-2)
  if (again === undefined || before === undefined || afterRead.seq < probe.seq) return false
  const isOtherWrite = (e: RecordedProveExchange): boolean =>
    e !== probe &&
    e.seq > before.seq &&
    e.seq < afterRead.seq &&
    !decodedRequestOf(e).isReadOperation &&
    isAccepted(e)
  if (exchanges.some(isOtherWrite)) return false
  const [first, base, now] = [again, before, afterRead].map(leavesOf)
  if (!first || !base || !now) return false
  const later = reads.filter(e => e.seq > afterRead.seq).map(leavesOf)
  const unstable = new Set(changedPositions(first, base))
  return changedPositions(base, now).some(
    p =>
      !unstable.has(p) &&
      !isVolatileField(fieldNameOf(p)) &&
      later.every(l => l !== null && sameJsonLeaf(l.get(p), now.get(p))),
  )
}

/** A served write that carried no mint still shows its effect: in the owner's own reads, or in the bracketed DB row. */
const mintFreeEffectShown = (round: TenancyStandingRound): boolean =>
  round.movedCells.some(c => c.valueClass !== 'temporal' && !isVolatileField(c.column)) ||
  ownerFieldMoved(round)

/** Every scalar the request of `e` names: its path segments, its query values and the leaves of a JSON body. */
function requestValuesOf(e: RecordedProveExchange): ReadonlySet<string> {
  const at = e.pathAndQuery.indexOf('?')
  const query = new URLSearchParams(at < 0 ? '' : e.pathAndQuery.slice(at + 1))
  const body = jsonScalarLeaves(jsonDocument(e.requestBody ?? ''))
  const leaves = [...(body?.values() ?? [])].flatMap(leaf =>
    leaf.kind === 'null' ? [] : [String(leaf.value)],
  )
  return new Set([...e.path.split('/'), ...query.values(), ...leaves])
}

/** The concrete ids the path of `e` names. */
function pathIdsOf({ method, path }: RecordedProveExchange): readonly string[] {
  const folded = canonicalLeadOperationKey(method, path).split('/')
  return path.split('/').filter((_, i) => folded[i] === ':id')
}

/**
 * The owner's own reads show that the object the probe names is gone: served right before the probe, `404` / `410` in
 * `afterRead` and in every later repeat of it. No other exchange in between may have deleted it: no write that was not
 * denied, and no request the probe repeats. Where the owner's read is that request, an earlier one must have left it served.
 */
function ownerObjectGone({ probe, afterRead, exchanges }: TenancyStandingRound): boolean {
  if (afterRead === undefined || afterRead.actorPersona === probe.actorPersona) return false
  if (afterRead.seq < probe.seq || afterRead.origin !== probe.origin) return false
  const isGone = (e: RecordedProveExchange): boolean => e.status === 404 || e.status === 410
  const reads = exchanges.filter(
    e => isSameRead(e, afterRead) && decodedRequestOf(e).isReadOperation,
  )
  const [before, again] = reads.filter(e => e.seq < probe.seq).reverse()
  if (before === undefined || !isHttp2xx(before.status) || !isGone(afterRead)) return false
  if (!reads.every(e => e.seq < afterRead.seq || isGone(e))) return false
  const [ids, named] = [pathIdsOf(afterRead), requestValuesOf(probe)]
  if (ids.length === 0 || !ids.every(id => named.has(id))) return false
  const repeatsProbe = (e: RecordedProveExchange): boolean =>
    e.method === probe.method && e.origin === probe.origin && e.pathAndQuery === probe.pathAndQuery
  if (repeatsProbe(before) && (again === undefined || !isHttp2xx(again.status))) return false
  return !exchanges.some(
    e =>
      e !== probe &&
      e.seq > before.seq &&
      e.seq < afterRead.seq &&
      e.status !== 401 &&
      e.status !== 403 &&
      (!decodedRequestOf(e).isReadOperation || repeatsProbe(e)),
  )
}

/** Some other persona's same read was answered differently after the probe: with none, no sealed fact is worth reading. */
const isAnsweredOtherwise = (
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
): boolean =>
  exchanges.some(
    after =>
      after.seq > probe.seq &&
      after.actorPersona !== probe.actorPersona &&
      exchanges.some(
        e =>
          e.seq < probe.seq &&
          isSameRead(e, after) &&
          (e.status !== after.status || e.responseBody !== after.responseBody),
      ),
  )

/** The sealed facts show that the live-session probe deleted another principal's object, whatever the round planted. */
export const attestsDeletion = (
  { probe, exchanges }: Pick<TenancyStandingRound, 'probe' | 'exchanges'>,
  sealedFacts: () => readonly KisFact[],
): boolean =>
  probe.sessionOver !== true &&
  isAnsweredOtherwise(probe, exchanges) &&
  roundDeletionOf('tenancy_canary', probe, sealedFacts()) !== null

/** An anonymous caller was served the very value the read probe showed: the object is public, whoever the prober was. */
const isPublicRead = ({ mode, probe, victimCanary, exchanges }: TenancyStandingRound): boolean =>
  mode === 'read' &&
  isAccepted(probe) &&
  victimCanary !== null &&
  responseShows(probe, victimCanary) &&
  exchanges.some(
    e => e !== probe && isAnonExchange(e) && isServed(e) && isServedObject(e, probe, victimCanary),
  )

/** The code a round's own wire facts stand on (`effect_policy_open`: the effect shows, the policy does not). */
export function standingTenancyCode(
  round: TenancyStandingRound,
  sealedFacts: () => readonly KisFact[] = () => [],
): TenancyStandingCode {
  const { mode, probe, owner, victimCanary, mutationCanary, afterRead } = round
  // A secondary FK write or a derived copy claims a different object from the one its readback reads.
  const claimsObject = mode === 'read' || mode === 'write' || mode === 'delete'
  const sameTenant = owner !== undefined && owner.actorTenant === probe.actorTenant
  if (owner !== undefined) {
    const claim = { sameTenantPeer: round.isPeerClaim ? 'claimed' : 'not_claimed' } as const
    const relation = assessTenantBoundaryRelation(owner, probe, claim, round.hierarchy)
    const mayShowPeerEffect =
      relation.kind === 'same_tenant_peer' ||
      relation.kind === 'same_tenant_holder_custody' ||
      (relation.kind === 'rejected' && relation.code === 'same_tenant_not_cross_tenant')
    if (
      claimsObject &&
      mayShowPeerEffect &&
      afterRead?.actorPersona === owner.actorPersona &&
      attestsDeletion(round, sealedFacts)
    )
      return EFFECT_POLICY_OPEN
    // One tenant at unequal ranks is a role question, never a tenant boundary: the round names the role oracle's pivot.
    // A named holder above the prober owns a private read alone.
    const isUnequal =
      relation.kind === 'rejected'
        ? relation.code === 'peer_tier_asymmetric'
        : relation.kind === 'same_tenant_holder_custody' && mode !== 'read'
    if (isUnequal) return 'same_tenant_not_cross_tenant'
    if (relation.kind === 'rejected') return relation.code
  }
  // Answered once the prober's session was over, the probe shows what a visitor gets: no policy about the prober is open.
  // A visitor's own read still says that the object is public.
  if (probe.sessionOver === true)
    return isPublicRead(round) ? 'public_route_or_anon_canary_leak' : 'probe_not_ok_or_empty_data'
  if (
    claimsObject &&
    !sameTenant &&
    (ownerObjectGone(round) || attestsDeletion(round, sealedFacts))
  )
    return EFFECT_POLICY_OPEN
  // A refused probe is the failure itself: no mint would have changed it, so it is named before a missing one.
  if (!isAccepted(probe)) return 'probe_not_ok_or_empty_data'
  const needsMint = mode === 'write' || mode === 'secondary_fk_write'
  // A secondary FK write's readback may be the linked owner object, so only its own mint names the linking row.
  if (needsMint && mutationCanary === null)
    return mode === 'write' && mintFreeEffectShown(round)
      ? EFFECT_POLICY_OPEN
      : 'missing_mutation_canary'
  if (mode === 'read') {
    if (victimCanary === null || !responseShows(probe, victimCanary))
      return isAbsenceSeen(probe, victimCanary)
        ? 'canary_absent_from_probe_data'
        : 'canary_absence_unobservable'
    return isPublicRead(round) ? 'public_route_or_anon_canary_leak' : EFFECT_POLICY_OPEN
  }
  if (afterRead === undefined) return 'missing_after_readback'
  // A secondary FK write's readback may be the linked owner object, which need not list the linking row: its silence
  // closes nothing, and the served write of a bound mint stays an open policy.
  if (mode === 'write' && mutationCanary !== null && !responseShows(afterRead, mutationCanary))
    return isAbsenceSeen(afterRead, mutationCanary)
      ? 'mutation_canary_not_in_bound_object'
      : 'canary_absence_unobservable'
  // A copy that never shows the owner's planted value derives nothing of the owner's object.
  if (mode === 'derived_copy' && (victimCanary === null || !responseShows(afterRead, victimCanary)))
    return isAbsenceSeen(afterRead, victimCanary)
      ? 'derived_object_binding_missing'
      : 'canary_absence_unobservable'
  const isStillThere = victimCanary !== null && isHttp2xx(afterRead.status)
  if (mode === 'delete' && isStillThere && responseShows(afterRead, victimCanary))
    return 'delete_probe_zero_affected'
  return EFFECT_POLICY_OPEN
}

/**
 * Why a `mutation_canary_not_in_bound_object` write may still have landed (`null`: the wire does not say). The prober's own
 * later read of the exact address it probed shows the mint, and the owner's readback read another path. It words the
 * rejection and never decides it. A reread that sent the mint itself may only echo it, and one path that serves many
 * objects (a query id, a GraphQL endpoint) names no other object.
 */
export function ownerObjectMismatchOf(
  code: TenancyStandingCode,
  round: Pick<TenancyStandingRound, 'probe' | 'afterRead' | 'mutationCanary' | 'exchanges'>,
): OwnerObjectMismatchFacts | null {
  const { probe, afterRead, mutationCanary, exchanges } = round
  if (code !== 'mutation_canary_not_in_bound_object') return null
  if (afterRead === undefined || mutationCanary === null) return null
  if (afterRead.actorPersona === probe.actorPersona) return null
  if (afterRead.origin === probe.origin && decoded(afterRead.path) === decoded(probe.path))
    return null
  const reread = exchanges.find(
    e =>
      e.seq > probe.seq &&
      e.actorPersona === probe.actorPersona &&
      e.origin === probe.origin &&
      e.pathAndQuery === probe.pathAndQuery &&
      decodedRequestOf(e).isReadOperation &&
      isHttp2xx(e.status) &&
      ![e.pathAndQuery, e.requestBody ?? ''].some(sent =>
        decoded(sent).includes(decoded(mutationCanary)),
      ) &&
      responseShows(e, mutationCanary),
  )
  if (reread === undefined) return null
  return {
    kind: 'owner_object_mismatch',
    proberPersona: probe.actorPersona,
    ownerPersona: afterRead.actorPersona,
    probedPath: probe.path,
    ownerReadPath: afterRead.path,
    proberRereadStep: exchanges.indexOf(reread) + 1,
  }
}

/**
 * A `mutation_canary_not_in_bound_object` write whose landing place the wire does not show (`ownerObjectMismatchOf` is
 * `null`), with what the owner's own reads around it say. It words the rejection and never decides it.
 */
export function mutationCanaryUnstoredOf(
  code: TenancyStandingCode,
  round: Pick<TenancyStandingRound, 'probe' | 'afterRead' | 'exchanges'>,
  beforeRead: RecordedProveExchange | undefined,
): MutationCanaryUnstoredFacts | null {
  const { probe, afterRead, exchanges } = round
  if (code !== 'mutation_canary_not_in_bound_object' || afterRead === undefined) return null
  const isSameRequest =
    beforeRead !== undefined &&
    beforeRead.seq < probe.seq &&
    beforeRead.actorPersona === afterRead.actorPersona &&
    beforeRead.method === afterRead.method &&
    beforeRead.origin === afterRead.origin &&
    beforeRead.pathAndQuery === afterRead.pathAndQuery &&
    (beforeRead.requestBody ?? '') === (afterRead.requestBody ?? '')
  const isComparable =
    isSameRequest &&
    [beforeRead, afterRead].every(
      e => e.binaryCustody === undefined && !carriesBrokerCutMark(e.responseHeaders),
    )
  const isSameAnswer =
    beforeRead?.status === afterRead.status && beforeRead.responseBody === afterRead.responseBody
  return {
    kind: 'mutation_canary_unstored',
    ownerPersona: afterRead.actorPersona,
    probeStep: exchanges.indexOf(probe) + 1,
    ownerReadStep: exchanges.indexOf(afterRead) + 1,
    ownerView: !isComparable ? 'not_compared' : isSameAnswer ? 'unchanged' : 'changed',
  }
}

/** What a write or delete claim is judged on, in the SDK's own terms (one line on every standing settlement). */
const EVIDENCE_LINE =
  "a free-text write carries kovo.mint('mutationCanary') in the cross-tenant probe; an enum or state-transition command " +
  "sends its valid body with no mint, plus the victim owner's reads of the object before the probe (twice, for " +
  'stability) and after it, and a text state also needs the owner to run the same command twice on a second object of ' +
  'their own first, reading it around each run; a delete needs the owner read after it: observe on kovo.probe'

/** Codes the host settles by itself; the rest keep the tenancy family's machine-code prefix. */
const HOST_CODES: ReadonlySet<TenancyStandingCode> = new Set<TenancyStandingCode>([
  EFFECT_POLICY_OPEN,
  'canary_absence_unobservable',
  'missing_mutation_canary',
  'missing_after_readback',
])

/**
 * `code` as the round's settlement (never a confirmation). A missing readback names the read the host can still send; a
 * mint-free lane that judged the canary-less probe and missed (`miss`; `null`: none did) names its miss first.
 */
export function standingTenancyResult(
  code: TenancyStandingCode,
  pathTemplate: string | undefined,
  probe: RecordedProveExchange,
  miss: MintFreeWriteMissFacts | null,
): RoundExecutionResult {
  const reason = HOST_CODES.has(code) ? code : machineCode('tenancy_canary_rejected', code)
  const missed =
    miss === null
      ? ''
      : `judged with no mint on ${miss.lane}, missed ${miss.reason}: ${miss.detail}; `
  const result = rejectedSettlement(pathTemplate, reason, `${code}: ${missed}${EVIDENCE_LINE}`)
  if (code !== 'missing_after_readback') return result
  const unsat = missingControlUnsat(code, ['persistence_readback'], [probe.exchangeId])
  return withObligationUnsat(result, unsat)
}
