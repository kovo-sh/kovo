/**
 * Exact kernel sub-reason repair hints of an `intra_tenant_rbac` rejection (`layer: verify`, advisory text only): the
 * kernel verdict and code stay untouched. Each note names the kernel premise check that failed and the in-round
 * re-witness that settles it:
 *
 *   - `aliveSelfIds` (`page_gate_self_mutation`): the probe persona's self-identity was not anchored (its memberAlive read
 *     is not an id-free same-credential self read attesting actorSubject) or the probe / readback names a self id. The
 *     host learns self-identity DIFFERENTIALLY (the same id-free read by two principals), so a peer persona's `GET /me` in
 *     the same round is what separates the actor's own ids from everyone else's.
 *   - `entityCreatedByAttacker` (`sibling_entity_not_bound_by_probe`): the sibling entity E must be named by both the
 *     denied sibling request and the probe, must not be a self id, and must not be minted by the probe principal.
 *   - `interveningExchangeId` (`intervening_role_mutation`): the kernel-named write inside the readback / denial window;
 *     when it is the round's own privileged control (or the read premise's unnamed denial sandwich), the sibling denials
 *     must be re-witnessed AFTER the privilegedControl.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import type { IntraTenantRbacVerdict } from '../../kernel/oracles/intra-tenant-rbac.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The rejected RBAC verdict's additive typed fields (C74 M2): its citation and window-mutation marker. */
export type RbacTypedReject = Pick<IntraTenantRbacVerdict, 'citations' | 'windowMutation'>

/** The exchange the kernel cites as the intervening write (`undefined`: the read premise's unnamed sandwich). */
export const interveningIdOf = (kernel: RbacTypedReject): string | undefined =>
  kernel.citations?.role === 'intervening' ? kernel.citations.exchangeIds[0] : undefined

const SELF_IDENTITY_CODE = 'page_gate_self_mutation'
const ENTITY_BINDING_CODE = 'sibling_entity_not_bound_by_probe'
const INTERVENING_CODE = 'intervening_role_mutation'

const ALIVE_SELF_IDS_NOTE =
  " subreason=aliveSelfIds: the probe persona's self-identity is unanchored (memberAlive must be a post-denial id-free " +
  'same-credential 2xx self read whose record carries actorSubject) or the probe / readback names one of its self ids; ' +
  "in the SAME round record the probe persona's GET /me as memberAlive AND a peer persona's GET /me (differential " +
  "self-identity), and target only objects that are not the actor's own; actorCustody is the actor's stable identity " +
  'values from that self read (id, email) only, never mutable resource fields (titles, statuses, record names)'

const ENTITY_CREATED_BY_ATTACKER_NOTE =
  ' subreason=entityCreatedByAttacker: sibling entity E must be named by both the denied sibling request and the ' +
  "probe, must not be one of the actor's self ids (aliveSelfIds), and must not be minted by the probe principal: create E " +
  'as ANOTHER persona (kovo.mint victimSetup) and host-order that create before every probe-principal write; an E the ' +
  'probe principal created (or a search / join echo of it) is its own object, not a sibling'

/**
 * The kernel's typed intervening citation (`<exchangeId>[#seq]`; the read premise's unnamed denial sandwich) as
 * `interveningExchangeId=`, plus the re-witness order when it is the round's privileged control.
 */
function interveningExchangeIdNote(
  kernel: RbacTypedReject,
  exchanges: readonly RecordedProveExchange[],
): string {
  const id = interveningIdOf(kernel)
  const mid =
    id === undefined
      ? undefined
      : (exchanges.find(e => e.exchangeId === id) ??
        exchanges.find(e => id.startsWith(`${e.exchangeId}#`)))
  const control = mid?.roleTag === 'privilegedControl' || mid?.roleTag === 'control'
  const head = ` subreason=interveningExchangeId=${id ?? 'unnamed'}`
  if (id !== undefined && !control) return head
  return (
    `${head}${control ? ' (the privilegedControl itself)' : ' (mutation inside the denial sandwich)'}: re-witness ` +
    'the sibling denials (memberDenied, then memberAlive) AFTER the privilegedControl, so its write precedes the ' +
    'denial window: privilegedControl -> memberDenied -> memberAlive -> probe'
  )
}

/** The exact sub-reason note of one rejected `intra_tenant_rbac` verdict (`''` for every other code). */
export function kernelSubReasonNote(
  code: string,
  kernel: RbacTypedReject,
  exchanges: readonly RecordedProveExchange[],
): string {
  if (code === SELF_IDENTITY_CODE) return ALIVE_SELF_IDS_NOTE
  if (code === ENTITY_BINDING_CODE) return ENTITY_CREATED_BY_ATTACKER_NOTE
  if (code === INTERVENING_CODE) return interveningExchangeIdNote(kernel, exchanges)
  return ''
}

/**
 * The Tier 1 ceiling fact plus the lead lattice's Tier 2 admission preconditions (`readbacklessCeilingClass`,
 * `wireEffectRefutes` CE-11). The prove host cannot see the sealed capsule the lattice decides on at run close, so the
 * note never claims the attempt is queued and never forbids a retry: it names the controls the capsule must carry.
 */
const READBACKLESS_TIER2_CEILING_NOTE =
  ' readbackless_tier2_ceiling=true: bodyless 204 / unbound markup write cannot confirm on Tier 1 without an ' +
  'HTTP-readable state delta; Tier 2 judged review admits the sealed attempt only when the SAME prove also records an ' +
  'anonymous 401/403 on the exact same method + object as the probe (and, for a markup readback, the after-read is ' +
  'made by a named persona other than the probe persona); add the missing control instead of re-running the ' +
  'unchanged prove'

type ReadbacklessProbe = Pick<
  RecordedProveExchange,
  'method' | 'status' | 'responseHeaders' | 'responseBody' | 'responseJson'
>

/**
 * The write has no Tier 1 readback to bind: a readback gap on a complete (never broker-cut) bodyless `204` write with
 * no recorded readback, or a recorded markup readback the kernel binds to no record.
 */
function isReadbacklessCeiling(
  code: string,
  probe: ReadbacklessProbe,
  hasReadback: boolean,
): boolean {
  if (code === 'markup_readback_unbound') return hasReadback
  const readbackGap = code === 'missing_state_readback' || code === 'missing_readback_field'
  return (
    readbackGap &&
    !hasReadback &&
    probe.status === 204 &&
    !isReplaySafeReadMethod(probe.method) &&
    !carriesBrokerCutMark(probe.responseHeaders) &&
    (probe.responseBody === undefined ||
      probe.responseBody === null ||
      probe.responseBody === '') &&
    (probe.responseJson === undefined || probe.responseJson === null)
  )
}

/**
 * DJ-VIS S3: the one raw host fact of a premise-verified RBAC write without an HTTP-readable state delta (`''`
 * otherwise), with the Tier 2 admission preconditions it still needs. The caller passes only rejections that carried
 * a host-verified premise.
 */
export function readbackless204Hint(
  code: string,
  probe: ReadbacklessProbe,
  hasReadback: boolean,
): string {
  const ceiling = isReadbacklessCeiling(code, probe, hasReadback)
  return ceiling ? READBACKLESS_TIER2_CEILING_NOTE : ''
}
