/**
 * The `xff_ratelimit_bypass` prove route (`layer: verify`, host-only). It never confirms: a per-worker in-memory limiter
 * behind a correct proxy setup shows the same counters and `429` streaks as a bypass, and the host cannot attest that one
 * limiter instance served every arm. A finished round's role-tagged arms (`baseline` x>=3 -> `spoofed` ->
 * `spoofedFollowUp` + `postSpoofControl`) are checked against their host-recorded HostFactLog facts (egress socket, clock
 * stamp, wire credential identity), and the round is left `effect_policy_open` for the Tier-2 policy review. An arm the
 * host cannot attest is a typed reject.
 */
import type { ProofScriptInput } from '../../core/ports/kovo-scan-runtime.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { assertNever } from '../../run-status.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { FACT_LOG_UNBOUND } from './prove-host-ports.ts'
import { oracleModeContractsOf, roleTagsWithSynonyms } from './prove-oracle-routing.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from './prove-round-state.ts'
import { rejectedSettlement } from './prove-terminal-evidence.ts'
import { withRejectFacts } from './prove-reject-facts-types.ts'
import { arityRoleSlotGap, roleSlotGapReject, type RoleArity } from './prove-role-arity.ts'

/** Canonical `--prove` name of the route (registry row in `oracle-spec-registry.ts`). */
export const XFF_RATELIMIT_ORACLE = 'xff_ratelimit_bypass'
const STAGE = XFF_RATELIMIT_ORACLE
const SINGLE_ROLES = ['spoofed', 'spoofedFollowUp', 'postSpoofControl'] as const
/** The settlement's own `baseline` arity (the kernel's under-limit baseline run). */
const MIN_BASELINE_ARMS = 3
const ROLE_ARITY = {
  baseline: { min: MIN_BASELINE_ARMS, max: Infinity },
  spoofed: { min: 1, max: 1 },
  spoofedFollowUp: { min: 1, max: 1 },
  postSpoofControl: { min: 1, max: 1 },
} as const satisfies Record<'baseline' | (typeof SINGLE_ROLES)[number], RoleArity>

type HostFactLog = Extract<ProveHostCore['evidence'], { kind: 'recorded' }>['factLog']
type ArmBinding =
  | { readonly kind: 'bound' }
  | { readonly kind: 'unattested'; readonly why: string }

/**
 * Whether the broker's projected wire-auth custody attests an arm with no principal fingerprint as anonymous: a wire with
 * no credential atom, or one whose only atoms are cookies (an app's anonymous session or rate-limit cookie). Unprojected
 * custody, a persona-vault binding, a header or query atom, or broker provenance claiming an authenticated wire attests
 * nothing.
 */
function isAttestedAnonymousWire(
  fact: Pick<HostExchangeFact, 'wireAuthCustody' | 'wireCredentialProvenance'>,
): boolean {
  const custody = fact.wireAuthCustody
  if (custody === undefined || fact.wireCredentialProvenance?.authenticated === true) return false
  return (
    custody.hostPersonaBinding.kind === 'unbound' &&
    custody.wireCredentialAtoms.every(a => a.carrier === 'cookie')
  )
}

/** One recorded arm against its own fact: broker-observed egress, host clock stamp and wire credential identity. */
function bindArm(factLog: HostFactLog, arm: RecordedProveExchange): ArmBinding {
  const unattested = (why: string): ArmBinding => ({
    kind: 'unattested',
    why: `${arm.exchangeId} ${why}`,
  })
  const fact = factLog.getExchange(arm.exchangeId)
  if (!fact) return unattested('is not in the host fact log')
  // Only the recorded fact attests the socket: the round's own copy of the address never stands in for it.
  if (fact.egressIp === undefined) return unattested('carries no broker-observed egress address')
  if (fact.timestampMs === undefined || !Number.isFinite(fact.timestampMs))
    return unattested('carries no host clock stamp (timestampMs)')
  if (arm.credentialFingerprint == null && !isAttestedAnonymousWire(fact))
    return unattested('carries no attested wire credential identity')
  return { kind: 'bound' }
}

/** Role arity -> host custody of every arm -> `effect_policy_open` for the Tier-2 policy review. */
export function settleXffRateLimitRound(
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, state)
  const reject = (code: string, hint: string) => rejectedSettlement(pathTemplate, code, hint, STAGE)
  switch (core.evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return reject(
        FACT_LOG_UNBOUND,
        `${STAGE} needs a bound host fact log (${core.evidence.reason}).`,
      )
    default:
      return assertNever(core.evidence, 'ProveEvidenceBinding')
  }
  const { factLog, recordedIds } = core.evidence
  const modes = oracleModeContractsOf(XFF_RATELIMIT_ORACLE, input.mode)
  const armsOf = (role: string): RecordedProveExchange[] => {
    const tags = new Set(roleTagsWithSynonyms(modes, role))
    return state.exchanges.filter(e => e.roleTag !== undefined && tags.has(e.roleTag))
  }
  const slotGap = arityRoleSlotGap(core.personaMap.keys(), state.exchanges, modes, ROLE_ARITY)
  if (slotGap !== null) {
    const { code, hint } = roleSlotGapReject(slotGap)
    const arity = `Every role takes one arm; baseline takes >= ${MIN_BASELINE_ARMS}.`
    return withRejectFacts(reject(code, `${hint} ${arity}`), slotGap)
  }
  const singles = SINGLE_ROLES.flatMap(armsOf)
  for (const arm of [...armsOf('baseline'), ...singles]) {
    const b: ArmBinding = recordedIds.has(arm.exchangeId)
      ? bindArm(factLog, arm)
      : { kind: 'unattested', why: `${arm.exchangeId} was not recorded this round` }
    if (b.kind === 'unattested') return reject('xff_arm_unattested', `Host custody: ${b.why}.`)
  }
  return rejectedSettlement(
    normalizePathTemplate(singles[0]!.path),
    EFFECT_POLICY_OPEN,
    'xff_ratelimit_bypass Tier-1 confirmation removed (FP41A-XFF: a); routed to Tier-2 policy review.',
    STAGE,
  )
}
