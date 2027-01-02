/**
 * Round fact-exchange views (`layer: verify`; pure projection of host facts, never a verdict): the round's recorded
 * exchanges as kernel fact inputs with their broker wire-auth custody plane, one exchange's fact-log custody plane, and
 * the host canary ledger's `victimCanary` mints bound to the exchange that carried them. Shared by every settlement that
 * hands a round transcript to an untouched kernel oracle.
 */
import type { HostArmIdentity } from '../../core/ports/arm-identity-port.ts'
import type { WireAuthCustodyPlane } from '../../core/ports/kernel-host-ports.ts'
import {
  sessionEvidenceTagsOf,
  type MintedCanaryInput,
  type RawFactExchangeInput,
} from '../../kernel/fact-graph/types.ts'
import { liveFactArmIdentityOf } from '../replay/kis-arm-identity.ts'
import { kernelBodySourceOf, kernelOrderOf, kernelWireCoreOf } from './prove-exchange-views.ts'
import { hostHopOf } from './prove-host-hop.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import { attestedAuthHeadersOf, wireAuthCustodyPlane } from './prove-prior-run-custody.ts'
import { armIdentityInSession, custodyInSession } from './prove-session-gap.ts'
import type { RoundState } from './prove-round-state.ts'
import { wsCommitCustodyOf } from './prove-ws-fact.ts'
import type { HostExchangeFact } from '../../host-fact-log.ts'
import { projectKernelExchange } from './prove-prior-run-grants.ts'
import type { AbsentAnonControls } from '../../kernel/fact-graph/oracle-fact-adapter.ts'

/** Live counter: round fact inputs that carried projected broker wire-auth custody (delta = exchanges per call). */
const WIRE_AUTH_CUSTODY_PLUMBED_COUNTER = 'coding_prove.wire_auth_custody.plumbed'

/** The run fact log's wire-auth custody plane of one recorded exchange (an unbound fact log names that gap). */
export function factLogWireAuthCustody(
  core: ProveHostCore,
  exchangeId: string,
): WireAuthCustodyPlane {
  const factLog = evidenceFactLog(core.evidence)
  return wireAuthCustodyPlane(factLog, factLog?.getExchange(exchangeId), core.onCounter)
}

/**
 * systemic-e448186a86: the ONE live kernel-view reading of a recorded exchange's sealed broker arm identity
 * (`liveFactArmIdentityOf`). Every live exchange view (round fact exchanges, tenancy `roundKernelView`, RBAC
 * `toKernel`) carries it, so a live arm reads exactly the identity its KIS capsule replays; a hop the fact log never
 * recorded (or an unbound log) reads `fact_log_unbound`, never the pre-W1 legacy marker that binds on header planes.
 */
export const recordedArmIdentityOf = (
  fact: { readonly armIdentity?: Readonly<HostArmIdentity> } | undefined,
): Readonly<HostArmIdentity> => liveFactArmIdentityOf(fact ?? {})

/**
 * A page load the host itself opened (a render sweep's or a settled visit's), which no round exchange records: its run
 * fact as a kernel fact input, with the same sealed broker arm identity a round exchange carries.
 */
export const hostVisitFactExchange = (
  fact: Readonly<HostExchangeFact>,
): Omit<RawFactExchangeInput, 'seq'> & { readonly armIdentity: Readonly<HostArmIdentity> } => ({
  ...projectKernelExchange(fact).raw,
  armIdentity: recordedArmIdentityOf(fact),
})

/**
 * The round's recorded exchanges as kernel fact inputs (raw wire bytes from the fact log when bound). C104a W1: each
 * carries its host fact's broker wire-auth custody plane as `wireAuthCustody`, the one field the fact-graph builder
 * seals (`unprojected` names the host reason and seals unattested), so the kernel's `principal` / `persona` axes and
 * the `credential_custody` entitlement read broker custody instead of the scrubbed header plane; and its sealed broker
 * arm identity ({@link recordedArmIdentityOf}), so the kernel's arm relations read the live arm as its replay does.
 * A WebSocket conversation that carried a browser sink nonce also says how it ended (`wsCommitCustody`): only the stored
 * browser sink reads it, and a capsule of an access-control round has no member for it.
 */
export function roundFactExchanges(
  core: ProveHostCore,
  state: RoundState,
): (RawFactExchangeInput &
  HostOrderFields & {
    readonly wireAuthCustody: WireAuthCustodyPlane
    readonly armIdentity: Readonly<HostArmIdentity>
    readonly absentAnonControls?: AbsentAnonControls
  })[] {
  const factLog = evidenceFactLog(core.evidence)
  const out = state.exchanges.map(ex => {
    const fact = factLog?.getExchange(ex.exchangeId)
    const conversation = wsCommitCustodyOf(fact, hostHopOf(ex)?.acceptance ?? null)
    const wsCommitCustody =
      conversation !== null && state.browserExecNonces.some(m => ex.usedHandles.includes(m.handle))
        ? conversation
        : null
    const wire = kernelWireCoreOf(ex, kernelBodySourceOf(fact))
    return {
      ...wire,
      pathAndQuery: ex.pathAndQuery,
      actorPersona: ex.actorPersona,
      // The hop's broker-attested credential header names (caller auth + persona vault, names only): a vault-injected
      // custom header is the principal's credential, never non-credential header-plane drift between two principals.
      attestedAuthHeaders: attestedAuthHeadersOf(fact),
      requestBody: wire.requestBody ?? null,
      ...kernelOrderOf({ kind: 'round_tick', state }, ex.exchangeId),
      wireAuthCustody: custodyInSession(ex, wireAuthCustodyPlane(factLog, fact, core.onCounter)),
      armIdentity: armIdentityInSession(ex, recordedArmIdentityOf(fact)),
      ...(wsCommitCustody ? { wsCommitCustody } : {}),
      ...(ex.absentAnonControls ? { absentAnonControls: ex.absentAnonControls } : {}),
      // A refusal the broker tagged as session loss must reach the kernel tagged: it denies nobody.
      ...sessionEvidenceTagsOf(ex),
    }
  })
  const plumbed = out.filter(f => f.wireAuthCustody.kind === 'projected').length
  if (plumbed > 0) core.onCounter?.(WIRE_AUTH_CUSTODY_PLUMBED_COUNTER, plumbed)
  return out
}

/** One host-ledger canary mint bound to the round exchange that carried it (every field host-attested). */
export interface HostCanaryMint extends MintedCanaryInput {
  readonly persona: string
  readonly mintExchangeId: string
  readonly mintSeq: number
}

/** Host canary ledger: every sent `victimCanary` bound to the first exchange (seq order) whose request carried its handle. */
export function roundMintedCanaries(state: RoundState): HostCanaryMint[] {
  const bySeq = [...state.exchanges].sort((a, b) => a.seq - b.seq)
  return state.canaries.flatMap((c): HostCanaryMint[] => {
    if (c.kind !== 'victimCanary') return []
    const carrier = bySeq.find(ex => ex.usedHandles.includes(c.handle))
    if (!carrier) return []
    return [
      {
        value: c.plaintext,
        persona: carrier.actorPersona,
        mintExchangeId: carrier.exchangeId,
        mintSeq: carrier.seq,
      },
    ]
  })
}
