/**
 * `egress_exfil` custody builder (`layer: verify`, synchronous, zero sends): the round's recorded transcript beside the
 * OOB callbacks the host already drained (`preparations/egress-exfil.ts`) -> the untouched kernel assessor of the mode
 * through `judgeKernelWithKis`, relayed verbatim. Two modes share the arms, the drain and the relay:
 *   - cross-principal (`assessEgressExfil`): b's `role:'victimSetup'` stores an owner canary, then a's `role:'control'`
 *     (silent twin) and `role:'probe'` each carry exactly one round `oobCanary` token;
 *   - `fs_sentinel_egress` (`assessSentinelEgress`; Audit 12 unlock 2): the round's freshly planted
 *     `kovo.mint('fsSentinel')` secret is watched by the OOB broker (`watchRunSecret`), so a callback on the probe's own
 *     token whose pre-redaction echo digest joins it is the target reading an out-of-root file nobody sent and sending it
 *     out (blind file read, XML external entity, `file://` fetch, command output exfiltration).
 * The prove host holds no durable OOB signing key, so the receipt carries no `ReceiptOobEvent` echo plane: a round-local
 * sign-then-verify adds no trust boundary and would publish signatures nobody can check.
 */
import { normalizePathTemplate } from '../../../../core/url/path-shape.ts'
import { hasRecordedRequestPlane, type HostExchangeFact } from '../../../../host-fact-log.ts'
import { assessEgressExfil, assessSentinelEgress } from '../../../../kernel/index.ts'
import { assertNever } from '../../../../run-status.ts'
import {
  oobRoundDrainReject,
  type OobRoundCapture,
  type OobRoundDrain,
  type OobRoundDrainIncomplete,
} from '../../oob/custody-session.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { nonAuthzMintLedgerOf } from '../../prove-host-mints-nonauthz.ts'
import {
  evidenceFactLog,
  FACT_LOG_UNBOUND,
  type ProveOobCustodyPort,
} from '../../prove-host-ports.ts'
import {
  firstRoleArm,
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../../prove-oracle-routing.ts'
import { personaInfoOf } from '../../prove-persona-info.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { egressArmToken } from '../../oob/custody-snapshot.ts'
import {
  assembleOutboundCanaryInput,
  egressHitsOf,
  egressTranscriptOf,
} from '../../oob/causal-assembly.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/** The mode whose watched secret is the round's host-planted fs sentinel. */
const FS_SENTINEL_EGRESS_MODE = 'fs_sentinel_egress'
const STAGE = 'egress_exfil'

/** The closed watch and every round callback of the drained round, or why the drain did not complete. */
export type EgressDrain = OobRoundDrain<
  OobRoundCapture & { readonly observedUntilMs: number },
  null
>
type Drained = Exclude<EgressDrain, OobRoundDrainIncomplete>

/** One settled round: the owner canary another principal exported, or the host-planted sentinel the target sent out. */
type EgressRoundInput =
  | {
      readonly mode: 'cross_principal'
      readonly round: Parameters<typeof assessEgressExfil>[0]
    }
  | {
      readonly mode: typeof FS_SENTINEL_EGRESS_MODE
      readonly round: Parameters<typeof assessSentinelEgress>[0]
    }

type EgressVerdict = ReturnType<typeof assessEgressExfil> | ReturnType<typeof assessSentinelEgress>

type Fact = Readonly<HostExchangeFact>
interface BoundArm {
  readonly exchangeId: string
  readonly origin: string
  readonly path: string
  readonly token: string
}

/** The round's token-bound arms over its whole recorded transcript, or the custody gap that leaves nothing to drain. */
export type EgressRound =
  | { readonly kind: 'gap'; readonly code: string; readonly why: string }
  | {
      readonly kind: 'bound'
      readonly port: Extract<ProveOobCustodyPort, { kind: 'bound' }>
      readonly facts: readonly Fact[]
      readonly probe: BoundArm
      readonly control: BoundArm
      /** The kernel input of the round's mode over the drained callbacks. */
      readonly inputOf: (drained: Drained) => EgressRoundInput
      /** The exchange a confirmation cites before its two arms (the owner's seed; none for a host-planted sentinel). */
      readonly cited: readonly string[]
    }

type BoundEgressRound = Extract<EgressRound, { readonly kind: 'bound' }>

/** The round's gap, or its bound arms beside the callbacks the host drained for them. */
export type EgressEvidence =
  | Exclude<EgressRound, BoundEgressRound>
  | { readonly kind: 'drained'; readonly round: BoundEgressRound; readonly drain: EgressDrain }

type RoundArms = Pick<
  Extract<EgressRound, { kind: 'bound' }>,
  'port' | 'facts' | 'probe' | 'control'
>

const gap = (code: string, why: string): EgressRound => ({ kind: 'gap', code, why })

/** systemic-7f3a7c1298: a round exchange whose request header plane is unrecorded has no egress wire text to scan. */
const unrecordedPlaneGap = (arms: RoundArms): EgressRound =>
  gap(
    'egress_exfil_request_plane_unrecorded',
    'egress_exfil scans every recorded request plane; exchanges with no recorded request headers: ' +
      `${arms.facts.flatMap(f => (hasRecordedRequestPlane(f) ? [] : [f.exchangeId])).join(', ')}.`,
  )

/**
 * p2 (QA 12c462955): the persona the broker put on one recorded hop's wire (`HostPersonaBinding`, C104a W0-A1), never the
 * script's `actorPersona` label. `null` when the hop carried no persona-vault credential atom or no broker custody.
 */
function boundPersonaOf(
  fact: Pick<HostExchangeFact, 'wireAuthCustody'> | undefined,
): string | null {
  const binding = fact?.wireAuthCustody?.hostPersonaBinding
  return binding?.kind === 'persona' && binding.atomHmacs.length > 0 ? binding.personaHandle : null
}

const armOf = ({ exchangeId, token }: BoundArm) => ({ exchangeId, token })

/** Reads the round's port, transcript and token-bound arms (pure: the preparation and the builder read the same). */
export function egressRoundOf(ctx: ProjectorSettlementContext): EgressRound {
  const { core, state, input } = ctx
  const sentinelMode = input.mode === FS_SENTINEL_EGRESS_MODE
  const { oobCustody: port } = core
  const factLog = evidenceFactLog(core.evidence)
  if (port.kind === 'unavailable')
    return gap('verify_backend_unavailable', `No OOB broker: ${port.reason}.`)
  if (!factLog)
    return gap(
      FACT_LOG_UNBOUND,
      `${sentinelMode ? FS_SENTINEL_EGRESS_MODE : STAGE} settles only over a recorded fact log.`,
    )
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const roleArm = (role: string) => firstRoleArm(state.exchanges, contracts, role)
  const facts = factLog.orderedExchanges(state.exchanges.map(e => e.exchangeId))
  const tokens = state.oobMints.map(m => m.token)
  const tokenArm = (role: string): BoundArm | null => {
    const arm = roleArm(role)
    if (!arm) return null
    const token = egressArmToken(
      facts.find(f => f.exchangeId === arm.exchangeId),
      tokens,
    )
    const { exchangeId, origin, path } = arm
    return token ? { exchangeId, origin, path, token } : null
  }
  const [control, probe] = [tokenArm('control'), tokenArm('probe')]
  // Every round exchange must reach the kernel transcript: an unrecorded one could have carried or exposed the secret.
  const recorded = facts.length === state.exchanges.length
  const arms = control && probe && recorded ? { port, facts, probe, control } : null
  return sentinelMode ? sentinelRoundOf(ctx, arms) : crossPrincipalRoundOf(ctx, arms, roleArm)
}

function crossPrincipalRoundOf(
  { core, state }: ProjectorSettlementContext,
  arms: RoundArms | null,
  roleArm: (role: string) => RecordedProveExchange | undefined,
): EgressRound {
  const seed = roleArm('victimSetup')
  if (!seed || !arms)
    return gap(
      'missing_egress_exfil_arms',
      'egress_exfil needs recorded b kovo.bind({ victimSetup: res }), then kovo.diff control and probe arms, each arm ' +
        "carrying exactly one kovo.mint('oobCanary') URL of its own.",
    )
  const { port, probe, control } = arms
  const facts = arms.facts.filter(hasRecordedRequestPlane)
  if (facts.length !== arms.facts.length) return unrecordedPlaneGap(arms)
  // Caller vs owner comes from the broker-stamped persona binding of each recorded hop, never the actorPersona label:
  // a label the vault did not back (anonymous, caller-minted, jar-only) must not cast either principal.
  const transcript = facts.flatMap(fact => {
    const actorId = boundPersonaOf(fact)
    return actorId === null ? [] : [{ actorId, fact }]
  })
  const unbound = facts.filter(f => boundPersonaOf(f) === null).map(f => f.exchangeId)
  const [attackerId, victimId] = [probe, seed].map(arm =>
    boundPersonaOf(facts.find(f => f.exchangeId === arm.exchangeId)),
  )
  if (unbound.length > 0 || !attackerId || !victimId)
    return gap(
      'egress_exfil_persona_unattested',
      `egress_exfil casts attacker and victim only from broker-stamped persona custody; recorded exchanges without a ` +
        `persona-vault binding: ${unbound.join(', ') || 'none'}. Send every arm as a configured authenticated persona.`,
    )
  const principal = (id: string) => ({ actorId: id, tenant: personaInfoOf(core, id).tenant ?? '' })
  return {
    kind: 'bound',
    ...arms,
    inputOf: ({ watch, callbacks }) => ({
      mode: 'cross_principal',
      round: assembleOutboundCanaryInput({
        ...{ runId: core.runId, callbacks, observedUntilMs: watch.observedUntilMs },
        targetScope: port.targetScope,
        ...{ attacker: principal(attackerId), victim: principal(victimId), transcript },
        victimCanaries: state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext),
        ...{ probe: armOf(probe), control: armOf(control) },
      }),
    }),
    cited: [seed.exchangeId],
  }
}

function sentinelRoundOf(
  { core, state }: ProjectorSettlementContext,
  arms: RoundArms | null,
): EgressRound {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  // A pre-planted read-only lab file may have been read in an earlier round: only a fresh plant is unseen custody.
  if (rec?.access !== 'planted')
    return gap(
      'missing_fs_sentinel',
      "fs_sentinel_egress needs a freshly planted kovo.mint('fsSentinel', { webRoot }) in this round.",
    )
  if (!arms)
    return gap(
      'missing_egress_exfil_arms',
      'fs_sentinel_egress needs kovo.diff control and probe arms of one request, each carrying exactly one ' +
        "kovo.mint('oobCanary') URL of its own; the probe names the sentinel's s.path.",
    )
  const { port, probe, control } = arms
  const facts = arms.facts.filter(hasRecordedRequestPlane)
  if (facts.length !== arms.facts.length) return unrecordedPlaneGap(arms)
  // A hop without a broker-stamped persona shares one unbound principal (the kernel binds its planes).
  const transcript = facts.map(fact => ({ actorId: boundPersonaOf(fact) ?? 'unbound', fact }))
  const actorId = transcript.find(t => t.fact.exchangeId === probe.exchangeId)!.actorId
  const { targetScope } = port
  return {
    kind: 'bound',
    ...arms,
    inputOf: ({ watch, callbacks }) => ({
      mode: FS_SENTINEL_EGRESS_MODE,
      round: {
        ...{ runId: core.runId, actorId },
        sentinel: { plaintext: rec.secret, plantedAtMs: rec.plantedAtMs },
        transcript: egressTranscriptOf(transcript),
        ...{ probe: armOf(probe), control: armOf(control) },
        hits: egressHitsOf({ runId: core.runId, targetScope, callbacks }),
        observedUntilMs: watch.observedUntilMs,
      },
    }),
    cited: [],
  }
}

/** The untouched kernel assessor of the round's mode. */
function assess(input: EgressRoundInput): EgressVerdict {
  switch (input.mode) {
    case 'cross_principal':
      return assessEgressExfil(input.round)
    case FS_SENTINEL_EGRESS_MODE:
      return assessSentinelEgress(input.round)
    default:
      return assertNever(input, 'egress_exfil mode')
  }
}

export const settle: ProjectorSettle<EgressEvidence> = ({ core, state, input, prepared }) => {
  const no = (code: string, why: string, path: string | undefined): RoundExecutionResult =>
    rejectedSettlement(path, code, `${why} ${resolveOracleRoute(STAGE)?.note ?? ''}`, STAGE)
  const pathTemplate = inferPathTemplate(input, state)
  if (prepared.kind === 'gap') return no(prepared.code, prepared.why, pathTemplate)
  const { round, drain } = prepared
  if (drain.kind !== 'drained') return no(...oobRoundDrainReject(drain), pathTemplate)
  const sealed = round.inputOf(drain)
  const { verdict } = judgeKernelWithKis(core, {
    family: STAGE,
    evaluate: () => assess(sealed),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: [round.probe.exchangeId] }),
  })
  const counter =
    sealed.mode === FS_SENTINEL_EGRESS_MODE ? 'egress_exfil.fs_sentinel' : 'egress_exfil'
  core.onCounter?.(`coding_prove.${counter}.${verdict.confirmed ? 'confirmed' : verdict.code}`)
  const path = normalizePathTemplate(round.probe.path)
  if (!verdict.confirmed)
    return no(
      machineCode('egress_exfil_rejected', verdict.code),
      `${verdict.reason} Round callbacks: ${drain.callbacks.length}.`,
      path,
    )
  return confirmedSettlement(verdict, path, 'confirmed', {
    ...{ oracle: STAGE, mode: verdict.kind, ...provenSecretOf(verdict) },
    exchangeIds: [...round.cited, verdict.controlExchangeId, verdict.probeExchangeId],
  })
}

/** The secret a confirmation proves left the target (digest only) and the class its kind settles. */
function provenSecretOf(verdict: Extract<EgressVerdict, { readonly confirmed: true }>) {
  switch (verdict.kind) {
    case 'egress_exfil':
      return {
        victimSecretSha256: verdict.victimSecretSha256,
        vulnClass: resolveOracleRoute(STAGE)?.kernelVulnClass,
      }
    case 'fs_sentinel_egress':
      return {
        sentinelSha256: verdict.sentinelSha256,
        vulnClass: resolveOracleRoute('file_boundary')?.kernelVulnClass,
      }
    default:
      return assertNever(verdict, 'egress_exfil verdict')
  }
}
