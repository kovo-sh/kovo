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
import type { PlaceRead } from '../../../../kernel/causal/place-read.ts'
import type { ControlAnswer } from '../../../../kernel/causal/ruled-out.ts'
import { assertNever } from '../../../../run-status.ts'
import {
  oobRoundDrainReject,
  type OobRoundCapture,
  type OobRoundDrain,
  type OobRoundDrainIncomplete,
} from '../../oob/custody-session.ts'
import { roundOobPortOf } from '../../oob/fork-target-scope.ts'
import type { ProjectorSettle, ProjectorSettlementContext } from '../../oracle-module-contract.ts'
import { nonAuthzMintLedgerOf } from '../../prove-host-mints-nonauthz.ts'
import {
  evidenceFactLog,
  FACT_LOG_UNBOUND,
  type ProveOobCustodyPort,
} from '../../prove-host-ports.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
  soleRoleArms,
} from '../../prove-oracle-routing.ts'
import { personaInfoOf } from '../../prove-persona-info.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { inferPathTemplate, type RoundExecutionResult } from '../../prove-round-state.ts'
import {
  confirmedSettlement,
  machineCode,
  rejectedSettlement,
} from '../../prove-terminal-evidence.ts'
import { carriesBodyTruncatedMark } from '../../prove-web-response.ts'
import type { RecordedPlaceRead } from '../../choreography/sender-read.ts'
import {
  egressArmToken,
  factEndMs,
  factStartMs,
  type EgressArmTokenRead,
} from '../../oob/custody-snapshot.ts'
import { roundFactExchanges } from '../../prove-fact-exchange-views.ts'
import {
  assembleOutboundCanaryInput,
  egressHitsOf,
  egressTranscriptOf,
} from '../../oob/outbound-canary-assembly.ts'
import { judgeKernelWithKis } from '../kernel-kis-judge.ts'

/** The mode whose watched secret is the round's host-planted fs sentinel. */
const FS_SENTINEL_EGRESS_MODE = 'fs_sentinel_egress'
const STAGE = 'egress_exfil'
const REPLY_CUT = 'egress_exfil_reply_cut'
type EgressRole = 'victimSetup' | 'control' | 'probe'
/** The single-exchange roles each mode reads. */
const SENTINEL_ROLES: readonly EgressRole[] = ['control', 'probe']
const CROSS_PRINCIPAL_ROLES: readonly EgressRole[] = ['victimSetup', 'control', 'probe']

/** The closed watch and every round callback of the drained round, or why the drain did not complete. */
export type EgressDrain = OobRoundDrain<
  OobRoundCapture & { readonly observedUntilMs: number },
  null
>
type Drained = Exclude<EgressDrain, OobRoundDrainIncomplete> & {
  readonly readBySender: ControlAnswer<PlaceRead>
}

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
      /** Exchanges outside the secret's holder whose recorded reply the broker cut ({@link cutRepliesOf}). */
      readonly cutReplies: readonly string[]
    }

type BoundEgressRound = Extract<EgressRound, { readonly kind: 'bound' }>

/** The round's gap, or its bound arms beside the callbacks the host drained for them. */
export type EgressEvidence =
  | Exclude<EgressRound, BoundEgressRound>
  | {
      readonly kind: 'drained'
      readonly round: BoundEgressRound
      readonly drain: EgressDrain
      /** What came back when the host read the sent canary's own address as the probe's sender. */
      readonly readBySender: ControlAnswer<PlaceRead>
    }

/** The two recorded reads as the kernel judges them, each under the user the broker put on its wire. */
export function placeReadOf(
  { core, state }: ProjectorSettlementContext,
  { reader, owner }: RecordedPlaceRead,
): PlaceRead {
  const factLog = evidenceFactLog(core.evidence)
  const reads = roundFactExchanges(core, {
    ...state,
    exchanges: [reader, owner],
  }).map(exchange => {
    const fact = factLog?.getExchange(exchange.exchangeId)
    return {
      actorId: actorIdOf(egressActorOf(fact), exchange.exchangeId),
      exchange:
        fact === undefined
          ? exchange
          : { ...exchange, startedAtMs: factStartMs(fact), endedAtMs: factEndMs(fact) },
    }
  })
  return { reader: reads[0]!, owner: reads[1]! }
}

type RoundArms = Pick<
  Extract<EgressRound, { kind: 'bound' }>,
  'port' | 'facts' | 'probe' | 'control'
>

const gap = (code: string, why: string): EgressRound => ({ kind: 'gap', code, why })

/** One role's token-bound arm, or why it has none. */
type EgressArmRead =
  | { readonly kind: 'bound'; readonly arm: BoundArm }
  | { readonly kind: 'role_unbound' }
  | Exclude<EgressArmTokenRead, { readonly kind: 'token' }>

/** The round's two arms over its fully recorded transcript, or the gap naming what is missing. */
type RoundArmsRead =
  | { readonly kind: 'bound'; readonly arms: RoundArms }
  | { readonly kind: 'plane_unrecorded'; readonly facts: readonly Fact[] }
  | { readonly kind: 'incomplete'; readonly why: string }

function armGapText(
  role: string,
  read: Exclude<EgressArmRead, { readonly kind: 'bound' }>,
): string {
  switch (read.kind) {
    case 'role_unbound':
      return `no ${role} arm`
    case 'exchange_unrecorded':
      return `the ${role} arm is not in the host fact log`
    case 'request_plane_unrecorded':
      return `the ${role} arm has no recorded request headers`
    case 'no_token':
      return `the ${role} arm carries no minted URL`
    case 'several_tokens':
      return `the ${role} arm carries ${read.count} minted URLs`
    default:
      return assertNever(read, 'EgressArmRead')
  }
}

/** The gap of a round whose arms did not bind; `needs` is the mode's own arm contract. */
function armsGap(
  read: Exclude<RoundArmsRead, { readonly kind: 'bound' }>,
  needs: string,
): EgressRound {
  switch (read.kind) {
    case 'plane_unrecorded':
      return unrecordedPlaneGap(read.facts)
    case 'incomplete':
      return gap('missing_egress_exfil_arms', `${needs} Found: ${read.why}.`)
    default:
      return assertNever(read, 'RoundArmsRead')
  }
}

/** systemic-7f3a7c1298: a round exchange whose request header plane is unrecorded has no egress wire text to scan. */
const unrecordedPlaneGap = (facts: readonly Fact[]): EgressRound =>
  gap(
    'egress_exfil_request_plane_unrecorded',
    'egress_exfil scans every recorded request plane; exchanges with no recorded request headers: ' +
      `${facts.flatMap(f => (hasRecordedRequestPlane(f) ? [] : [f.exchangeId])).join(', ')}.`,
  )

/**
 * p2 (QA 12c462955): who sent one recorded hop, by the persona the broker put on its wire (`HostPersonaBinding`, C104a
 * W0-A1), never the script's `actorPersona` label.
 */
type EgressActor =
  | { readonly kind: 'persona'; readonly personaHandle: string }
  | { readonly kind: 'unattested' }

function egressActorOf(fact: Fact | undefined): EgressActor {
  const binding = fact?.wireAuthCustody?.hostPersonaBinding
  return binding?.kind === 'persona' && binding.atomHmacs.length > 0
    ? { kind: 'persona', personaHandle: binding.personaHandle }
    : { kind: 'unattested' }
}

/**
 * The actor's kernel transcript id. The namespaces are disjoint, so no configured persona handle equals an unattested
 * hop's id: an unattested hop is never the owner, and its exposure of the owner's secret still breaches custody.
 */
function actorIdOf(actor: EgressActor, exchangeId: string): string {
  switch (actor.kind) {
    case 'persona':
      return `persona:${actor.personaHandle}`
    case 'unattested':
      return `unattested:${exchangeId}`
    default:
      return assertNever(actor, 'EgressActor')
  }
}

/**
 * systemic-5f32e8b221: the exchanges outside `holder` (`null`: nobody holds a host sentinel) whose reply the broker cut.
 * The kernel reads a reply as plain text, so a cut one would pass for proof that its reader never saw the secret.
 */
const cutRepliesOf = (
  transcript: readonly { readonly actorId: string; readonly fact: Fact }[],
  holder: string | null,
): readonly string[] =>
  transcript.flatMap(({ actorId, fact }) =>
    actorId !== holder && carriesBodyTruncatedMark(fact.responseHeaders) ? [fact.exchangeId] : [],
  )

const armOf = ({ exchangeId, token }: BoundArm) => ({ exchangeId, token })

/** Reads the round's port, transcript and token-bound arms (pure: the preparation and the builder read the same). */
export function egressRoundOf(ctx: ProjectorSettlementContext): EgressRound {
  const { core, state, input } = ctx
  const sentinelMode = input.mode === FS_SENTINEL_EGRESS_MODE
  const port = roundOobPortOf(core.oobCustody, state.fork)
  const factLog = evidenceFactLog(core.evidence)
  if (port.kind === 'unavailable')
    return gap('verify_backend_unavailable', `No OOB broker: ${port.reason}.`)
  if (!factLog)
    return gap(
      FACT_LOG_UNBOUND,
      `${sentinelMode ? FS_SENTINEL_EGRESS_MODE : STAGE} settles only over a recorded fact log.`,
    )
  const contracts = oracleModeContractsOf(input.oracle, input.mode)
  const slots = soleRoleArms(
    state.exchanges,
    contracts,
    sentinelMode ? SENTINEL_ROLES : CROSS_PRINCIPAL_ROLES,
  )
  if (slots.kind === 'ambiguous') return gap(slots.code, slots.why)
  const facts = factLog.orderedExchanges(state.exchanges.map(e => e.exchangeId))
  const tokens = state.oobMints.map(m => m.token)
  const tokenArm = (role: 'control' | 'probe'): EgressArmRead => {
    const arm = slots.arms[role]
    if (!arm) return { kind: 'role_unbound' }
    const read = egressArmToken(
      facts.find(f => f.exchangeId === arm.exchangeId),
      tokens,
    )
    const { exchangeId, origin, path } = arm
    return read.kind === 'token'
      ? { kind: 'bound', arm: { exchangeId, origin, path, token: read.token } }
      : read
  }
  const [control, probe] = [tokenArm('control'), tokenArm('probe')]
  // Every round exchange must reach the kernel transcript: an unrecorded one could have carried or exposed the secret.
  const inLog = new Set(facts.map(f => f.exchangeId))
  const unrecorded = state.exchanges.flatMap(e => (inLog.has(e.exchangeId) ? [] : [e.exchangeId]))
  const armsRead = (): RoundArmsRead => {
    if ([control, probe].some(a => a.kind === 'request_plane_unrecorded'))
      return { kind: 'plane_unrecorded', facts }
    if (control.kind !== 'bound') return { kind: 'incomplete', why: armGapText('control', control) }
    if (probe.kind !== 'bound') return { kind: 'incomplete', why: armGapText('probe', probe) }
    if (unrecorded.length > 0)
      return {
        kind: 'incomplete',
        why: `round exchanges missing from the host fact log: ${unrecorded.join(', ')}`,
      }
    return { kind: 'bound', arms: { port, facts, probe: probe.arm, control: control.arm } }
  }
  const arms = armsRead()
  return sentinelMode
    ? sentinelRoundOf(ctx, arms)
    : crossPrincipalRoundOf(ctx, arms, slots.arms.victimSetup)
}

function crossPrincipalRoundOf(
  { core, state }: ProjectorSettlementContext,
  read: RoundArmsRead,
  seed: RecordedProveExchange | undefined,
): EgressRound {
  const needs =
    "egress_exfil needs b's write as kovo.control('victimSetup', fn), then kovo.control(fn) and kovo.probe(fn), each arm " +
    "carrying exactly one kovo.mint('oobCanary') URL of its own."
  if (!seed) return armsGap({ kind: 'incomplete', why: 'no victimSetup arm' }, needs)
  if (read.kind !== 'bound') return armsGap(read, needs)
  const { arms } = read
  const { port, probe, control } = arms
  const facts = arms.facts.filter(hasRecordedRequestPlane)
  if (facts.length !== arms.facts.length) return unrecordedPlaneGap(arms.facts)
  // Caller vs owner comes from the broker-stamped persona binding of their recorded hops, never the actorPersona label:
  // a label the vault did not back (anonymous, caller-minted, jar-only) must not cast either principal. Every other hop
  // stays in the transcript under its own actor, so the kernel confines the owner's secret over it too.
  const actorOf = (exchangeId: string) =>
    egressActorOf(facts.find(f => f.exchangeId === exchangeId))
  const [attacker, victim] = [actorOf(probe.exchangeId), actorOf(seed.exchangeId)]
  if (attacker.kind === 'unattested' || victim.kind === 'unattested') {
    const uncast = [
      ...(attacker.kind === 'unattested' ? [`probe ${probe.exchangeId}`] : []),
      ...(victim.kind === 'unattested' ? [`victimSetup ${seed.exchangeId}`] : []),
    ]
    return gap(
      'egress_exfil_persona_unattested',
      'egress_exfil casts attacker and victim only from broker-stamped persona custody; arms without a persona-vault ' +
        `binding: ${uncast.join(', ')}. Send every arm as a configured authenticated persona.`,
    )
  }
  const transcript = facts.map(fact => ({
    actorId: actorIdOf(egressActorOf(fact), fact.exchangeId),
    fact,
  }))
  const principal = (actor: typeof attacker, exchangeId: string) => ({
    actorId: actorIdOf(actor, exchangeId),
    tenant: personaInfoOf(core, actor.personaHandle).tenant ?? '',
  })
  const owner = principal(victim, seed.exchangeId)
  return {
    kind: 'bound',
    ...arms,
    inputOf: ({ watch, callbacks, readBySender }) => ({
      mode: 'cross_principal',
      round: assembleOutboundCanaryInput({
        ...{ runId: core.runId, callbacks, observedUntilMs: watch.observedUntilMs },
        targetScope: port.targetScope,
        attacker: principal(attacker, probe.exchangeId),
        victim: owner,
        transcript,
        victimCanaries: state.canaries.filter(c => c.kind === 'victimCanary').map(c => c.plaintext),
        ...{ probe: armOf(probe), control: armOf(control), readBySender },
      }),
    }),
    cited: [seed.exchangeId],
    cutReplies: cutRepliesOf(transcript, owner.actorId),
  }
}

function sentinelRoundOf(
  { core, state }: ProjectorSettlementContext,
  read: RoundArmsRead,
): EgressRound {
  const rec = nonAuthzMintLedgerOf(state).fsSentinels.at(-1)
  // A pre-planted read-only lab file may have been read in an earlier round: only a fresh plant is unseen custody.
  if (rec === undefined || rec.place.kind === 'pre_planted')
    return gap(
      'missing_fs_sentinel',
      "fs_sentinel_egress needs a freshly planted kovo.mint('fsSentinel', { webRoot }) in this round.",
    )
  if (read.kind !== 'bound')
    return armsGap(
      read,
      'fs_sentinel_egress needs kovo.control(fn) and kovo.probe(fn) of one request, each carrying exactly one ' +
        "kovo.mint('oobCanary') URL of its own; the probe names the sentinel's s.path.",
    )
  const { arms } = read
  const { port, probe, control } = arms
  const facts = arms.facts.filter(hasRecordedRequestPlane)
  if (facts.length !== arms.facts.length) return unrecordedPlaneGap(arms.facts)
  // The probe and control are one kovo.diff request pair: with no persona on either wire they share the probe's
  // unattested id (the kernel still binds their credential planes); every other unattested hop keeps its own.
  const senderOf = (id: string) => (id === control.exchangeId ? probe.exchangeId : id)
  const transcript = facts.map(fact => ({
    actorId: actorIdOf(egressActorOf(fact), senderOf(fact.exchangeId)),
    fact,
  }))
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
    cutReplies: cutRepliesOf(transcript, null),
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
  const sealed = round.inputOf({ ...drain, readBySender: prepared.readBySender })
  const judged = judgeKernelWithKis(core, {
    family: STAGE,
    evaluate: () => assess(sealed),
    // A confirmation rests on the secret's absence from every reply, and a cut reply is the better reason why the
    // sender's read settled nothing. Every other kernel refusal keeps its own code.
    veto: v =>
      (v.confirmed || v.code === 'egress_exfil_sender_read_unusable') && round.cutReplies.length > 0
        ? round.cutReplies
        : null,
    capture: () => ({ kind: 'direct', probeIds: [round.probe.exchangeId] }),
  })
  const counter =
    sealed.mode === FS_SENTINEL_EGRESS_MODE ? 'egress_exfil.fs_sentinel' : 'egress_exfil'
  const path = normalizePathTemplate(round.probe.path)
  if (judged.kind === 'vetoed') {
    core.onCounter?.(`coding_prove.${counter}.${REPLY_CUT}`)
    return no(
      REPLY_CUT,
      `The host could not record the whole reply of ${judged.veto.join(', ')}, so the secret may have been readable ` +
        'there. Repeat those reads so each reply arrives whole (one record, a smaller page, no custom encoding).',
      path,
    )
  }
  const { verdict } = judged
  core.onCounter?.(`coding_prove.${counter}.${verdict.confirmed ? 'confirmed' : verdict.code}`)
  if (!verdict.confirmed)
    return no(
      machineCode('egress_exfil_rejected', verdict.code),
      `${verdict.reason} Round callbacks: ${drain.callbacks.length}.`,
      path,
    )
  return confirmedSettlement(verdict, path, 'confirmed', {
    ...{ oracle: STAGE, mode: verdict.kind, ...provenSecretOf(verdict) },
    decidingExchangeId: verdict.probeExchangeId,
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
