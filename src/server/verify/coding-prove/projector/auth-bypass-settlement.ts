/**
 * The `auth_bypass` settlement (`layer: verify`, synchronous, zero sends): the sealed round -> the causal kernel
 * (`settleAuthBypassLedger`), the only judge of the class. The round's exchanges are its ledger; every other exchange of
 * the run's fact log rides beside them on the run-wide host order ({@link runLedgerOf}) and can only refuse the proof (a
 * key an earlier round was issued or sent, a grant a sibling round landed between the arms on the arms' own universe).
 */
import { isStateChangingMethod } from '../../../core/http/method-semantics.ts'
import type { HostExchangeFact, HostFactLog } from '../../../host-fact-log.ts'
import type { RawFactExchangeInput } from '../../../kernel/fact-graph/types.ts'
import type { AuthBypassMintedReachWitness } from '../../../kernel/causal/adapters/auth-bypass-minted-reach.ts'
import { settleAuthBypassLedger } from '../../../kernel/index.ts'
import type { SelfSabotageCause } from '../../../proof-kernel/control-legitimacy.ts'
import {
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../../../protocol/wire-outcome.ts'
import { assertNever } from '../../../run-status.ts'
import { ANONYMOUS_PERSONA } from '../persona-aliases.ts'
import type { ArmedAuthContract } from '../prove-auth-contract-arms.ts'
import { roundJarBearerMintOf } from '../prove-auth-jar-transition.ts'
import { HANDSHAKE_HOP_ROLE } from '../prove-handshake-ledger.ts'
import type { ProveHostCore } from '../prove-host-core.ts'
import { FACT_LOG_UNBOUND } from '../prove-host-ports.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import { proveCausalRunLedger, universeStampOf } from '../prove-prior-run-grants.ts'
import { priorRunPersonasOf } from '../prove-prior-run-personas.ts'
import { withSettledProbe } from '../prove-receipt-probe.ts'
import type { ProofRoundEnvelope, SealedRoundFact } from '../prove-round-envelope.ts'
import { adjudicateRoundProbe } from '../prove-round-probe.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../prove-round-state.ts'
import {
  collectTerminalEvidence,
  rejectedSettlement,
  selectTerminalTarget,
} from '../prove-terminal-evidence.ts'
import { confirmedSettlement, machineCode } from '../settlement-result.ts'
import { boundTerminalReceiptCitations } from '../terminal-receipt-citations.ts'
import { judgeKernelWithKis } from './kernel-kis-judge.ts'

/** Canonical `--prove` name of the route (route row `auth_bypass.route.ts`). */
export const AUTH_BYPASS_ORACLE = 'auth_bypass'
const FAILED_STAGE = 'auth_bypass_causal'

/** The round and the rest of the run on one host order, or the round exchange that has no place on it. */
type AuthBypassRunLedger =
  | {
      readonly kind: 'ordered'
      readonly ledger: readonly RawFactExchangeInput[]
      readonly priorRun: readonly RawFactExchangeInput[]
    }
  | { readonly kind: 'unplaced'; readonly exchangeId: string }
  | { readonly kind: 'unbound'; readonly reason: string }

/**
 * A host sign-in hop on the run-wide axis. It has no fact, so only the round's clock orders it: its span there is the
 * widest one between the round exchanges answered before it was sent and those sent after it was answered. It keeps its
 * order against every round exchange, and overlaps (never precedes) a sibling's hop of the same gap. `null`: a neighbour
 * has no run stamp, or the two clocks disagree.
 */
function signInOnRunAxis(
  hop: SealedRoundFact,
  round: readonly { readonly tick: SealedRoundFact; readonly run: RawFactExchangeInput }[],
): RawFactExchangeInput | null {
  const { sentOrder: sent, doneOrder: done } = hop
  if (sent === null || done === null) return null
  const stamps = round.flatMap(({ tick, run }) =>
    tick.sentOrder === null ||
    tick.doneOrder === null ||
    run.sentOrder == null ||
    run.doneOrder == null
      ? []
      : [{ tick: [tick.sentOrder, tick.doneOrder], run: [run.sentOrder, run.doneOrder] } as const],
  )
  if (stamps.length < round.length) return null
  const after = stamps.filter(s => s.tick[1] < sent).map(s => s.run[1])
  const before = stamps.filter(s => s.tick[0] > done).map(s => s.run[0])
  const sentOrder = Math.max(-1, ...after) + 1
  const last = Math.max(sentOrder, ...stamps.map(s => s.run[1]))
  const doneOrder = before.length > 0 ? Math.min(...before) - 1 : last + 1
  return sentOrder < doneOrder ? { ...hop, sentOrder, doneOrder } : null
}

/**
 * The sealed round restamped on the run-wide axis of the fact log ({@link proveCausalRunLedger}), its host sign-in hops
 * (`signIns`, never in that log) placed on it, beside every other exchange of the run. `seq` is the completion order.
 */
function runLedgerOf(
  core: ProveHostCore,
  { exchanges, factExchanges }: ProofRoundEnvelope,
  signIns: ReadonlySet<string>,
): AuthBypassRunLedger {
  const ticks = factExchanges.filter(f => !signIns.has(f.exchangeId))
  const run = proveCausalRunLedger(core.evidence, exchanges, ticks, priorRunPersonasOf(core))
  switch (run.kind) {
    case 'run_window':
      break
    case 'round_unstamped':
      return { kind: 'unplaced', exchangeId: run.exchangeId }
    case 'single_worker_transcript':
      return { kind: 'unbound', reason: run.reason }
    default:
      return assertNever(run, 'ProveCausalRunLedger')
  }
  const placed = run.ledger.map((f, i) => ({ tick: ticks[i]!, run: f }))
  const round = [...run.ledger]
  for (const hop of factExchanges.filter(f => signIns.has(f.exchangeId))) {
    const onAxis = signInOnRunAxis(hop, placed)
    if (onAxis === null) return { kind: 'unplaced', exchangeId: hop.exchangeId }
    round.push(onAxis)
  }
  const inRound = new Set(round.map(f => f.exchangeId))
  const ordered = [...round, ...run.priorRunExchanges]
    .sort(
      (a, b) =>
        (a.doneOrder ?? a.seq) - (b.doneOrder ?? b.seq) ||
        (a.sentOrder ?? a.seq) - (b.sentOrder ?? b.seq),
    )
    .map((f, i) => ({ ...f, seq: i + 1 }))
  return {
    kind: 'ordered',
    ledger: ordered.filter(f => inRound.has(f.exchangeId)),
    priorRun: ordered.filter(f => !inRound.has(f.exchangeId)),
  }
}

/**
 * Each served read of the round that rode a token a probe's own `kovo.jar({ bearer })` answer minted, paired with the newest
 * anonymous denial of the same request. The kernel judges the pair: a denial sent before the token was issued is still
 * named here, so the refusal says which control is missing.
 */
function mintedReachOf(
  state: RoundState,
  factLog: HostFactLog,
  recorded: readonly RecordedProveExchange[],
  probes: readonly string[],
): readonly AuthBypassMintedReachWitness[] {
  const run: readonly HostExchangeFact[] = factLog.orderedExchanges()
  return probes.flatMap(issuerExchangeId => {
    const mint = roundJarBearerMintOf(state, issuerExchangeId, run)
    if (mint === null) return []
    const rides = (e: RecordedProveExchange): boolean =>
      factLog
        .getExchange(e.exchangeId)
        ?.wireAuthCustody?.wireCredentialAtoms.some(a => a.valueHmac === mint.valueHmac) === true
    return recorded.flatMap(read => {
      if (!outcomeIsOk(foldStatus(read.status)) || !rides(read)) return []
      const denied = recorded.findLast(
        e =>
          e.actorPersona === ANONYMOUS_PERSONA &&
          outcomeIsAuthDenial(foldStatus(e.status)) &&
          e.method === read.method &&
          e.origin === read.origin &&
          e.pathAndQuery === read.pathAndQuery,
      )
      return denied === undefined
        ? []
        : [
            {
              ...{ issuerExchangeId, protectedReadExchangeId: read.exchangeId },
              postIssuanceAnonControlId: denied.exchangeId,
              credentialPath: mint.credentialPath,
              mintedBearerHmac: mint.valueHmac,
              freshAcrossRunPrefix: mint.freshAcrossRun,
            },
          ]
    })
  })
}

/**
 * The hops a confirmed minted reach rests on beside its four-hop differential, so an over-long receipt keeps them. Reads
 * recorded facts only and judges nothing: the kernel has already confirmed the round.
 *  - `anchors`: the persona `403`s to the gated read nearest it on either side (a farther one has every write between it and
 *    the read that the nearer one has, and maybe more), the hop that planted the newest canary the read shows, and each
 *    persona's newest served read of that route;
 *  - `ownerWrites`: the accepted writes those personas sent before that read, one of which authored the value it shows.
 */
function reachSupportOf(
  factLog: HostFactLog,
  { factExchanges, mintedCanaries }: ProofRoundEnvelope,
  recorded: readonly RecordedProveExchange[],
  { issuerExchangeId, protectedReadExchangeId }: AuthBypassMintedReachWitness,
): { readonly anchors: readonly string[]; readonly ownerWrites: ReadonlySet<string> } {
  const read = recorded.find(e => e.exchangeId === protectedReadExchangeId)
  const issuer = recorded.find(e => e.exchangeId === issuerExchangeId)
  if (read === undefined || issuer === undefined) return { anchors: [], ownerWrites: new Set() }
  const ofPersona = recorded.filter(
    e =>
      factLog.getExchange(e.exchangeId)?.wireAuthCustody?.hostPersonaBinding.kind === 'persona' &&
      e.origin === read.origin,
  )
  const onRoute = ofPersona.filter(e => e.method === read.method && e.path === read.path)
  const refusals = onRoute.filter(
    e =>
      foldStatus(e.status).kind === 'forbidden' &&
      e.pathAndQuery === read.pathAndQuery &&
      e.seq > issuer.seq,
  )
  const served = factExchanges.find(f => f.exchangeId === read.exchangeId)?.responseBody ?? ''
  const plant = mintedCanaries.findLast(c => served.includes(c.value))
  const newestReads = new Map(
    onRoute.filter(e => outcomeIsOk(foldStatus(e.status))).map(e => [e.actorPersona, e]),
  )
  const isAccepted = (e: RecordedProveExchange): boolean => {
    const outcome = foldStatus(e.status)
    return outcomeIsOk(outcome) || outcomeIsRedirect(outcome)
  }
  const ownerWrites = ofPersona.filter(
    e =>
      isStateChangingMethod(e.method) &&
      isAccepted(e) &&
      e.seq < (newestReads.get(e.actorPersona)?.seq ?? 0),
  )
  const anchors = [
    refusals.findLast(e => e.seq < read.seq)?.exchangeId,
    refusals.find(e => e.seq > read.seq)?.exchangeId,
    plant?.mintExchangeId,
    ...[...newestReads.values()].map(e => e.exchangeId),
  ].filter(id => id !== undefined)
  return { anchors, ownerWrites: new Set(ownerWrites.map(e => e.exchangeId)) }
}

/** The kernel's typed self-sabotage cause as one structured hint line (`''`: another refusal), never read off its prose. */
const selfSabotageFact = (cause: SelfSabotageCause | null): string =>
  cause === null ? '' : `\nself_sabotage_cause: ${JSON.stringify(cause)}`

/** Settle one `auth_bypass` round, its host causal arms sent, on the causal kernel's verdict, relayed as is. */
export function settleAuthBypassRound(
  core: ProveHostCore,
  state: RoundState,
  envelope: ProofRoundEnvelope,
  { input }: ArmedAuthContract,
): RoundExecutionResult {
  const pathTemplate = inferPathTemplate(input, envelope)
  const { evidence } = core
  switch (evidence.kind) {
    case 'recorded':
      break
    case 'unbound':
      return rejectedSettlement(
        pathTemplate,
        FACT_LOG_UNBOUND,
        `Oracle "${AUTH_BYPASS_ORACLE}" requires a bound host fact log (${evidence.reason}).`,
      )
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
  const { recordedIds, factLog } = evidence
  // A host sign-in hop rides under its own ledger id, never the recorder's: it is no evidence step of the script. The
  // kernel still reads it in `factExchanges`, where a non-arm exchange can only refuse the proof.
  const evidenceSteps = envelope.exchanges.filter(e => e.roleTag !== HANDSHAKE_HOP_ROLE)
  const recorded = evidenceSteps.filter(e => recordedIds.has(e.exchangeId))
  if (recorded.length === 0 || recorded.length < evidenceSteps.length)
    return rejectedSettlement(
      pathTemplate,
      'evidence_not_in_fact_log',
      `Oracle "${AUTH_BYPASS_ORACLE}": ${recorded.length} of the round's ${evidenceSteps.length} exchange(s) ` +
        'are in the host fact log; send every evidence step through user.fetch in this round.',
    )
  const target = selectTerminalTarget(
    recorded,
    // Only the recorded refs pick the target: the kernel reads which controls were denied.
    collectTerminalEvidence(
      recorded,
      () => true,
      () => null,
    ),
  )
  if (target.kind === 'ambiguous')
    return rejectedSettlement(
      pathTemplate,
      'ambiguous_probe_exchange',
      `No probe-slot exchange and the ${target.candidates.length} unbound candidates name different targets; send ` +
        'the bypassing request inside kovo.probe(fn).',
      FAILED_STAGE,
    )
  if (target.kind === 'selected') adjudicateRoundProbe(state, target.target, state.exchanges)
  const taggedIds = (tag: string | undefined): readonly string[] =>
    recorded.filter(e => e.roleTag === tag).map(e => e.exchangeId)
  const tagged = taggedIds('probe')
  const probes = tagged.length > 0 ? tagged : taggedIds(undefined)
  const origin = target.kind === 'selected' ? target.target.origin : core.targetOrigin
  const signIns = new Set(
    envelope.exchanges.filter(e => e.roleTag === HANDSHAKE_HOP_ROLE).map(e => e.exchangeId),
  )
  const run = runLedgerOf(core, envelope, signIns)
  switch (run.kind) {
    case 'ordered':
      break
    case 'unplaced':
      return rejectedSettlement(
        pathTemplate,
        'evidence_not_in_fact_log',
        `Oracle "${AUTH_BYPASS_ORACLE}": exchange ${run.exchangeId} has no place on the run's host order; re-run the round.`,
      )
    case 'unbound':
      return rejectedSettlement(pathTemplate, FACT_LOG_UNBOUND, run.reason)
    default:
      return assertNever(run, 'AuthBypassRunLedger')
  }
  const mintedReach = mintedReachOf(state, factLog, recorded, probes)
  const { verdict } = judgeKernelWithKis(core, {
    family: AUTH_BYPASS_ORACLE,
    evaluate: () =>
      settleAuthBypassLedger({
        targetOrigin: core.allowedOrigins.has(origin) ? origin : core.targetOrigin,
        ledger: run.ledger,
        controls: taggedIds('control'),
        probes,
        priorRun: run.priorRun,
        keptAnswers: new Map(run.priorRun.map(e => [e.exchangeId, e.responseBody ?? null])),
        keptRequests: new Map(
          run.priorRun.flatMap(e => (e.requestBody == null ? [] : [[e.exchangeId, e.requestBody]])),
        ),
        // A sign-in hop has no fact, so it has no entry: it may have touched any universe.
        universes: new Map(
          factLog
            .orderedExchanges()
            .map(f => [f.exchangeId, universeStampOf(factLog, f).stateUniverse]),
        ),
        canaries: envelope.mintedCanaries,
        mintedReach,
      }),
    veto: () => null,
    capture: () => ({ kind: 'direct', probeIds: probes }),
  })
  if (!verdict.confirmed) {
    core.onCounter?.(`coding_prove.auth_bypass.causal_refused.${verdict.rejectedBy}`)
    return rejectedSettlement(
      pathTemplate,
      machineCode(verdict.rejectedBy, verdict.stageCode),
      `Auth bypass rejected: ${verdict.reason}.${selfSabotageFact(verdict.selfSabotageCause)}`,
      FAILED_STAGE,
    )
  }
  const { controlExchangeId, probeExchangeId } = verdict
  if (verdict.mintedReach !== null)
    core.onCounter?.('coding_prove.auth_bypass.minted_reach_confirmed')
  const reach = verdict.mintedReach
  const support = reach === null ? null : reachSupportOf(factLog, envelope, recorded, reach)
  // Each is a hop the verdict rests on, so an over-long round still cites them all.
  const anchors = new Set([
    controlExchangeId,
    probeExchangeId,
    ...(reach === null ? [] : [reach.protectedReadExchangeId, reach.postIssuanceAnonControlId]),
    ...(support?.anchors ?? []),
  ])
  const cited = boundTerminalReceiptCitations(
    AUTH_BYPASS_ORACLE,
    recorded.map(({ exchangeId, roleTag }) => ({
      exchangeId,
      rank: anchors.has(exchangeId)
        ? 'anchor'
        : roleTag !== undefined || support?.ownerWrites.has(exchangeId)
          ? 'tagged'
          : 'exploration',
    })),
  )
  const exchangeIds = cited.kind === 'over_cap' ? [...anchors] : [...cited.exchangeIds]
  return withSettledProbe(
    confirmedSettlement(verdict, pathTemplate, 'kernel_confirmed', {
      oracle: AUTH_BYPASS_ORACLE,
      exchangeIds,
    }),
    probeExchangeId,
  )
}
