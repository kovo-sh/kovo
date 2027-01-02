/**
 * Gate-6 dynamic retest of a confirmed `coding-prove` finding: re-execute its `PersistedProveArtifact` through a
 * fresh `CodingProveHost` against the (patched) target. The host mints fresh custody every round (the artifact holds
 * no minted value), and the untouched kernel settles both rounds exactly as at confirmation.
 *
 * Verdicts are fail closed: `fixed` is returned ONLY when the script ran cleanly, the kernel refuted Round 1, AND the
 * refutation is not absence over an open stream: every hop's capture reached its end (`complete_eof`: a `kovo.ws`
 * conversation the server closed or completed, an untruncated `kovo.http` body) OR the unpatched baseline's differential
 * positive control reproduced (`RetestPositiveControl`). Otherwise the refutation is `retest_stream_horizon_open`.
 * The refutation also needs same-persona liveness: every credentialed persona the target answered `401`, or redirected
 * to its login page, also got a `2xx` (an accepted WebSocket upgrade) of its own, and no hop was throttled (`429`); else `retest_persona_unanswered`
 * / `retest_rate_limited` (a dead session or a rate limiter is never a fix, but for a request-limit proof: `isLimitRefusal`).
 * There, the limit must have answered this retest before it refused it, and a sign-in limit must belong to the guessed account
 * (`limitDoubtOf`).
 * Uploaded code the app kept and did not run (`uploadedInputOf`) is `fixed` only after a second round shows the same.
 * A universal proof's finding is judged on the claims it holds (`settledClaims`): a sibling claim's confirmation never
 * reproduces it, and a finding that holds several is `fixed` only when the round refuted every one of them.
 * An SQL round the retest could not re-probe for statement containment (no DB statement journal in a trial lab) was
 * judged by its response windows alone: its refutation is `retest_statement_journal_unavailable` unless those same windows
 * confirmed the finding (`queryEvidence`) or the unpatched baseline reproduced under them (a blind sink confirmed by its
 * journal refutes them while unpatched). Likewise a finding confirmed on the lab DB's row snapshots
 * (`confirmingLabPlanes`): its refutation is `retest_db_evidence_unavailable` unless that baseline reproduced. A retest
 * that had no anti-forgery token where the scan sent one is `retest_anti_forgery_token_missing` (`antiForgeryGapOf`).
 * A script / transport / timeout error, a Round-2 divergence after a confirmed Round 1, a premise-gap, glue-class (a
 * non-2xx owner setup included) or unclassified rejection, an unroutable oracle, an invalid artifact, a
 * `redacted_display_only` artifact (custody changed a replay input) or persona-binding drift are all `inconclusive`. The retest's
 * fact-log custody, role-denial witnesses, kernel and session disposal are REQUIRED ports: an `unbound` evidence binding
 * settles terminal rounds as glue `fact_log_unbound` (inconclusive), never a refutation (false `fixed`).
 */
import { EXCHANGE_ID_HEADER } from '../../boundary/egress/gateway-headers.ts'
import { egressUniverseOf } from '../../core/ids/exchange-universe.ts'
import { liveHostRuntime } from '../../core/fx/host-runtime.ts'
import { isProbeRefusalCode } from '../../core/coverage/prove-outcome-classifier.ts'
import type {
  ProofScriptOutcome,
  RuntimeWireRequestAttestation,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { SettledProofClaim } from '../../core/ports/kovo-scan-runtime-proof.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../leads/reject-lattice.ts'
import {
  checkPersistedProveArtifactVersion,
  type PersistedProveArtifact,
  type ProveArtifactLabPlane,
} from './prove-artifact.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
  type CodingProvePersonaInfo,
} from './prove-host.ts'
import { roundEphemeralJarSessionKeys } from '../../boundary/transport/broker-jar-csrf-preflight.ts'
import type { Grant, RequestBroker } from '../../boundary/transport/broker.ts'
import type { BrokerWebsocketResult } from '../../boundary/transport/broker-ws.ts'
import type { GraphqlWsEnd } from '../../boundary/transport/ws-broker.ts'
import { RUNTIME_PROVE_WS_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark, type StreamCaptureExtent } from '../../core/http/stream-horizon.ts'
import { roundSessionBrokerHandle } from '../../broker-session-isolation.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import {
  antiForgeryGapOf,
  type RetestDoubt,
  type RetestHop,
} from '../replay/retest-broker-request.ts'
import {
  isGuessLimitCode,
  isLimitRefusal,
  isRequestLimitReachedHere,
} from './retest-limit-refusal.ts'
import { signInLimitDoubtOf, type SentRequest } from './retest-sign-in-limit.ts'
import {
  hopAnswerOf,
  operationOf,
  personaLivenessOf,
  type RetestHopAnswer,
  type RetestPersonaLiveness,
} from './retest-persona-liveness.ts'
import { isUniversalProveOracle } from './kovo-run-grammar.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import type { ProveWebsocketPort } from './prove-host-core.ts'
import type { ProveSessionEnd } from './prove-host-ports.ts'
import { TRUE_ARM_ERROR } from './prove-mutated-input-refusal.ts'
import { STATEMENT_PROBE_UNJOURNALED_COUNTER } from './prove-statement-probe.ts'
import { ProveWsRequestError, type CodingProveWsSend } from './prove-ws-external.ts'
import { sendRecordedWsConversation } from './prove-ws-fact.ts'
import { NO_REDEEMED_TOKEN_BROKER } from './prove-redeemed-token-custody.ts'

export type ProveScriptRetestVerdict = 'reproduced' | 'fixed' | 'inconclusive'

export interface ProveScriptRetestResult {
  readonly verdict: ProveScriptRetestVerdict
  readonly reasonCode: string
  /** The host's settled 2-round outcome; `null` when the retest refused to run (invalid artifact / drift). */
  readonly settled: ProofScriptOutcome | null
}

/** The retest's prove-host wiring (the target's single-hop recording send, current run personas, explicit ports). */
export interface RetestProveScriptDeps {
  readonly runId: string
  /** Records every hop into `evidence`'s fact log (see `bindRecordedEvidence`). */
  readonly send: CodingProveHostOptions['send']
  readonly personas: readonly CodingProvePersonaInfo[]
  /** Defaults to the artifact's `targetOrigin` alone. */
  readonly allowedOrigins?: readonly string[]
  readonly evidence: CodingProveHostOptions['evidence']
  readonly getRoleDenialWitnesses: CodingProveHostOptions['getRoleDenialWitnesses']
  readonly kernel: CodingProveHostOptions['kernel']
  readonly endSession: CodingProveHostOptions['endSession']
  /** The trial lab's source workspace for host AST witnesses (signed-URL handler). */
  readonly sourceRepo: CodingProveHostOptions['sourceRepo']
  /** The lab's brokered `kovo.ws` port ({@link brokerRetestWebsocketPort}); `unavailable` fails `kovo.ws` closed. */
  readonly sendWebsocket: ProveWebsocketPort
  /**
   * The unpatched baseline's differential positive control: the only way a refutation over an open stream, or made
   * without a lab DB plane the finding rests on, is `fixed`.
   */
  readonly positiveControl: RetestPositiveControl
  readonly onCounter?: (name: string, delta?: number) => void
  /** Per-round timeout (host default when absent). */
  readonly timeoutMs?: number
}

/**
 * The unpatched baseline's differential positive control: `unpatched_reproduced` = the same artifact reproduced on the
 * unpatched lab (its kernel reason code); `none` = no baseline round backs this retest (the reason says why).
 */
export type RetestPositiveControl =
  | { readonly kind: 'unpatched_reproduced'; readonly reasonCode: string }
  | { readonly kind: 'none'; readonly reason: string }

type CutExtent = Extract<StreamCaptureExtent, { readonly kind: 'cut' }>
const COMPLETE: StreamCaptureExtent = Object.freeze({ kind: 'complete_eof' })
const cutBy = (by: CutExtent['by']): CutExtent => Object.freeze({ kind: 'cut', by })

/**
 * The extent a GraphQL-over-WS end decides by itself; `null` when the socket facts decide (the subscription never ran,
 * or stopped on an error, so only a server close frame shows its end). Read before `closeCode`: a server also answers
 * the client's own close (a deadline, a client stop) with a close frame.
 */
function graphqlWsExtentOf(end: GraphqlWsEnd): StreamCaptureExtent | null {
  switch (end.kind) {
    case 'server_complete':
      return COMPLETE
    case 'client_stop':
      return cutBy('event_budget')
    case 'cut':
      return cutBy(end.by)
    case 'server_error':
    case 'connection_error':
    case 'socket_closed':
    case 'not_started':
      return null
    default:
      return assertNever(end, 'GraphqlWsEnd')
  }
}

/**
 * A `kovo.ws` conversation's extent (`core/http/stream-horizon.ts`): a refused upgrade is a whole server answer; an
 * accepted one reached its end only when the server closed it (close frame) or completed the GraphQL-over-WS operation.
 * A broker capture cut is `broker_cut_mark` (or the bound a GraphQL-over-WS end names), an errored conversation
 * `transport_error`, and one the server never ended stopped at the host's `duration_window`: absence observed on any cut
 * attests nothing.
 */
function wsStreamExtent(res: BrokerWebsocketResult): StreamCaptureExtent {
  const ended = res.graphqlWs === null ? null : graphqlWsExtentOf(res.graphqlWs.end)
  if (ended?.kind === 'cut') return ended
  if (res.captureTruncated) return cutBy('broker_cut_mark')
  if (res.error !== null) return cutBy('transport_error')
  if (!res.connected) return res.upgradeStatus !== null ? COMPLETE : cutBy('transport_error')
  return ended ?? (res.closeCode !== null ? COMPLETE : cutBy('duration_window'))
}

/**
 * Taps every retest hop's stream extent and liveness answer (the recorded send + `kovo.ws` port the retest host
 * dispatches through).
 */
function streamHorizonTap(send: CodingProveHostOptions['send'], ws: ProveWebsocketPort) {
  const open: CutExtent[] = []
  const hops: RetestHopAnswer[] = []
  const sent: SentRequest[] = []
  const wires: { readonly exchangeId: string; readonly wire: RuntimeWireRequestAttestation }[] = []
  const tapped: CodingProveHostOptions['send'] = async (persona, req, signal, custody) => {
    const res = await send(persona, req, signal, custody)
    if (carriesBrokerCutMark(res.headers)) open.push(cutBy('broker_cut_mark'))
    if (res.wireRequest)
      wires.push({
        exchangeId: headerCI(res.headers, EXCHANGE_ID_HEADER),
        wire: res.wireRequest,
      })
    const { origin, pathname, search } = new URL(req.url)
    const { method, headers = {} } = req
    const { status } = res
    const exchangeId = headerCI(res.headers, EXCHANGE_ID_HEADER)
    const target = { origin, method, path: `${pathname}${search}` }
    sent.push({ exchangeId, operation: operationOf(target), persona, req, status })
    hops.push(
      hopAnswerOf(
        exchangeId,
        persona,
        { ...target, headers },
        { status, headers: res.headers },
        status >= 200 && status <= 299,
      ),
    )
    return res
  }
  const websocket = ((): ProveWebsocketPort => {
    switch (ws.kind) {
      case 'bound': {
        const inner = ws.send
        const tap: CodingProveWsSend = async (
          persona,
          req,
          quiesce,
          eventId,
          round,
          forkDial,
          caller,
        ) => {
          const res = await inner(persona, req, quiesce, eventId, round, forkDial, caller)
          const extent = wsStreamExtent(res)
          if (extent.kind === 'cut') open.push(extent)
          const { origin, pathAndQuery: path, requestHeaders, upgradeStatus: status } = res
          hops.push(
            hopAnswerOf(
              null,
              persona,
              { origin, method: 'GET', path, headers: requestHeaders },
              status === null ? null : { status, headers: res.upgradeHeaders },
              res.connected,
            ),
          )
          return res
        }
        return { kind: 'bound', send: tap }
      }
      case 'unavailable':
        return ws
      default:
        return assertNever(ws, 'ProveWebsocketPort')
    }
  })()
  return {
    send: tapped,
    websocket,
    openHorizons: (): readonly CutExtent[] => open,
    liveness: (limitedId: string | null) => personaLivenessOf(hops, limitedId),
    /** The requests of the round that rejected the proof to the operation of `exchangeId`, in order. */
    sameOperation: (
      { timeline = [] }: ProofScriptOutcome,
      exchangeId: string | null,
    ): readonly SentRequest[] => {
      const operation = sent.find(s => s.exchangeId === exchangeId)?.operation
      return timeline.flatMap(hop =>
        sent.filter(s => s.exchangeId === hop.exchangeId && s.operation === operation),
      )
    },
    /** The requests of the round that rejected the proof, each with what the broker put on the wire. */
    roundHops: ({ timeline = [] }: ProofScriptOutcome): readonly RetestHop[] =>
      timeline.flatMap(({ exchangeId, persona, method, status }) =>
        wires
          .filter(w => w.exchangeId === exchangeId)
          .map(({ wire }) => ({ persona, method, status, wire })),
      ),
  }
}

/**
 * A kernel refutation is `fixed` only over a live retest ({@link RetestPersonaLiveness}): a throttled hop or a
 * credentialed persona the patched target never answered `2xx` is `inconclusive`, whatever the kernel refuted.
 */
function admitLiveRefutation(
  refuted: { verdict: ProveScriptRetestVerdict; reasonCode: string },
  liveness: RetestPersonaLiveness,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): { verdict: ProveScriptRetestVerdict; reasonCode: string } {
  if (refuted.verdict !== 'fixed') return refuted
  switch (liveness.kind) {
    case 'live':
      return refuted
    case 'rate_limited':
    case 'persona_unanswered':
      onCounter?.(`retest.prove_script.liveness.${liveness.kind}`)
      return { verdict: 'inconclusive', reasonCode: `retest_${liveness.kind}` }
    default:
      return assertNever(liveness, 'RetestPersonaLiveness')
  }
}

/**
 * Why the limit that refused a request-limit proof is no repair (`null`: it is one). `limited`: the round's requests of the
 * limited operation. The sibling claims of a finding count too: one `429` may have refused several.
 */
async function limitDoubtOf(
  { reasonCode = '', candidateRejects = [] }: ProofScriptOutcome,
  limited: readonly SentRequest[],
  deps: RetestProveScriptDeps,
): Promise<RetestDoubt | null> {
  const codes = [reasonCode, ...candidateRejects.map(r => r.reasonCode)]
  if (!codes.some(isGuessLimitCode))
    return isRequestLimitReachedHere(limited) ? null : 'retest_limit_used_up_before'
  const { send, endSession, personas, onCounter, timeoutMs } = deps
  const doubt = await signInLimitDoubtOf({
    ...{ signIns: limited, send, endSession, personas, timeoutMs },
    ...(onCounter ? { onCounter } : {}),
  })
  return doubt === null ? null : `retest_limit_${doubt}`
}

/**
 * A kernel refutation is `fixed` only when no hop's stream stayed open, or the unpatched baseline's positive control
 * reproduced; absence observed on an open stream (truncated capture, conversation the server never ended) is not a fix.
 */
function admitRefutation(
  refuted: { verdict: ProveScriptRetestVerdict; reasonCode: string },
  open: readonly CutExtent[],
  control: RetestPositiveControl,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): { verdict: ProveScriptRetestVerdict; reasonCode: string } {
  if (refuted.verdict !== 'fixed' || open.length === 0) return refuted
  switch (control.kind) {
    case 'unpatched_reproduced':
      onCounter?.('retest.prove_script.fixed_by_positive_control')
      return refuted
    case 'none':
      onCounter?.(`retest.prove_script.stream_horizon.${open[0]!.by}`)
      return { verdict: 'inconclusive', reasonCode: 'retest_stream_horizon_open' }
    default:
      return assertNever(control, 'RetestPositiveControl')
  }
}

/**
 * The lab DB planes this retest needed and could not read. `statement_journal`: a statement probe found no journal, and
 * the finding is not known to show on its response windows. `db_snapshots`: the finding was confirmed on the lab's signed
 * row snapshots, which no retest host holds.
 */
function missingLabPlanes(
  { confirmingLabPlanes, queryEvidence }: PersistedProveArtifact,
  unjournaled: boolean,
): readonly ProveArtifactLabPlane[] {
  const onJournal =
    confirmingLabPlanes.includes('statement_journal') || queryEvidence !== 'wire_windows'
  return [
    ...(unjournaled && onJournal ? (['statement_journal'] as const) : []),
    ...confirmingLabPlanes.filter(plane => plane === 'db_snapshots'),
  ]
}

function unavailableCodeOf(plane: ProveArtifactLabPlane) {
  switch (plane) {
    case 'statement_journal':
      return 'statement_journal_unavailable'
    case 'db_snapshots':
      return 'db_evidence_unavailable'
    default:
      return assertNever(plane, 'ProveArtifactLabPlane')
  }
}

/**
 * A refutation made without a lab DB plane the finding rests on is `fixed` only when the unpatched baseline reproduced
 * under the same wire. Else the retest cannot tell a patched target from an unpatched one only that plane ever showed.
 */
function admitRequiredLabPlanes(
  refuted: { verdict: ProveScriptRetestVerdict; reasonCode: string },
  missing: readonly ProveArtifactLabPlane[],
  control: RetestPositiveControl,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): { verdict: ProveScriptRetestVerdict; reasonCode: string } {
  const [plane] = missing
  if (refuted.verdict !== 'fixed' || plane === undefined) return refuted
  switch (control.kind) {
    case 'unpatched_reproduced':
      return refuted
    case 'none': {
      const code = unavailableCodeOf(plane)
      onCounter?.(`retest.prove_script.${code}`)
      return { verdict: 'inconclusive', reasonCode: `retest_${code}` }
    }
    default:
      return assertNever(control, 'RetestPositiveControl')
  }
}

/**
 * A rejection made without the anti-forgery token the scan sent refutes nothing, whatever the kernel said, unless the
 * unpatched baseline reproduced without it too. Where the proof does not say what the scan sent, only `fixed` is in doubt.
 */
function admitAntiForgery(
  judged: RetestClassification,
  { antiForgeryWrites }: PersistedProveArtifact,
  hops: readonly RetestHop[],
  control: RetestPositiveControl,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): RetestClassification {
  if (judged.verdict === 'reproduced' || control.kind === 'unpatched_reproduced') return judged
  const gap = antiForgeryGapOf(antiForgeryWrites, hops)
  if (gap === null) return judged
  if (gap === 'retest_anti_forgery_token_unrecorded' && judged.verdict !== 'fixed') return judged
  onCounter?.(`retest.prove_script.${gap}`)
  return { verdict: 'inconclusive', reasonCode: gap }
}

/**
 * A retest's round end on the broker that sent its hops: the round's jars go, and its egress judge closes. Session keys
 * carry their host's namespace, so ending one never touches a round another retest of the run, or its live host, has open.
 */
export const brokerRetestSessionEnd =
  (broker: Pick<RequestBroker, 'releaseRoundSessionJar'>, runId: string): ProveSessionEnd =>
  session => {
    for (const key of [session, ...roundEphemeralJarSessionKeys(session)])
      broker.releaseRoundSessionJar(runId, roundSessionBrokerHandle(key))
  }

/**
 * The Gate-6 / replay retest's live `kovo.ws` port: one brokered conversation per call through the lab broker's
 * `probeWebsocket` under the grant (persona credentials host-injected), recorded into `factLog` by the shared
 * `sendRecordedWsConversation` primitive under the host-minted event id (anonymous frames blanked of the grant's
 * attested credential bytes), inside the registered `RUNTIME_PROVE_WS_BUDGETS` envelope. The retest host holds no round
 * lease, so a round-lease admission fails closed. The conversation is judged, and latched, with its round's HTTP hops.
 */
export function brokerRetestWebsocketPort(input: {
  readonly runId: string
  /** The assignment the retest's HTTP hops present (`null`: none). */
  readonly assignmentId: string | null
  readonly broker: Pick<RequestBroker, 'probeWebsocket'>
  readonly grant: Grant
  readonly factLog: HostFactLog
  readonly tenantOf: (persona: string) => string | null
}): ProveWebsocketPort {
  const { runId, assignmentId, broker, grant, factLog, tenantOf } = input
  const secrets = grant.secrets ?? []
  const clean = (text: string): string => {
    let out = text
    for (const s of secrets) if (s.value !== '') out = out.split(s.value).join(s.placeholder)
    return out
  }
  const B = RUNTIME_PROVE_WS_BUDGETS
  const send: CodingProveWsSend = async (persona, req, quiesce, exchangeId, round, forkDial) => {
    if (quiesce.kind === 'round_lease') {
      throw new ProveWsRequestError(
        'unavailable',
        'kovo.ws: the retest broker holds no round lease',
      )
    }
    if (forkDial !== null)
      throw new ProveWsRequestError('unavailable', 'kovo.ws: a retest dials no lab fork')
    const actor =
      persona !== null && canonicalPersonaId(persona) !== ANONYMOUS_PERSONA ? persona : null
    const timeoutMs = Math.max(1, Math.min(req.timeoutMs ?? B.defaultTimeoutMs, B.maxTimeoutMs))
    const custody = {
      factLog,
      universe: egressUniverseOf(null), // a retest dials no fork
      exchangeId,
      actor,
      actorTenant: actor ? tenantOf(actor) : null,
      actorPrivilege: null,
      clean,
      credentialSecrets: secrets,
      onAnonCredentialBlanked: () => undefined,
      onRecordedUnadmitted: () => undefined,
    }
    return sendRecordedWsConversation(custody, req, ({ persona: _p, personaHandle: _h, ...sent }) =>
      broker.probeWebsocket(
        {
          ...sent,
          custody: {
            kind: 'run',
            ...{ runId, assignmentId, roundId: roundSessionBrokerHandle(round), lane: null },
            ...{ allowSessionDestructive: false, forkDial: null },
          },
          ...(actor ? { persona: actor } : {}),
          maxFrames: B.maxFrames,
          maxBytes: B.maxBytes,
          timeoutMs,
          secrets,
        },
        grant,
        AbortSignal.timeout(timeoutMs + B.admissionGraceMs),
      ),
    )
  }
  return { kind: 'bound', send }
}

/** A bound persona that is missing or whose tenant / role / auth state changed since confirmation. */
function roleBindingDrift(
  artifact: PersistedProveArtifact,
  personas: readonly CodingProvePersonaInfo[],
): string | null {
  const live = new Map(personas.map(p => [p.id, p]))
  for (const bound of artifact.roleBindings.personas) {
    const p = live.get(bound.id)
    if (
      !p ||
      p.tenant !== bound.tenant ||
      p.role !== bound.role ||
      p.authenticated !== bound.authenticated ||
      (p.parentTenant ?? null) !== (bound.parentTenant ?? null) // reparenting is drift
    ) {
      return bound.id
    }
  }
  return null
}

const isSameClaim = (a: SettledProofClaim, b: SettledProofClaim): boolean => {
  if (a.oracle !== b.oracle) return false
  if (a.settledAs.kind === 'mode' && b.settledAs.kind === 'mode')
    return a.settledAs.mode === b.settledAs.mode
  return a.settledAs.kind === b.settledAs.kind
}

/** A confirmed retest reproduces the finding only through a claim the finding holds (a named oracle claims one alone). */
function classifyConfirmed(
  outcome: ProofScriptOutcome,
  { oracle, settledClaims }: PersistedProveArtifact,
): { verdict: ProveScriptRetestVerdict; reasonCode: string } {
  const reproduced = { verdict: 'reproduced', reasonCode: 'prove_script_reproduced' } as const
  if (!isUniversalProveOracle(oracle)) return reproduced
  if (settledClaims.length === 0)
    return { verdict: 'inconclusive', reasonCode: 'retest_claim_unrecorded' }
  const confirmed = [outcome, ...(outcome.additionalConfirmations ?? [])]
  return confirmed.some(
    ({ settledClaim: c }) => c !== undefined && settledClaims.some(held => isSameClaim(held, c)),
  )
    ? reproduced
    : { verdict: 'inconclusive', reasonCode: 'retest_confirmed_another_claim' }
}

type RetestClassification = { verdict: ProveScriptRetestVerdict; reasonCode: string }

/** One rejected claim of the retest round, read on the round's own decisive probe. */
function classifyRejection(
  code: string,
  mutatedInput: ProofScriptOutcome['mutatedInput'],
  outcome: ProofScriptOutcome,
  probeExchangeId: string | null,
): RetestClassification {
  const fixed = { verdict: 'fixed', reasonCode: `kernel_refuted:${code}` } as const
  // The app's own limit refused a request-limit proof, or it kept the uploaded code without running it.
  if (isLimitRefusal(code, outcome, probeExchangeId) || mutatedInput === 'inert') return fixed
  // `fixed` needs a positive, explicitly classified kernel refutation, or the kernel's refusal code for this proof's own
  // probe (no refutation of a sibling attempt, but the patched target denying the reproduced access); a host setup / plumbing code (e.g. a 503 on the
  // owner setup) or an unclassified code never judged the probe, so it stays inconclusive (fail closed).
  if (!isKernelRefutation(code) && !isProbeRefusalCode(code)) {
    const unshown: RetestDoubt = 'retest_sent_code_undecided'
    if (mutatedInput === 'undecided') return { verdict: 'inconclusive', reasonCode: unshown }
    const rejectClass = isClassifiedRejectCode(code)
      ? classifyKernelRejectCode(code)
      : 'unclassified'
    return { verdict: 'inconclusive', reasonCode: `retest_rejected_${rejectClass}` }
  }
  // A query differential's failed true arms are a fix only when the target served the benign baseline and refused every
  // mutated arm: an input-validation patch answers `400` / `422`, which is no access decision but is the fixed control.
  if (code === TRUE_ARM_ERROR)
    return mutatedInput === 'refused'
      ? fixed
      : { verdict: 'inconclusive', reasonCode: 'retest_mutated_input_undecided' }
  // Any other must rest on a decisive probe the target answered with an access decision: a missing / ambiguous probe
  // or an undecided answer (a 5xx, a 429, a dead session) observed no fixed control (NEON-01c).
  if (outcome.decisive?.probe?.accessDecision !== 'observed')
    return { verdict: 'inconclusive', reasonCode: 'retest_probe_access_unobserved' }
  return fixed
}

/**
 * Whether the round judged every one of the `held` claims. A sibling reject names its oracle; the headline names none, so
 * it stands for at most one claim. A chain composite settles over its oracle's single hops and has no reject of its own.
 */
function judgedEveryClaim(
  held: readonly SettledProofClaim[],
  siblings: NonNullable<ProofScriptOutcome['candidateRejects']>,
): boolean {
  const unmatched = siblings.map(r => r.oracle)
  const owed = held.filter(
    c =>
      c.settledAs.kind === 'mode' ||
      !held.some(o => o.settledAs.kind === 'mode' && o.oracle === c.oracle),
  )
  const unjudged = owed.filter(({ oracle }) => {
    const at = unmatched.indexOf(oracle)
    if (at >= 0) unmatched.splice(at, 1)
    return at < 0
  })
  return unjudged.length <= 1
}

/** A finding that holds several claims is `fixed` only when the round refuted each of them, whichever one is the headline. */
function classifyHeldSiblings(
  headline: RetestClassification,
  outcome: ProofScriptOutcome,
  { settledClaims }: PersistedProveArtifact,
  probeExchangeId: string | null,
): RetestClassification {
  const held = settledClaims.filter((c, i) => settledClaims.findIndex(o => isSameClaim(o, c)) === i)
  if (headline.verdict !== 'fixed' || held.length <= 1) return headline
  const siblings = outcome.candidateRejects ?? []
  if (!judgedEveryClaim(held, siblings))
    return { verdict: 'inconclusive', reasonCode: 'retest_held_claim_unjudged' }
  // `mutatedInput` is the headline's own fact: a sibling's failed true arms stay undecided.
  const open = siblings
    .map(r => classifyRejection(r.reasonCode, undefined, outcome, probeExchangeId))
    .find(c => c.verdict !== 'fixed')
  return open ?? headline
}

function classifySettled(
  outcome: ProofScriptOutcome,
  artifact: PersistedProveArtifact,
  probeExchangeId: string | null,
): RetestClassification {
  if (outcome.confirmed) return classifyConfirmed(outcome, artifact)
  if (outcome.errorClass) {
    return { verdict: 'inconclusive', reasonCode: `retest_${outcome.errorClass}` }
  }
  // Round 1 re-confirmed, Round 2 did not: the contract violation still partially reproduces, never `fixed`.
  if (outcome.round === 2) return { verdict: 'inconclusive', reasonCode: 'retest_round2_diverged' }
  if (!outcome.reasonCode) return { verdict: 'inconclusive', reasonCode: 'retest_unsettled' }
  const { reasonCode, mutatedInput } = outcome
  const headline = classifyRejection(reasonCode, mutatedInput, outcome, probeExchangeId)
  return classifyHeldSiblings(headline, outcome, artifact, probeExchangeId)
}

/** Re-execute a persisted proof script with fresh host-minted values and map the kernel verdict to a retest one. */
export async function retestProveScript(
  rawArtifact: PersistedProveArtifact,
  deps: RetestProveScriptDeps,
): Promise<ProveScriptRetestResult> {
  const settle = (result: ProveScriptRetestResult): ProveScriptRetestResult => {
    deps.onCounter?.('retest.prove_script.settled')
    deps.onCounter?.(`retest.prove_script.${result.verdict}`)
    return result
  }
  const checked = checkPersistedProveArtifactVersion(rawArtifact)
  switch (checked.kind) {
    case 'current':
      break
    case 'retired_v1':
      deps.onCounter?.('retest.prove_script.v1_retired_inconclusive')
      return settle({ verdict: 'inconclusive', reasonCode: checked.reason, settled: null })
    case 'invalid':
      return settle({ verdict: 'inconclusive', reasonCode: checked.reasonCode, settled: null })
    default:
      return assertNever(checked, 'ArtifactVersionCheck')
  }
  const { artifact } = checked
  switch (artifact.replay) {
    case 'sealed':
      break
    case 'redacted_display_only':
      // Persistence redacted a replay input: replaying `[redacted]` placeholders can be refuted on an unchanged target.
      deps.onCounter?.('retest.prove_script.replay_source_redacted')
      return settle({
        verdict: 'inconclusive',
        reasonCode: 'prove_artifact_replay_source_redacted',
        settled: null,
      })
    default:
      return assertNever(artifact.replay, 'PersistedProveArtifact.replay')
  }
  const drifted = roleBindingDrift(artifact, deps.personas)
  if (drifted !== null) {
    deps.onCounter?.('retest.prove_script.role_binding_drift')
    return settle({ verdict: 'inconclusive', reasonCode: 'role_binding_drift', settled: null })
  }
  const allowedOrigins = deps.allowedOrigins ?? [artifact.targetOrigin]
  if (deps.sendWebsocket.kind === 'bound') deps.onCounter?.('retest.prove_script.ws_port_bound')
  const horizon = streamHorizonTap(deps.send, deps.sendWebsocket)
  let statementProbeUnjournaled = false
  const onCounter = (name: string, delta?: number): void => {
    if (name === STATEMENT_PROBE_UNJOURNALED_COUNTER) statementProbeUnjournaled = true
    deps.onCounter?.(name, delta)
  }
  const host = createCodingProveHost({
    runId: deps.runId,
    runtime: liveHostRuntime,
    targetOrigin: artifact.targetOrigin,
    allowedOrigins: allowedOrigins.includes(artifact.targetOrigin)
      ? allowedOrigins
      : [artifact.targetOrigin, ...allowedOrigins],
    send: horizon.send,
    // A retest trial lab has no run wall clock: its rounds are bounded by their timeout and the caller's signal.
    runHorizon: { kind: 'unbounded', reason: 'retest_trial_lab' },
    personas: deps.personas,
    // A retest holds no record of the scan's set-up.
    accountStanding: { kind: 'incomplete', why: 'no_set_up_record' },
    evidence: deps.evidence,
    getRoleDenialWitnesses: deps.getRoleDenialWitnesses,
    forkRoleWitnesses: { kind: 'unavailable', reason: 'retest_no_lab_fork' },
    kernel: deps.kernel,
    endSession: deps.endSession,
    // A Gate-6 / replay retest drives a trial lab (its own personas), never the live run broker's shared sessions.
    sessionEndingRounds: { kind: 'unavailable', reason: 'retest_trial_lab_no_run_broker' },
    redeemedTokens: NO_REDEEMED_TOKEN_BROKER,
    // A Gate-6 trial lab has no run canary broker: an OOB-rule retest settles glue (`inconclusive`), never `fixed`.
    oobCustody: { kind: 'unavailable', reason: 'gate6_retest_no_oob_broker' },
    // A persisted artifact replays its recorded `rolePremise`; it never re-verifies a source guard anchor.
    // Source-attested witnesses (signed-URL handler) re-attest over the lab's current workspace, as at confirmation.
    sourceRepo: deps.sourceRepo,
    // A retest has no surface ledger, so no segment is cleared: a read that needed one is `inconclusive`, never `fixed`.
    declaredRoutes: { kind: 'unavailable', reason: 'retest_no_surface_ledger' },
    kernelSnapshots: { kind: 'unavailable', reason: 'gate6_retest_no_kis_store' },
    // A Gate-6 retest has no rendered browser: `kovo.browser` fails closed. `kovo.ws` rides the lab's brokered port.
    browserPort: { kind: 'unavailable', reason: 'gate6_retest_no_rendered_browser' },
    sendWebsocket: horizon.websocket,
    // One sequential script per retest host and no round lease on the trial broker: its brokered send admits every hop
    // on the broker's own per-hop origin quiesce lease (no `leaseToken`), and fact-log quiescence still gates settlement.
    originQuiesce: { kind: 'unavailable', reason: 'gate6_retest_per_hop_broker_quiesce' },
    // The trial lab hands no sentinel mount over: a `file_boundary` retest fails closed (`inconclusive`), never planting a
    // host temp file the containerized trial build cannot reach (an unreachable sentinel would read as a false `fixed`).
    fsSentinels: { kind: 'unavailable', reason: 'gate6_retest_no_lab_fs_sentinel_mount' },
    credentialVault: { kind: 'unavailable', reason: 'gate6_retest_no_credential_vault' },
    // A retest replays a `--prove` script (no explore round): `kovo.targetLogs` answers `proof_round` regardless.
    targetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    // A Gate-6 retest runs outside the scan's lab: it holds no lab DB custody to bracket a write with, so a finding
    // confirmed on row snapshots is never `fixed` here without a control (`admitRequiredLabPlanes`).
    dbSnapshots: { kind: 'unavailable', reason: 'retest_no_lab_db' },
    // Nor any lab ext host: a retest's cross-plane chain binds fail closed (`plane_capture_unavailable`).
    planeCaptures: { kind: 'unavailable', reason: 'retest_no_lab_ext' },
    // Nor any lab fork universe: a retest's `kovo.fork` / `kovo.prove({ twins })` fail closed (`fork_unavailable`).
    forkUniverse: { kind: 'unavailable', reason: 'retest_no_lab_fork' },
    // Nor any DB statement journal: an SQL refutation without one needs wire evidence or a control (`admitRequiredLabPlanes`).
    statementJournal: { kind: 'unavailable', reason: 'retest_no_lab_db' },
    onCounter,
  })
  if (!host.routesOracle(artifact.oracle)) {
    return settle({ verdict: 'inconclusive', reasonCode: 'oracle_not_routable', settled: null })
  }
  const proof = {
    oracle: artifact.oracle,
    script: artifact.scriptSource,
    hypothesis: `Gate-6 retest of ${artifact.oracle}`,
    ...(artifact.mode !== null ? { mode: artifact.mode } : {}),
    ...(artifact.targetPath !== null ? { targetPath: artifact.targetPath } : {}),
    ...(artifact.roleBindings.rolePremise
      ? { rolePremise: artifact.roleBindings.rolePremise }
      : {}),
    ...(artifact.args ? { args: artifact.args } : {}),
    ...(artifact.settledClaims.length > 0 ? { onlyClaims: artifact.settledClaims } : {}),
    ...(deps.timeoutMs !== undefined ? { timeoutMs: deps.timeoutMs } : {}),
  }
  const first = await host.runProofScriptDecisive(proof)
  // The scan saw uploaded code run in two rounds, and a rejection ends the proof after one: an app whose other server still
  // runs it is not repaired.
  const isInertOnce = first.outcome.mutatedInput === 'inert'
  const { outcome, probeExchangeId } = isInertOnce
    ? await host.runProofScriptDecisive(proof)
    : first
  const isLimited = isLimitRefusal(outcome.reasonCode ?? '', outcome, probeExchangeId)
  const limitedId = isLimited ? probeExchangeId : null
  const live = admitLiveRefutation(
    classifySettled(outcome, artifact, probeExchangeId),
    horizon.liveness(limitedId),
    deps.onCounter,
  )
  const doubt =
    isLimited && live.verdict === 'fixed'
      ? await limitDoubtOf(outcome, horizon.sameOperation(outcome, limitedId), deps)
      : null
  if (doubt !== null) {
    deps.onCounter?.(`retest.prove_script.${doubt}`)
    return settle({ verdict: 'inconclusive', reasonCode: doubt, settled: outcome })
  }
  const admitted = admitRequiredLabPlanes(
    admitRefutation(live, horizon.openHorizons(), deps.positiveControl, deps.onCounter),
    missingLabPlanes(artifact, statementProbeUnjournaled),
    deps.positiveControl,
    deps.onCounter,
  )
  const verdict = admitAntiForgery(
    admitted,
    artifact,
    horizon.roundHops(outcome),
    deps.positiveControl,
    deps.onCounter,
  )
  return settle({ ...verdict, settled: outcome })
}
