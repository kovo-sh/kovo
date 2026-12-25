/**
 * The run's live broker kept open READ-ONLY past `engine.run` for the Tier 2 Defense-Attorney
 * (`core/ports/post-worker-adjudicator.ts`). One prove host over the SAME seam send primitive (`createSeamSend`) and
 * round custody (`createSeamRoundCustody`, so each round's session jar is released at round end) the scan used, bound
 * on its OWN per-handle state (never the closed bridge's counters, coverage ledger or transcript) and its OWN egress
 * run limit (`seam.v9AdjudicatorTransportOf`: the Tier 2 pass deadline and review signal, never Phase 1's expired wall
 * or its aborted run signal):
 *
 *   - every round is stamped `post_worker_adjudicator`, so the seam send refuses any method but `GET` / `HEAD` before
 *     the wire (`ADJUDICATOR_READ_ONLY`);
 *   - `kovo.ws`, `kovo.browser`, the credential vault (`user.loginAs`), OOB canaries and FS sentinels are
 *     `unavailable`: a page script, socket frame or login could mutate the target;
 *   - rounds never settle and nothing is persisted: no auto-matrix proof, no refused-then-done receipt, no KIS capsule,
 *     no coverage observation (the scan's verdicts are final before the attorney starts);
 *   - `dispose` aborts in-flight sends and every later round resolves `disposed` with zero requests sent; it records
 *     ONE `policy.tier2_judged.adjudicator_closed` run event with the handle's counters, then clears them.
 */
import {
  brandPhase2AbortSignal,
  type Phase2AbortSignal,
} from '../../core/lifecycle/phase-signals.ts'
import type { CodingProvePersonaInfo } from '../../verify/coding-prove/index.ts'
import { createCodingProveHost } from '../../verify/coding-prove/index.ts'
import {
  createProveHostKernel,
  NO_ROLE_DENIAL_WITNESSES,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type {
  AdjudicatorExploreResult,
  PostWorkerAdjudicator,
} from '../../core/ports/post-worker-adjudicator.ts'
import type { RuntimeRoundCaller } from '../../core/ports/kovo-scan-runtime.ts'
import type { V9BrokerHttpTransport, V9Option7ExecutionSeam } from '../index.ts'
import { createSeamRoundCustody } from './seam-round-custody.ts'
import { createSeamSend, type SeamBridgeState } from './seam-runtime-assembly.ts'
import type { SeamProveSend } from './seam-kernel-port.ts'

/** The run event the handle's disposal records (counters only; never a finding, never a verdict input). */
export const ADJUDICATOR_CLOSED_EVENT = 'policy.tier2_judged.adjudicator_closed'

const READ_ONLY_REASON = 'post_worker_adjudicator_read_only'

export interface PostWorkerAdjudicatorInput {
  readonly seam: V9Option7ExecutionSeam
  readonly runId: string
  readonly allowedOrigins: readonly string[]
  readonly personas: readonly CodingProvePersonaInfo[]
}

/** Open the read-only handle over the seam's live broker (the caller owns it until `dispose`). */
export function createPostWorkerAdjudicator(
  input: PostWorkerAdjudicatorInput,
): PostWorkerAdjudicator {
  const { seam, runId, allowedOrigins, personas } = input
  const lifetime = new AbortController()
  const counters = new Map<string, number>()
  const st: SeamBridgeState = {
    runId,
    seam,
    counters,
    refusals: new Map(),
    visited: new Set(),
    bump: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  }
  // The handle's OWN egress run limit: the Tier 2 pass deadline each explore carries (`passDeadlineMs`), never
  // Phase 1's latched `timed_out`. Before any explore no hop is admitted.
  let passDeadlineMs = Number.NEGATIVE_INFINITY
  // One egress per review pass, opened by its first explore on the pass's own signal and shared by all its rounds. It
  // also aborts with the handle, so `dispose` cuts an in-flight request.
  let pass: {
    readonly signal: Phase2AbortSignal
    readonly transport: V9BrokerHttpTransport
  } | null = null
  const bindPass = (signal: Phase2AbortSignal): void => {
    if (pass?.signal === signal) return
    const egressSignal = brandPhase2AbortSignal(AbortSignal.any([signal, lifetime.signal]))
    pass = {
      signal,
      transport: seam.v9AdjudicatorTransportOf(() => passDeadlineMs, egressSignal),
    }
  }
  const transport: V9BrokerHttpTransport = async req => {
    if (pass === null) throw new Error('post-worker adjudicator: no review pass is bound')
    return pass.transport(req)
  }
  const personaIds = new Set(personas.map(p => p.id))
  const { proveSend } = createSeamSend(st, personaIds, () => undefined, transport)
  // Every hop also aborts with the handle: a disposed broker never receives a late wire write.
  const send: SeamProveSend = Object.assign(
    (...[persona, req, signal, custody, hold]: Parameters<SeamProveSend>) => {
      lifetime.signal.throwIfAborted()
      return proveSend(persona, req, AbortSignal.any([signal, lifetime.signal]), custody, hold)
    },
    { byteBodies: true as const },
  )
  const rounds = createSeamRoundCustody(st, send)
  const unavailable = { kind: 'unavailable', reason: READ_ONLY_REASON } as const
  const host = createCodingProveHost({
    runId,
    runtime: rounds.runtime,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    // The Tier 2 pass deadline each explore carries is the handle's own wall clock.
    runHorizon: { kind: 'bounded', deadlineMs: () => passDeadlineMs },
    send: rounds.send,
    personas,
    evidence: { kind: 'unbound', reason: READ_ONLY_REASON },
    kernel: createProveHostKernel(),
    endSession: rounds.endSession,
    sessionEndingRounds: rounds.sessionEndingRounds,
    redeemedTokens: unavailable,
    originQuiesce: rounds.originQuiesce,
    fsSentinels: unavailable,
    credentialVault: unavailable,
    // Read-only re-adjudication runs no explore round: `kovo.targetLogs` has no lab target to read.
    targetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
    // A read-only re-adjudication sends no probe: no write is ever bracketed by lab DB snapshots.
    dbSnapshots: { kind: 'unavailable', reason: 'post_worker_adjudicator' },
    // A read-only re-adjudication declares no proof chain: no SMTP / webhook delivery is ever bound.
    planeCaptures: { kind: 'unavailable', reason: 'post_worker_adjudicator' },
    // Nor any fork: a re-adjudication sends nothing, so no fork universe is ever checked out.
    forkUniverse: { kind: 'unavailable', reason: 'post_worker_adjudicator' },
    statementJournal: { kind: 'unavailable', reason: 'post_worker_adjudicator' },
    getRoleDenialWitnesses: NO_ROLE_DENIAL_WITNESSES,
    forkRoleWitnesses: { kind: 'unavailable', reason: 'post_worker_adjudicator' },
    sourceRepo: unavailable,
    kernelSnapshots: unavailable,
    onCounter: (name, delta) => st.bump(name, delta),
    sendWebsocket: unavailable,
    browserPort: unavailable,
    oobCustody: unavailable,
  })
  let disposed = false
  return {
    kind: 'live',
    explore: async (req): Promise<AdjudicatorExploreResult> => {
      if (disposed || req.signal.aborted || req.passSignal.aborted) {
        st.bump('adjudicator.explore_refused_disposed')
        return { kind: 'disposed' }
      }
      const caller: RuntimeRoundCaller = Object.freeze({
        kind: 'post_worker_adjudicator',
        leadId: req.leadId,
        signal: AbortSignal.any([req.signal, req.passSignal, lifetime.signal]),
      })
      st.bump('adjudicator.explore_rounds')
      passDeadlineMs = Math.max(passDeadlineMs, req.passDeadlineMs)
      bindPass(req.passSignal)
      const outcome = await host.runExploreScript({
        script: req.script,
        ...(req.args === null ? {} : { args: req.args }),
        timeoutMs: req.timeoutMs,
        caller,
      })
      return { kind: 'ran', outcome }
    },
    dispose: () => {
      if (disposed) return
      disposed = true
      lifetime.abort(new Error('post-worker adjudicator disposed'))
      try {
        seam.storage.event(runId, ADJUDICATOR_CLOSED_EVENT, 'Post-worker adjudicator closed.', {
          counters: Object.fromEntries([...counters].sort(([a], [b]) => a.localeCompare(b))),
          refusals: Object.fromEntries(st.refusals),
        })
      } catch (err) {
        process.emitWarning(
          `${ADJUDICATOR_CLOSED_EVENT} not recorded (${err instanceof Error ? err.name : typeof err}).`,
          { code: 'KOVO_SESSION_CLOSE' },
        )
      }
      counters.clear()
      st.refusals.clear()
      st.visited.clear()
    },
  }
}
