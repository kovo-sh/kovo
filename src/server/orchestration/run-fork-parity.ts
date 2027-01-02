/**
 * Compares the run's first fork with its live target before any round gets one ({@link withForkParity},
 * `runtime/lab/lab-fork-parity.ts`). `S_0` is frozen once, so a fork of it that answers as another app speaks for them all:
 * every checkout is then refused as `fork_state_diverged`, and no round spends its budget on an app that is not the target.
 *
 *   - The reads go through the run's broker, as those of a round do: a persona whose session the clone lacks is signed in
 *     there first, and only one that stays signed out differs. On the live target nothing is signed in again, and no jar
 *     takes a cookie.
 *   - Each is stored like every request of the run, marked as the host's own (`host_fork_parity`): none is evidence.
 *   - The compared fork is given back, never handed to a round: it has been read.
 *   - It is made once per run, by the prewarm or by the first checkout, and everybody else waits for it. A fork that cannot
 *     be had is no comparison: its refusal is the caller's own, and the next caller tries again.
 *   - Nor is a fork that answered no read while the live target did: that is `not_started`, and the next caller compares
 *     another one.
 *   - A fork that dials the live target is no clone that kept silent: it breaks the checkout's own `soundness` contract
 *     ({@link refuseLiveDial}) before any read, and whoever waits for the comparison gets that breach.
 *   - The copies of an installed lab are each compared where they are made (`lab-fork-adapter-installed.ts`).
 */
import { assertNever } from '../../shared/run-status.ts'
import { resolveSameOriginRedirectPath } from '../boundary/auth/persona-check-request.ts'
import { personaVerifyPathOn } from '../boundary/custody/persona-verify-path.ts'
import type { ResolvedPersona } from '../boundary/custody/vault.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../boundary/transport/broker.ts'
import { readCompleteBrokerBody } from '../boundary/transport/broker-response-custody.ts'
import { PERSONA_LIVENESS_PROBE_CLASS } from '../boundary/transport/persona-auth-custody.ts'
import { untilAborted } from '../core/async/until-aborted.ts'
import { headerCI } from '../core/http/header-read.ts'
import { type BrokerAssignmentId, runSessionAssignment } from '../core/ids/broker-assignment.ts'
import { egressUniverseOf, exchangeUniverseIdOf } from '../core/ids/exchange-universe.ts'
import type { HostExchangeKind } from '../core/ids/host-exchange-kind.ts'
import { requireCanonicalOrigin } from '../core/ports/floor-and-load.ts'
import { isUnauthenticatedPersonaId } from '../core/ports/kernel-host-ports.ts'
import type { RuntimeForkDial } from '../core/ports/kovo-scan-runtime-http.ts'
import type { CapturedWireFrame } from '../core/ports/run-graph.ts'
import type { VolatileSibling } from '../core/ports/target-forkability.ts'
import type { LiveRunGraph } from '../engine/live-bootstrap.ts'
import { KillSwitchTrippedError } from '../kill-switch.ts'
import type { NamedSecret } from '../redact.ts'
import { compareForkToLive, describeDifferences, isAnswer } from '../runtime/lab/lab-fork-parity.ts'
import type {
  ForkParity,
  ParityAsk,
  ParityPage,
  ParityUniverse,
} from '../runtime/lab/lab-fork-parity.ts'
import { forkRefusal } from '../runtime/lab/lab-s0-forkability.ts'
import type { Run } from '../store.ts'
import { refuseLiveDial } from '../verify/coding-prove/prove-fork-checkout.ts'
import { forkHopDialOf } from '../verify/coding-prove/prove-fork-round-ledger.ts'
import type { DbBoundForkPort, RunForkUniverse } from './run-fork-prewarm.ts'

/**
 * The root signed out, and for each signed-in persona the page its sign-in is checked on, else the first page the run read as
 * it, else the root. Every one was asked for before, so a second `GET` starts nothing new.
 */
export function parityPagesOf(
  personas: ReadonlyMap<string, ResolvedPersona>,
  frames: readonly CapturedWireFrame[],
  origin: string,
): readonly ParityPage[] {
  const target = requireCanonicalOrigin(new URL(origin).origin)
  const readAs = (handle: string): string | undefined =>
    frames.find(
      frame =>
        frame.persona === handle &&
        frame.method === 'GET' &&
        Math.floor(frame.status / 100) === 2 &&
        !frame.pathTruncated &&
        frame.origin.toLowerCase() === target,
    )?.pathAndQuery
  const byPath = new Map<string, string[]>()
  byPath.set('/', [])
  for (const [handle, persona] of personas) {
    if (isUnauthenticatedPersonaId(handle)) continue
    const path = personaVerifyPathOn(persona, target) ?? readAs(handle) ?? '/'
    byPath.set(path, [...(byPath.get(path) ?? []), handle])
  }
  return [...byPath].map(([path, asked]) => ({ path, personas: asked }))
}

/** Which universe answered a read, and that no scan step asked for it. */
export interface ParityAttribution {
  readonly workerId: BrokerAssignmentId
  readonly forkId: string
  readonly exchangeKind: HostExchangeKind
}

interface ParityRun {
  readonly broker: Pick<RequestBroker, 'executeHttp'>
  readonly runId: string
  readonly assignmentId: string
  /** The run's primary origin: the one its forks serve. */
  readonly origin: string
  /** Read when the comparison starts: the session binds its forks before it has a grant. */
  readonly grant: () => Grant
  readonly pages: () => readonly ParityPage[]
  /** Aborts with the run. One caller that gives up ends no comparison others wait for. */
  readonly signal: AbortSignal
  readonly record: (exchange: BrokerExchangeResult, attribution: ParityAttribution) => void
  readonly event: (kind: string, message: string, detail: Record<string, unknown>) => void
}

/** The comparison of one run session, over its graph. */
export function parityRunOf(
  graph: LiveRunGraph,
  run: Pick<Run, 'id'>,
  origin: string,
  session: Pick<ParityRun, 'assignmentId' | 'grant'> & {
    readonly personas: ReadonlyMap<string, ResolvedPersona>
    readonly secrets: readonly NamedSecret[]
  },
): ParityRun {
  const { broker, signal, storage, capturedWireVault, exchangeRecorder } = graph
  const { assignmentId, grant, personas, secrets } = session
  return {
    ...{ broker, signal, origin, runId: run.id, assignmentId, grant },
    pages: () => parityPagesOf(personas, capturedWireVault.listReplayable(), origin),
    record: (exchange, attribution) =>
      void exchangeRecorder.record({ assignmentId, exchange, secrets, attribution }),
    event: (kind, message, detail) => void storage.event(run.id, kind, message, detail),
  }
}

/** One `GET` of a page through the broker, on the live target or on the fork `dial` names. */
function brokerAsk(run: ParityRun, dial: RuntimeForkDial, signal: AbortSignal): ParityAsk {
  const { broker, runId, assignmentId } = run
  const origin = requireCanonicalOrigin(dial.canonicalOrigin)
  const clone = requireCanonicalOrigin(dial.loopbackOrigin)
  const grant = run.grant()
  const onLive = {
    hopCustody: 'shared_explore',
    disableAutoReauth: true,
    discardResponseCookies: true,
    probeClass: PERSONA_LIVENESS_PROBE_CLASS,
  } as const
  const onClone = { hopCustody: 'isolated_fork_explore', forkDial: dial } as const
  return async (universe, path, persona) => {
    try {
      const answer = await broker.executeHttp(
        {
          ...{ origin, method: 'GET', pathAndQuery: path, followRedirects: false },
          ...{ runId, assignmentId, egress: { plane: 'auth_handshake', roundId: null } },
          ...(persona === null ? {} : { persona }),
          ...(universe === 'live' ? onLive : onClone),
        },
        grant,
        signal,
      )
      run.record(answer, {
        ...{ workerId: runSessionAssignment(assignmentId), exchangeKind: 'host_fork_parity' },
        forkId: exchangeUniverseIdOf(egressUniverseOf(universe === 'live' ? null : dial)),
      })
      const isRedirect = answer.status >= 300 && answer.status < 400
      const location = isRedirect ? headerCI(answer.respHeaders, 'location') : ''
      const body = readCompleteBrokerBody(answer)
      return {
        status: answer.status,
        // An app that builds its address from the socket names the fork's own: the same page all the same.
        redirect:
          location === ''
            ? null
            : (resolveSameOriginRedirectPath(origin, location) ??
              resolveSameOriginRedirectPath(clone, location) ??
              location),
        body: body.kind === 'complete' ? body.text : null,
      }
    } catch (error) {
      if (signal.aborted || error instanceof KillSwitchTrippedError) throw error
      const name = error instanceof Error ? error.name : 'error'
      console.warn(`[run-fork-parity] GET on the ${universe} target was not answered: ${name}`)
      return null
    }
  }
}

type Refusal = Exclude<Awaited<ReturnType<DbBoundForkPort['fork']>>, { readonly kind: 'forked' }>
type Verdict = { readonly kind: 'compared'; readonly parity: ForkParity } | Refusal

/** `universe`, none of whose forks is handed out before its first one was compared with the live target. */
export function withForkParity(universe: RunForkUniverse, run: ParityRun): RunForkUniverse {
  if (universe.kind !== 'bound' || 'copies' in universe) return universe
  const { port } = universe
  const event: ParityRun['event'] = (kind, message, detail) => {
    try {
      run.event(kind, message, detail)
    } catch (error) {
      // The run's store may be closed by the time a comparison ends.
      console.warn(`[run-fork-parity] ${kind} event dropped: ${String(error)}`)
    }
  }

  const compare = async (): Promise<Verdict> => {
    const out = await port.fork(run.signal, 'explore', { kind: 'fresh_state' })
    if (out.kind !== 'forked') return out
    const { fork } = out
    await refuseLiveDial(fork, run.origin)
    try {
      const reading = await port.forkability(run.signal)
      const attested =
        reading.kind === 'attested' && reading.value.kind === 'forkable' ? reading.value : null
      const volatileSiblings: readonly VolatileSibling[] = attested?.volatileSiblings ?? []
      const dial = forkHopDialOf('probe', fork, run.origin, attested?.s0Epoch ?? null).fork
      const signal = AbortSignal.any([run.signal, fork.lifetime.signal])
      const ask = brokerAsk(run, dial, signal)
      const answered = new Set<ParityUniverse>()
      const parity = await compareForkToLive(run.pages(), async (at, path, persona) => {
        const answer = await ask(at, path, persona)
        if (isAnswer(answer)) answered.add(at)
        return answer
      })
      event('lab.fork.state_parity', `First fork against the live target: ${parity.kind}.`, {
        forkId: fork.forkId,
        ...parity,
        volatileSiblings,
      })
      return answered.has('live') && !answered.has('clone')
        ? forkRefusal(
            'not_started',
            'the live target answered its parity reads, and the clone none of them',
          )
        : { kind: 'compared', parity }
    } finally {
      // What it could not remove stays with the lab, whose teardown of the run tries again.
      await fork.dispose().catch((error: unknown) => {
        console.warn(
          `[run-fork-parity] compared fork ${fork.forkId} was retained: ${String(error)}`,
        )
      })
    }
  }

  let flight: Promise<Verdict> | null = null
  const settle = async (): Promise<Verdict> => {
    let isCompared = false
    try {
      const verdict = await compare()
      isCompared = verdict.kind === 'compared'
      return verdict
    } finally {
      if (!isCompared) flight = null
    }
  }
  /** Why no fork may be handed out, or `null`. */
  const refusalOf = async (signal: AbortSignal): Promise<Refusal | null> => {
    const verdict = await untilAborted((flight ??= settle()), signal)
    if (verdict.kind !== 'compared') return verdict
    const { parity } = verdict
    switch (parity.kind) {
      case 'no_difference':
        return null
      case 'fork_state_diverged':
        return forkRefusal(parity.kind, describeDifferences(parity.differences))
      default:
        return assertNever(parity)
    }
  }

  return {
    kind: 'bound',
    port: {
      forkability: signal => port.forkability(signal),
      prewarm: async signal => {
        const warmed = await port.prewarm(signal)
        if (warmed.kind !== 'ready') return warmed
        try {
          const refusal = await refusalOf(signal)
          // The compared fork was the first one of the stock: ready again once the next one is.
          return refusal ?? (await port.prewarm(signal))
        } catch (error) {
          if (signal.aborted) return { kind: 'aborted' }
          throw error
        }
      },
      fork: async (signal, purpose, need) =>
        (await refusalOf(signal)) ?? port.fork(signal, purpose, need),
    },
  }
}
