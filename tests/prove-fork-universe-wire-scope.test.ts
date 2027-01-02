/**
 * P5C fork wire scope (post-merge P0s): inside a `kovo.fork` round, every round send rides the fork universe or fails
 * closed. The CSRF control-jar warm-up dials the hop's fork (never the live target), a `user.loginAs` handshake refuses
 * with zero hops, and a hop to a second allowed origin is refused instead of being answered by the primary target's
 * fork (host `roundHopDialOf` and the broker's `brokerForkDialOf` both). An explore round that installed its
 * auto-fork is committed to it: neither a later fork entry nor a hop after the release reaches another universe.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import { brokerForkDialOf } from '../src/server/boundary/transport/broker-fork-dial.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { processHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { acquireSurfaceCsrfPreWindow } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  assertCanonicalUniverse,
  openPageDialOf,
  releaseRoundFork,
  runInFork,
} from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  boundForkUniverse,
  pooledFork,
  independentForks,
  testForkSql,
} from './helpers/fork-db-ports.ts'
import { failureOf } from './helpers/result-arms.ts'
import {
  activeDialOf,
  roundUniverseUseOf,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'

const ORIGIN = 'http://127.0.0.1:4329'
const SECOND = 'http://127.0.0.1:4330'
const FORK_ORIGIN = 'http://127.0.0.1:42001'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])

function harness(round: 0 | 1 = 1) {
  const sends: RuntimeHttpRequest[] = []
  const forks: string[] = []
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: independentForks(async () => {
      const forkId = `kovo_fork_${String(forks.length + 1).padStart(16, '0')}`
      forks.push(forkId)
      const connection = {
        engine: 'sqlite',
        container: `c-${forkId}`,
        file: `/d/${forkId}`,
      } as const
      return {
        kind: 'forked',
        fork: pooledFork(
          {
            ...{
              forkId: labForkIds.of(forkId),
              backend: 'sqlite_s0',
              origin: FORK_ORIGIN,
              sql: testForkSql(connection),
            },
            ...{ containerName: connection.container, fsSentinel: { kind: 'not_armed' } },
          },
          async () => {},
        ),
      }
    }),
  }
  // Every send answers a page carrying an anti-forgery meta pair (the warm-up arms on the first one).
  const send: CodingProveHostOptions['send'] = async (_persona, req) => {
    sends.push(req)
    const body = '<html><head><meta name="csrf-token" content="tok-1"></head></html>'
    return { status: 200, headers: { 'content-type': 'text/html' }, body }
  }
  const factLog = new HostFactLog({ runId: 'p5c-scope', orderClock: processHostOrderClock() })
  const recording = bindRecordedEvidence(factLog, send)
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    forkUniverse: boundForkUniverse(port),
    runId: 'p5c-scope',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN, SECOND],
    personas: PERSONAS,
    send: recording.send,
  })
  const io = { args: {} }
  const used = new Set<string>()
  const { state } = openRoundSandbox(core, 1, round, io, used, new Map(), [], PROOF_ROUND_IO, null)
  return { core, state, sends, forks }
}

const inFork = <T>(h: ReturnType<typeof harness>, body: () => Promise<T>) =>
  runInFork(h.core, h.state, body, fn => Promise.resolve(fn()) as Promise<unknown>)

describe('P5C fork wire scope: every round send rides the fork or fails closed', () => {
  it('the CSRF control-jar warm-up of a forked hop dials the probe fork, never the live target', async () => {
    const h = harness()
    Object.assign(h.state as { settlementIntent: RoundState['settlementIntent'] }, {
      settlementIntent: { kind: 'intra_tenant_rbac' },
    })
    const hop = {
      ...{ persona: 'alice', method: 'POST', resolvedUrl: new URL(`${ORIGIN}/act`) },
      resolvedHeaders: {},
    }
    await inFork(h, async () => {
      const outcome = await acquireSurfaceCsrfPreWindow(h.core, h.state, {
        ...hop,
        dial: activeDialOf(h.state.fork),
      })
      assert.ok(outcome !== null)
    })
    assert.ok(h.sends.length > 0, 'the warm-up sent')
    for (const req of h.sends) {
      assert.equal(new URL(req.url).origin, ORIGIN, 'the warm-up URL stays canonical')
      const s0Epoch = req.forkDial?.s0Epoch
      assert.equal(typeof s0Epoch, 'string', 'the dial names the attested S_0 it was cloned from')
      assert.deepEqual(req.forkDial, {
        forkId: h.forks[0],
        loopbackOrigin: FORK_ORIGIN,
        canonicalOrigin: ORIGIN,
        s0Epoch,
        templateId: null,
      })
    }
  })

  it('user.loginAs inside a fork signs in to that fork: no hop of it dials the live target', async () => {
    const h = harness()
    const handshake = openRoundAuthHandshake(h.core, h.state, {})
    const flow = { label: 'idp', steps: [{ request: { method: 'POST', url: `${ORIGIN}/login` } }] }
    await inFork(h, async () => {
      // The scripted target sets no session, so the flow itself fails after its one hop.
      await handshake
        .loginAs({ kind: 'external_flow', flow }, new AbortController().signal)
        .catch(() => null)
    })
    assert.deepEqual(
      h.sends.map(s => s.forkDial?.forkId),
      [h.forks[0]],
    )
    assert.deepEqual(
      h.state.fork.scopes.map(s => s.forkId),
      [h.forks[0]],
    )
  })

  it('a fork-round hop to a second allowed origin refuses before the wire', async () => {
    const h = harness()
    await inFork(h, async () => {
      await assert.rejects(
        dispatchExchange(h.core, h.state, 'alice', { url: `${SECOND}/x`, method: 'GET' }),
        /fork_scope_unsupported/,
      )
    })
    assert.equal(h.sends.length, 0)
  })

  it('an explore auto-fork commits the round to `fork`, and its release keeps the commitment', async () => {
    const h = harness(0)
    assert.equal(roundUniverseUseOf(h.state.fork), 'none')
    await dispatchExchange(h.core, h.state, 'alice', { url: '/x' })
    assert.equal(roundUniverseUseOf(h.state.fork), 'fork')
    assert.equal(h.sends[0]?.forkDial?.forkId, h.forks[0])
    // A page refusal keeps naming the explore split, and a fork entry checks nothing out.
    assert.throws(() => assertCanonicalUniverse(h.state, 'kovo.ws'), /disposable fork/)
    await assert.rejects(
      inFork(h, async () => assert.fail('the fork callback never runs')),
      /fork_scope_unsupported — enter the fork before/,
    )

    await releaseRoundFork(h.state, h.core)
    assert.deepEqual(activeDialOf(h.state.fork), { kind: 'canonical' })
    assert.equal(roundUniverseUseOf(h.state.fork), 'fork')
    assert.deepEqual(failureOf(await openPageDialOf(h.core, h.state)), {
      kind: 'scope_on_copy',
      entry: 'a browser page',
    })
    for (const [url, refusal] of [
      ['/late', /fork_unavailable — the explore round already released/],
      [`${SECOND}/late`, /fork_scope_unsupported/],
    ] as const)
      await assert.rejects(dispatchExchange(h.core, h.state, 'alice', { url }), refusal)
    assert.equal(h.sends.length, 1, 'no hop after the release reached the wire')
    assert.equal(h.forks.length, 1)
  })

  it('the broker refuses a fork dial whose hop is off the dial canonical origin', () => {
    const forkDial = {
      forkId: 'kovo_fork_a1',
      loopbackOrigin: FORK_ORIGIN,
      canonicalOrigin: ORIGIN,
      s0Epoch: null,
      templateId: null,
    }
    assert.ok(brokerForkDialOf({ origin: ORIGIN, forkDial }))
    assert.throws(() => brokerForkDialOf({ origin: SECOND, forkDial }), /canonical target origin/)
  })
})
