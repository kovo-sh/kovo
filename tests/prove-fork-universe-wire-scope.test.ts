/**
 * P5C fork wire scope (post-merge P0s): inside a `kovo.fork` round, every round send rides the fork universe or fails
 * closed. The CSRF control-jar warm-up dials the hop's fork (never the live target), a `user.loginAs` handshake refuses
 * with zero hops, and a hop to a second allowed origin is refused instead of being answered by the primary target's
 * fork (host `roundHopDialOf` and the broker's `exchangeOriginRemapOf` both).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { exchangeOriginRemapOf } from '../src/server/boundary/transport/broker-origin-remap.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-router.ts'
import { processHostOrderClock } from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { acquireSurfaceCsrfPreWindow } from '../src/server/verify/coding-prove/auto-armer/csrf-surface.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { runInFork } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4329'
const SECOND = 'http://127.0.0.1:4330'
const FORK_ORIGIN = 'http://127.0.0.1:42001'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
])

function harness() {
  const sends: RuntimeHttpRequest[] = []
  const forks: string[] = []
  const port: LabForkPort = {
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      const forkId = `kovo_fork_${String(forks.length + 1).padStart(16, '0')}`
      forks.push(forkId)
      const connection = {
        engine: 'sqlite',
        container: `c-${forkId}`,
        file: `/d/${forkId}`,
      } as const
      return {
        kind: 'forked',
        fork: {
          ...{ forkId, backend: 'sqlite_tmpfs', origin: FORK_ORIGIN, connections: [connection] },
          fsSentinel: { kind: 'not_mounted' },
          ...{ containerName: connection.container, dispose: async () => {} },
        },
      }
    },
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
    forkUniverse: { kind: 'bound', port },
    runId: 'p5c-scope',
    targetOrigin: ORIGIN,
    allowedOrigins: [ORIGIN, SECOND],
    personas: PERSONAS,
    send: recording.send,
  })
  const io = { args: {} }
  const { state } = openRoundSandbox(core, 1, 1, io, new Set(), new Map(), [], PROOF_ROUND_IO, null)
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
        dial: h.state.fork.active,
      })
      assert.ok(outcome !== null)
    })
    assert.ok(h.sends.length > 0, 'the warm-up sent')
    for (const req of h.sends) {
      assert.equal(new URL(req.url).origin, ORIGIN, 'the warm-up URL stays canonical')
      assert.deepEqual(req.forkDial, {
        forkId: h.forks[0],
        loopbackOrigin: FORK_ORIGIN,
        canonicalOrigin: ORIGIN,
      })
    }
  })

  it('user.loginAs inside a fork refuses fork_scope_unsupported with zero wire hops', async () => {
    const h = harness()
    const handshake = openRoundAuthHandshake(h.core, h.state, {})
    const flow = { label: 'idp', steps: [{ request: { method: 'POST', url: `${ORIGIN}/login` } }] }
    await inFork(h, async () => {
      await assert.rejects(
        handshake.loginAs({ kind: 'external_flow', flow }, new AbortController().signal),
        /fork_scope_unsupported/,
      )
    })
    assert.equal(h.sends.length, 0)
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

  it('the broker refuses a fork dial whose hop is off the dial canonical origin', () => {
    const forkDial = {
      forkId: 'kovo_fork_a1',
      loopbackOrigin: FORK_ORIGIN,
      canonicalOrigin: ORIGIN,
    }
    assert.ok(exchangeOriginRemapOf(undefined, { origin: ORIGIN, forkDial }))
    assert.throws(
      () => exchangeOriginRemapOf(undefined, { origin: SECOND, forkDial }),
      /canonical target origin/,
    )
  })
})
