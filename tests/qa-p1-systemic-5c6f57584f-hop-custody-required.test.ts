/**
 * QA P1 `systemic-5c6f57584f`: every prove-host hop carries its round's host-stamped `hopCustody` (required on the
 * prove-send request, `ProveHopRequest`). The seam no longer defaults an unstamped prove hop to `isolated_prove`, so an
 * auth-handshake or csrf warm-up hop of a shared `S_0` explore round (round 0) rides `shared_explore` and its
 * destructive local-lab write is refused (`local_lab_recon_refused`); a proof round's hop stays `isolated_prove`.
 * Hermetic in-memory wire, `$0`, <1s.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import type {
  HopCustody,
  ProveHopRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import type { V9EngineHttpRequest } from '../src/server/engine/live-egress.ts'
import {
  createSeamSend,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { acquireSurfaceCsrfForControl } from '../src/server/verify/coding-prove/choreography/csrf-surface-custody.ts'
import { openRoundAuthHandshake } from '../src/server/verify/coding-prove/prove-auth-handshake-round.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const TARGET = 'http://app.lab.test'

interface Hop {
  readonly method: string
  readonly path: string
  readonly custody: HopCustody
  readonly approved: boolean
  readonly via: string
}

/** A prove-host core whose wire runs the local-lab approval judge on every hop's host-stamped custody. */
function hostOver(round: 0 | 1) {
  const hops: Hop[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: `hop-custody-${randomUUID()}`,
    targetOrigin: TARGET,
    allowedOrigins: [TARGET],
    send: async (_persona, req): Promise<RuntimeHttpResponse> => {
      const url = new URL(req.url)
      const verdict = authorizeStateChange({
        origin: requireCanonicalOrigin(url.origin),
        method: req.method,
        pathAndQuery: `${url.pathname}${url.search}`,
        context: { hopCustody: req.hopCustody },
        localLabAutoApproval: true,
      })
      const hop = { method: req.method, path: url.pathname, custody: req.hopCustody }
      hops.push({ ...hop, approved: verdict.approved, via: verdict.via })
      return verdict.approved
        ? { status: 200, headers: {}, body: '{}' }
        : { status: 403, headers: {}, body: '' }
    },
    endSession: () => {},
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const opened = openRoundSandbox(
    core,
    1,
    round,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { core, state: opened.state, hops }
}

const destructiveFlow = {
  kind: 'external_flow' as const,
  flow: {
    label: 'wipe',
    steps: [
      { request: { method: 'POST', url: '/login', body: '{}' } },
      { request: { method: 'DELETE', url: '/api/projects/seeded-1' } },
    ],
  },
}

describe('auth-handshake hops carry their round custody', () => {
  it('shared explore round: the DELETE handshake hop is shared_explore and refused', async () => {
    const h = hostOver(0)
    assert.equal(h.state.explore, true)
    const api = openRoundAuthHandshake(h.core, h.state, {})
    await api.loginAs(destructiveFlow, h.state.signal).catch(() => undefined)
    const del = h.hops.find(x => x.method === 'DELETE')
    assert.ok(del, JSON.stringify(h.hops))
    assert.equal(del.custody, 'shared_explore', 'never silently isolated_prove')
    assert.equal(del.approved, false)
    assert.equal(del.via, 'local_lab_recon_refused')
    assert.ok(h.hops.every(x => x.custody === 'shared_explore'))
  })

  it('isolated proof round: the same DELETE hop is isolated_prove and approved', async () => {
    const h = hostOver(1)
    assert.equal(h.state.explore, false)
    const api = openRoundAuthHandshake(h.core, h.state, {})
    await api.loginAs(destructiveFlow, h.state.signal).catch(() => undefined)
    const del = h.hops.find(x => x.method === 'DELETE')
    assert.ok(del, JSON.stringify(h.hops))
    assert.equal(del.custody, 'isolated_prove')
    assert.equal(del.approved, true)
    assert.equal(del.via, 'local_lab')
  })
})

describe('csrf warm-up hops carry their round custody', () => {
  async function warm(round: 0 | 1): Promise<readonly Hop[]> {
    const h = hostOver(round)
    // A settling round (the warm-up's gate) of either custody.
    const state = {
      ...h.state,
      settlementIntent: { kind: 'tenancy' as const, mode: 'write' as const },
    }
    const hop = {
      persona: 'alice',
      method: 'POST',
      resolvedUrl: new URL(`${TARGET}/api/items`),
      resolvedHeaders: {},
    }
    await acquireSurfaceCsrfForControl(h.core, state, hop)
    assert.ok(h.hops.length >= 1, 'the warm-up reached the wire')
    return h.hops
  }

  it('shared explore round: the warm-up hop is shared_explore', async () => {
    const hops = await warm(0)
    assert.ok(
      hops.every(x => x.custody === 'shared_explore'),
      JSON.stringify(hops),
    )
  })

  it('isolated proof round: the warm-up hop is isolated_prove', async () => {
    const hops = await warm(1)
    assert.ok(
      hops.every(x => x.custody === 'isolated_prove' && x.approved),
      JSON.stringify(hops),
    )
  })
})

describe('createSeamSend: a prove hop forwards its own custody, never a default', () => {
  function seam() {
    const wires: V9EngineHttpRequest[] = []
    const counters = new Map<string, number>()
    const transport = async (wire: V9EngineHttpRequest) => {
      wires.push(wire)
      return { status: 200, headers: {}, bodyText: '' }
    }
    const st: SeamBridgeState = {
      runId: `seam-${randomUUID()}`,
      seam: {
        hostRuntime: liveHostRuntime,
        v9Transport: transport,
      } as unknown as V9Option7ExecutionSeam,
      counters,
      refusals: new Map(),
      visited: new Set(),
      bump: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    }
    return { wires, sends: createSeamSend(st, new Set(), () => {}, st.seam.v9Transport!) }
  }

  it('stamps exactly the hop custody; the agent shared send is shared_explore', async () => {
    const { wires, sends } = seam()
    const signal = AbortSignal.timeout(2_000)
    const url = `${TARGET}/api/items/1`
    for (const hopCustody of ['shared_explore', 'isolated_prove', 'isolated_fork_explore'] as const)
      await sends.proveSend(
        'anonymous',
        { method: 'DELETE', url, hopCustody, round: { kind: 'no_round', reason: 'test' } },
        signal,
      )
    await sends.send('anonymous', {
      method: 'DELETE',
      url,
      round: { kind: 'no_round', reason: 'test' },
    })
    assert.deepEqual(
      wires.map(w => w.hopCustody),
      ['shared_explore', 'isolated_prove', 'isolated_fork_explore', 'shared_explore'],
    )
  })

  it('compile-time: hopCustody cannot be omitted on a prove hop', () => {
    type ProveReq = Parameters<ReturnType<typeof createSeamSend>['proveSend']>[1]
    // @ts-expect-error -- an unstamped prove hop is a compile error (no silent `isolated_prove` fallback).
    const unstamped: ProveReq = { method: 'GET', url: `${TARGET}/x` }
    const stamped: ProveHopRequest = { ...unstamped, hopCustody: 'shared_explore' }
    assert.equal(stamped.hopCustody, 'shared_explore')
  })
})
