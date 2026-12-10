import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { RouteFamilyRwLock } from '../src/server/verify/coding-prove/route-family-lock.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const tick = () => new Promise<void>(resolve => setImmediate(resolve))

/** Tracks resolution of an acquire() promise without awaiting it. */
function track(p: Promise<() => void>): {
  readonly done: () => boolean
  readonly release: () => Promise<() => void>
} {
  let settled = false
  void p.then(() => {
    settled = true
  })
  return { done: () => settled, release: () => p }
}

const liveEntries = (lock: RouteFamilyRwLock): number =>
  (lock as unknown as { states: Map<string, unknown> }).states.size

describe('BH28 RouteFamilyRwLock grant accounting', () => {
  it('[read, write]: a granted writer excludes a reader arriving in the grant microtask gap', async () => {
    const lock = new RouteFamilyRwLock()
    const releaseRead = await lock.acquire('k', 'read')
    const writer = track(lock.acquire('k', 'write'))
    await tick()
    assert.equal(writer.done(), false, 'writer waits for the active reader')

    releaseRead()
    // Same synchronous turn as the grant: the writer has not resumed yet but already owns the lease.
    const lateReader = track(lock.acquire('k', 'read'))
    await tick()
    assert.equal(writer.done(), true)
    assert.equal(
      lateReader.done(),
      false,
      'reader must not enter while the granted writer holds the lease',
    )

    ;(await writer.release())()
    await tick()
    assert.equal(lateReader.done(), true)
    ;(await lateReader.release())()
    assert.equal(liveEntries(lock), 0, 'idle entry is disposed')
  })

  it('[read, read] behind a queued writer stays FIFO; double release never over-decrements', async () => {
    const lock = new RouteFamilyRwLock()
    const r1 = await lock.acquire('k', 'read')
    const w = track(lock.acquire('k', 'write'))
    const r2 = track(lock.acquire('k', 'read'))
    const r3 = track(lock.acquire('k', 'read'))
    await tick()
    assert.deepEqual([w.done(), r2.done(), r3.done()], [false, false, false])

    r1()
    r1() // idempotent
    await tick()
    assert.deepEqual([w.done(), r2.done(), r3.done()], [true, false, false])

    const releaseW = await w.release()
    releaseW()
    releaseW()
    await tick()
    assert.deepEqual(
      [r2.done(), r3.done()],
      [true, true],
      'consecutive readers are granted together',
    )

    const w2 = track(lock.acquire('k', 'write'))
    await tick()
    assert.equal(w2.done(), false, 'writer excluded while both readers hold the lease')
    const releaseR2 = await r2.release()
    releaseR2()
    releaseR2()
    await tick()
    assert.equal(w2.done(), false, 'double release of one reader must not admit the writer early')
    ;(await r3.release())()
    await tick()
    assert.equal(w2.done(), true)
    ;(await w2.release())()
    assert.equal(liveEntries(lock), 0)
  })

  it('a stale release never deletes a re-created live entry', async () => {
    const lock = new RouteFamilyRwLock()
    const first = await lock.acquire('k', 'write')
    first()
    assert.equal(liveEntries(lock), 0)
    const second = await lock.acquire('k', 'write')
    first()
    const waiter = track(lock.acquire('k', 'read'))
    await tick()
    assert.equal(waiter.done(), false, 'second writer still owns the live entry')
    second()
    await tick()
    assert.equal(waiter.done(), true)
    ;(await waiter.release())()
  })
})

const PERSONAS = [{ id: 'alice', tenant: 't-a', role: 'member', authenticated: true }] as const

describe('BH28 round timeout: cleanup signal isolation and microtask starvation', () => {
  it('timed-out script continuations park; only kovo.defer cleanups reach the wire', async () => {
    const sent: string[] = []
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-timeout',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [...PERSONAS],
      send: async (_persona, req, signal) => {
        sent.push(`${req.method} ${new URL(req.url).pathname}`)
        if (new URL(req.url).pathname === '/api/slow') {
          await new Promise<void>((_resolve, reject) => {
            signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
          })
        }
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const started = Date.now()
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 80,
      script: `
        kovo.defer(async () => { await kovo.http('alice', { method: 'DELETE', url: '/api/cleanup' }) })
        try { await kovo.http('alice', { url: '/api/slow' }) } catch {}
        for (;;) { try { await kovo.http('alice', { method: 'POST', url: '/api/write' }) } catch {} }
      `,
    })
    assert.equal(out.reasonCode, 'sandbox_timeout')
    assert.ok(Date.now() - started < 5_000, 'host never hangs on a post-timeout catch loop')
    assert.ok(sent.includes('DELETE /api/cleanup'), 'cleanup runs under its own live signal')
    assert.ok(
      !sent.includes('POST /api/write'),
      'timed-out continuation never issues a brokered write',
    )
  })

  it('a catch-and-retry loop over failing kovo.http calls cannot starve the round timeout', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-spin',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [...PERSONAS],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const started = Date.now()
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 60,
      script: `for (;;) { try { await kovo.http('alice', 42) } catch {} }`,
    })
    assert.equal(out.reasonCode, 'sandbox_timeout')
    assert.ok(Date.now() - started < 5_000)
  })
})

type Captured = Extract<TerminalOraclePointerRef, { kind: 'v8_family' } | { kind: 'single_hop' }>

function spyHost(statusOf: (path: string) => number) {
  const calls: Captured[] = []
  const real = createKernel()
  const kernel = {
    ...real,
    evaluateTerminalOracle: (_fl: HostFactLog, ref: TerminalOraclePointerRef) => {
      calls.push(ref as Captured)
      return { confirmed: false, kind: ref.kind, familyOrRule: 'spy', reason: 'spy_rejected' }
    },
  } as typeof real
  // Every hop is "recorded": the transport stamps its id and the binding's recordedIds holds it. The real (empty)
  // fact log projects no host exchange, so a non-4xx control is never a path-leaving redirect control.
  const recordedIds = new Set<string>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({
      kind: 'recorded',
      factLog: new HostFactLog({ runId: 'bh28-terminal' }),
      recordedIds,
    }),
    runId: 'bh28-terminal',
    targetOrigin: 'http://127.0.0.1:9',
    personas: [...PERSONAS],
    kernel,
    send: async (_persona, req) => {
      const id = `bh28-terminal:x${++seq}`
      recordedIds.add(id)
      return {
        status: statusOf(new URL(req.url).pathname),
        headers: { 'x-kovo-exchange-id': id },
        body: '{}',
      }
    },
  })
  return { host, calls }
}

const TERMINAL_SCRIPT = `
  await kovo.http('alice', { method: 'POST', url: '/api/session/revoke', role: 'revocationEvent' })
  await kovo.http('anonymous', { url: '/api/me', role: 'control' })
  await kovo.http('alice', { url: '/api/public', role: 'control' })
  await kovo.http('alice', { url: '/api/me', role: 'probe' })
  await kovo.http('alice', { url: '/api/me', role: 'hypothesis' })
`
const statusOf = (path: string) => (path === '/api/me' ? 401 : 200)

describe('BH28 terminal settlement forwards genuine recorded controls and roles', () => {
  it('v8_family: role-field bindings + denied pre-chain controls + persona role labels', async () => {
    const { host, calls } = spyHost(statusOf)
    const out = await host.runProofScript({
      oracle: 'temporal_revocation',
      script: TERMINAL_SCRIPT,
    })
    assert.equal(out.reasonCode, 'spy_rejected')
    const ref = calls[0]
    assert.ok(ref && ref.kind === 'v8_family')
    const raw = ref.rawInput as Record<string, unknown>
    const ids = raw['exchangeIds'] as string[]
    assert.equal(ids.length, 5)
    assert.equal(raw['revocationEvent'], ids[0])
    assert.equal(raw['control'], ids[1], 'first declaration wins')
    assert.notEqual(
      raw['hypothesis'],
      ids[4],
      'host-owned keys are never overwritten by a role tag',
    )
    assert.deepEqual(
      ref.econCtx?.preChainControlExchangeIds,
      [ids[1]],
      'only the denied control is forwarded',
    )
    assert.deepEqual(ref.econCtx?.citedExchangeIds, ids)
    assert.deepEqual(ref.econCtx?.personaRoleLabels, { alice: 'member' })
  })

  it('single_hop: every control tag is a control arm; only denied ones set expectControlDenied', async () => {
    const { host, calls } = spyHost(statusOf)
    await host.runProofScript({ oracle: 'auth_state_machine', script: TERMINAL_SCRIPT })
    const ref = calls[0]
    assert.ok(ref && ref.kind === 'single_hop')
    const receipt = ref.receipt as { exchangeIds: string[]; expectControlDenied?: boolean }
    const ids = receipt.exchangeIds
    assert.equal(receipt.expectControlDenied, true)
    assert.equal(ref.armOverrides?.get(ids[1]!), 'control')
    assert.equal(
      ref.armOverrides?.get(ids[2]!),
      'control',
      'a non-denied control-tagged exchange keeps its declared control arm (never the default probe)',
    )
    assert.equal(ref.armOverrides?.get(ids[3]!), 'probe')

    const clean = spyHost(() => 200)
    await clean.host.runProofScript({ oracle: 'auth_state_machine', script: TERMINAL_SCRIPT })
    const cleanRef = clean.calls[0]
    assert.ok(cleanRef && cleanRef.kind === 'single_hop')
    assert.equal(
      (cleanRef.receipt as { expectControlDenied?: boolean }).expectControlDenied,
      undefined,
    )
    const cleanIds = (cleanRef.receipt as { exchangeIds: string[] }).exchangeIds
    assert.equal(cleanRef.armOverrides?.get(cleanIds[1]!), 'control', 'a 200 control keeps its arm')
  })
})

describe('BH28 sandbox ergonomics', () => {
  it('exposes TextEncoder/TextDecoder and surfaces kovo.note diagnostics on non-confirmed verdicts', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-note',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [...PERSONAS],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const bytes = new TextEncoder().encode('héllo')
        kovo.note('bytes', bytes.length)
        kovo.note('decoded', new TextDecoder().decode(bytes))
        for (let i = 0; i < 50; i++) kovo.note('loop', { i })
        await kovo.http('alice', { url: '/api/x' })
      `,
    })
    assert.equal(out.confirmed, false)
    assert.match(out.hint ?? '', /script notes: bytes=6; decoded=héllo; loop=\{"i":49\}/)

    const misuse = await host.runProofScript({ oracle: 'tenancy_canary', script: `kovo.note('')` })
    assert.equal(misuse.reasonCode, 'sandbox_api_misuse')
  })

  it('every runtime kovo.* sandbox member is documented in the LLM-facing proof-script API preamble', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-note-contract',
      targetOrigin: 'http://127.0.0.1:9',
      personas: [...PERSONAS],
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        kovo.note('members', Object.keys(kovo).sort().join(','))
        await kovo.http('alice', { url: '/api/x' })
      `,
    })
    const members = /script notes: members=([\w,]+)/.exec(out.hint ?? '')?.[1]?.split(',') ?? []
    assert.ok(members.indexOf('note') >= 0, `runtime members: ${members.join(',')}`)
    // Down-only: pre-existing members (774fccc9) not yet in the preamble. Shrink, never grow.
    const knownUndocumented = new Set(['ws'])
    for (const m of members) {
      if (knownUndocumented.has(m)) continue
      assert.ok(
        CODING_SWARM_PROOF_API_PREAMBLE.indexOf(`kovo.${m}`) >= 0,
        `preamble documents kovo.${m}`,
      )
    }
  })
})
