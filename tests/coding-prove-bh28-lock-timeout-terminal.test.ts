import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TerminalOraclePointerRef } from '../src/server/terminal-oracle-registry.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { CODING_SWARM_PROOF_API_PREAMBLE } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { KOVO_CORE_MEMBERS } from '../src/server/verify/coding-prove/sdk-prove-spec.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { consoleNotesOf } from './helpers/console-notes.ts'

const PERSONAS = [
  { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
] as const

describe('BH28 round timeout: cleanup signal isolation and microtask starvation', () => {
  it('timed-out script continuations park; only afterEach cleanups reach the wire', async () => {
    const sent: string[] = []
    const runtime = virtualHostRuntime()
    const inFlight = Promise.withResolvers<void>()
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runtime,
      runId: 'bh28-timeout',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async (_persona, req, signal) => {
        sent.push(`${req.method} ${new URL(req.url).pathname}`)
        if (new URL(req.url).pathname === '/api/slow') {
          inFlight.resolve()
          await new Promise<void>((_resolve, reject) => {
            signal?.addEventListener('abort', () => reject(new Error('aborted')), { once: true })
          })
        }
        return { status: 200, headers: {}, body: '{}' }
      },
    })
    const started = Date.now()
    const round = host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 80,
      script: `
        afterEach(async () => { await kovo.user('alice').fetch('/api/cleanup', { method: 'DELETE' }) })
        try { await kovo.user('alice').fetch('/api/slow') } catch {}
        for (;;) { try { await kovo.user('alice').fetch('/api/write', { method: 'POST' }) } catch {} }
      `,
    })
    await inFlight.promise
    await runtime.advance(80 + ORIGIN_QUIESCE_HOLD_MAX_MS)
    const out = await round
    assert.equal(out.reasonCode, 'sandbox_timeout')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'post-timeout-catch-loop',
      ms: Date.now() - started,
      budgetMs: 5_000,
    })
    assert.ok(sent.includes('DELETE /api/cleanup'), 'cleanup runs under its own live signal')
    assert.ok(
      !sent.includes('POST /api/write'),
      'timed-out continuation never issues a brokered write',
    )
  })

  it('a catch-and-retry loop over failing user.fetch calls cannot starve the round timeout', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-spin',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const started = Date.now()
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      timeoutMs: 60,
      script: `for (;;) { try { await kovo.user('alice').fetch(42) } catch {} }`,
    })
    assert.equal(out.reasonCode, 'sandbox_timeout')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bad-arg-catch-loop',
      ms: Date.now() - started,
      budgetMs: 5_000,
    })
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
    personas: attestedPersonas([...PERSONAS]),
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
  await kovo.control('revocationEvent', () => kovo.user('alice').fetch('/api/session/revoke', { method: 'POST' }))
  await kovo.control(() => kovo.users.anon.fetch('/api/me'))
  await kovo.control('controlBaselineReadback', () => kovo.user('alice').fetch('/api/public'))
  await kovo.probe(() => kovo.user('alice').fetch('/api/me'))
  await kovo.user('alice').fetch('/api/me')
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
  it('exposes TextEncoder/TextDecoder and surfaces console.log lines on non-confirmed verdicts', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-note',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        const bytes = new TextEncoder().encode('héllo')
        console.log('bytes', bytes.length)
        console.log('decoded', new TextDecoder().decode(bytes))
        for (let i = 0; i < 50; i++) console.log('loop', { i })
        await kovo.user('alice').fetch('/api/x')
      `,
    })
    assert.equal(out.confirmed, false)
    const lines = out.console?.round1 ?? []
    assert.deepEqual(lines.slice(0, 2), ['bytes 6', 'decoded héllo'])
    assert.equal(lines.filter(l => l.startsWith('loop ')).length, 50)
    assert.equal(lines.at(-1), 'loop {"i":49}')
  })

  it('the preamble lists the core kovo.* members, all live; every runtime member is in the SDK spec', async () => {
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'bh28-note-contract',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([...PERSONAS]),
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      script: `
        console.log('members', Object.keys(kovo).sort().join(','))
        await kovo.user('alice').fetch('/api/x')
      `,
    })
    const members = consoleNotesOf(out)['members']?.split(',') ?? []
    assert.ok(members.includes('probe'), `runtime members: ${members.join(',')}`)
    for (const gone of ['note', 'http', 'prove', 'diff', 'bind', 'browser'])
      assert.equal(members.includes(gone), false, gone)
    // The Script API member line is the core surface; the rest of the runtime is typed in kovo.d.ts.
    const documented =
      /^- kovo members: (.+)$/m.exec(CODING_SWARM_PROOF_API_PREAMBLE)?.[1]?.split(' ') ?? []
    assert.deepEqual(documented, [...KOVO_CORE_MEMBERS])
    for (const m of documented) assert.ok(members.includes(m), `kovo.${m} is live`)
    for (const m of members)
      assert.ok(Object.hasOwn(SDK_SURFACE_SPEC.members, m), `kovo.d.ts documents kovo.${m}`)
  })
})
