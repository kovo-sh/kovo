/**
 * Sandbox SDK exposure of the universal host-settled proofs: the staged `kovo_verify.ts` SDK and the plain reproducer
 * runtime expose the same `ctx.prove.*` / `ctx.promoteCapability` RPC surface, share the proof-call contract (normalize,
 * hydrate, route aliases), and keep callable `ctx.canary` / `ctx.oast` namespaces (`.mint/.check/.wait/.poll`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { UNIVERSAL_PROVE_SDK_METHODS } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { UNIVERSAL_PROVE_OPS, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'
import { createReproducerContext } from '../worker/kovo_verify/reproducer.ts'

test('SDK surface parity: the staged-SDK bridge and the plain reproducer runtime expose the same ctx.prove.* methods', async () => {
  for (const m of UNIVERSAL_PROVE_SDK_METHODS) {
    assert.equal(UNIVERSAL_PROVE_OPS[m], `prove.${m}`, `ctx.prove.${m} forwards to prove.${m}`)
  }
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx } = createReproducerContext({
    context: { runId: 'run-parity', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => (calls.push({ op, args }), { ok: true, arm: 'cap:hop_x:promoted_1' }),
  })
  for (const m of UNIVERSAL_PROVE_SDK_METHODS) await ctx.prove[m]({ path: '/x' })
  await ctx.promoteCapability({
    exchange: { exchangeId: 'ex-1' } as never,
    leafPath: 'json:$.token',
  })
  assert.deepEqual(
    calls.map(c => c.op),
    [...UNIVERSAL_PROVE_SDK_METHODS.map(m => `prove.${m}`), 'promoteCapability'],
  )
  assert.equal(calls.at(-1)!.args.exchangeId, 'ex-1')
  assert.equal('exchange' in calls.at(-1)!.args, false)
})

test('reproducer ctx.prove.isolation / mutation share the staged SDK proof-call contract (normalize, hydrate, route aliases)', async () => {
  const claim = (id: string) => ({ kind: 'status', exchangeId: id, expected: [200] }) as never
  let verdict = true
  const calls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx, collectOutput } = createReproducerContext({
    context: { runId: 'run-claims', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => {
      calls.push({ op, args })
      const n = calls.length
      return op === 'prove.mutation'
        ? {
            ok: verdict,
            claim: claim(`ex-m${n}`),
            delta: { before: 1, after: 2 },
            missingEvidence: [],
          }
        : {
            ok: verdict,
            control: { exchangeId: `ex-c${n}`, body: '{"a":1}' },
            claims: [claim(`ex-i${n}`)],
          }
    },
  })
  verdict = false
  await ctx.prove.isolation({ route: '/a', probePersona: 'bob' })
  verdict = true
  const iso = await ctx.prove.isolation({
    route: '/a',
    probePersona: 'bob',
    probe: { capability: { handle: ' cap:h1 ' } },
  })
  assert.equal(
    (iso.control as { json?: unknown }).json !== undefined,
    true,
    'control/probe arms are hydrated',
  )
  assert.equal(
    (calls[1]!.args.probe as { capability: unknown }).capability,
    'cap:h1',
    'capabilities are normalized',
  )
  await ctx.prove.mutation({ read: '/r', mutate: { method: 'POST', path: '/w' }, fieldPath: 'x' })
  assert.equal(calls[2]!.op, 'prove.mutation')
  assert.equal(calls[2]!.args.readRoute, '/r', 'persisted-mutation route aliases apply')
  assert.deepEqual(calls[2]!.args.mutation, { method: 'POST', path: '/w' })
  assert.equal(
    'proofClaims' in collectOutput(),
    false,
    'host-settled proofs are not re-transported in the transcript summary',
  )
  await assert.rejects(() => ctx.prove.isolation([] as never), /requires an argument object/)
})

test('callable ctx.canary / ctx.oast: staged SDK fallback, host-bridge wrapping and the plain reproducer runtime keep .mint/.check/.wait/.poll', async () => {
  const rpcDir = mkdtempSync(join(tmpdir(), 'kovo-callable-oob-'))
  const env = { ctx: process.env.KOVO_RPC_CONTEXT_FILE, tok: process.env.KOVO_RPC_TOKEN_FILE }
  try {
    writeFileSync(
      join(rpcDir, 'context.json'),
      JSON.stringify({
        nonce: 'n-1',
        runId: 'run-callable',
        targetOrigins: ['http://127.0.0.1:9'],
      }),
    )
    writeFileSync(join(rpcDir, 'token'), 'tok')
    process.env.KOVO_RPC_CONTEXT_FILE = join(rpcDir, 'context.json')
    process.env.KOVO_RPC_TOKEN_FILE = join(rpcDir, 'token')
    const calls: Array<{ op: string; args: Record<string, unknown> }> = []
    const stub = (c: VerifyContext): VerifyContext => {
      ;(c as unknown as { callRpc: unknown }).callRpc = async (
        op: string,
        args: Record<string, unknown>,
      ) => (
        calls.push({ op, args }),
        { token: `tok-${calls.length}`, exchangeId: `ex-${calls.length}`, url: '', dnsHost: '' }
      )
      return c
    }
    type Callable = ((o?: unknown) => Promise<{ token: string }>) &
      Record<'mint' | 'check' | 'wait' | 'poll', (...a: unknown[]) => Promise<unknown>>
    const ns = (c: VerifyContext, k: 'canary' | 'oast'): Callable =>
      (c as unknown as Record<string, Callable>)[k]!
    const native = stub(new VerifyContext())
    for (const k of ['canary', 'oast'] as const) {
      assert.equal(typeof ns(native, k), 'function', `ctx.${k} is callable`)
      for (const m of ['mint', 'check', 'wait', 'poll'] as const)
        assert.equal(typeof ns(native, k)[m], 'function', `ctx.${k}.${m} kept`)
    }
    await ns(native, 'canary')('seed-label')
    await ns(native, 'oast')({ label: 'oast-label' })
    await ns(native, 'oast').mint('mint-label')
    await ns(native, 'oast').poll('tok-1', { timeoutMs: 10 })
    assert.deepEqual(
      calls.map(c => [c.op, c.args.action, c.args.label ?? null]),
      [
        ['oob', 'mint', 'seed-label'],
        ['oob', 'mint', 'oast-label'],
        ['oob', 'mint', 'mint-label'],
        ['oob', 'wait', null],
      ],
    )
    // A host bridge getter on the prototype chain (the tenancy-aware reproducer shim) is wrapped, never shadowed.
    const minted: unknown[] = []
    class Bridged extends VerifyContext {
      get canary() {
        return {
          mint: async (o?: unknown) => (minted.push(o), { token: 'kovo_tc_bridge' }),
          check: async () => ({ hit: false }),
        }
      }
    }
    const bridged = stub(new Bridged())
    assert.equal(
      (await ns(bridged, 'canary')({ purpose: 'victim_seed', principalId: 'alice' })).token,
      'kovo_tc_bridge',
    )
    assert.deepEqual(minted, [{ purpose: 'victim_seed', principalId: 'alice' }])
    assert.equal(
      typeof ns(bridged, 'canary').poll,
      'function',
      'a bridge namespace without wait still polls (via check)',
    )
  } finally {
    process.env.KOVO_RPC_CONTEXT_FILE = env.ctx
    process.env.KOVO_RPC_TOKEN_FILE = env.tok
    if (env.ctx === undefined) delete process.env.KOVO_RPC_CONTEXT_FILE
    if (env.tok === undefined) delete process.env.KOVO_RPC_TOKEN_FILE
    rmSync(rpcDir, { recursive: true, force: true })
  }
  const rcalls: Array<{ op: string; args: Record<string, unknown> }> = []
  const { ctx, collectOutput } = createReproducerContext({
    context: { runId: 'run-repro', targetOrigins: ['http://127.0.0.1:9'] },
    rpc: async (op, args) => (
      rcalls.push({ op, args }),
      { token: `rt-${rcalls.length}`, exchangeId: 'x', url: '', dnsHost: '' }
    ),
  })
  await ctx.canary('repro-canary')
  await ctx.oast({ label: 'repro-oast' })
  await ctx.oast.mint({ label: 'repro-mint' })
  await ctx.canary.poll('rt-1', 5)
  assert.deepEqual(
    rcalls.map(c => [c.args.action, c.args.label ?? null, c.args.timeoutMs ?? null]),
    [
      ['mint', 'repro-canary', null],
      ['mint', 'repro-oast', null],
      ['mint', 'repro-mint', null],
      ['wait', null, 5],
    ],
  )
  assert.deepEqual(collectOutput().oobTokens, ['rt-1', 'rt-2', 'rt-3'])
})
