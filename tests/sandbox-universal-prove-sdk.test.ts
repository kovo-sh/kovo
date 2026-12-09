/**
 * Sandbox SDK exposure of the universal host-settled proofs: the staged `kovo_verify.ts` SDK forwards every
 * `ctx.prove.*` / `ctx.promoteCapability` method to its host RPC op, keeps the proof-call contract (normalize,
 * hydrate, route aliases), and keeps callable `ctx.canary` / `ctx.oast` namespaces (`.mint/.check/.wait/.poll`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { UNIVERSAL_PROVE_SDK_METHODS } from '../src/server/verify/script/plain-reproducer-shim.ts'
import { UNIVERSAL_PROVE_OPS, VerifyContext } from '../worker/kovo_verify/kovo_verify.ts'

type RpcCall = { op: string; args: Record<string, unknown> }
/** A staged-SDK `VerifyContext` whose brokered RPC is the given recorder (no socket, no container). */
function stagedContext(rpc: (op: string, args: Record<string, unknown>) => unknown): VerifyContext {
  const ctx = Object.create(VerifyContext.prototype) as VerifyContext
  Object.assign(ctx, {
    callRpc: async (op: string, args: Record<string, unknown>) => rpc(op, args),
    recordProofClaims: () => {},
  })
  return ctx
}

test('SDK surface: the shim tables and the staged SDK forward every ctx.prove.* method to its prove.<method> op', async () => {
  for (const m of UNIVERSAL_PROVE_SDK_METHODS) {
    assert.equal(UNIVERSAL_PROVE_OPS[m], `prove.${m}`, `ctx.prove.${m} forwards to prove.${m}`)
  }
  const calls: RpcCall[] = []
  const ctx = stagedContext(
    (op, args) => (calls.push({ op, args }), { ok: true, arm: 'cap:hop_x:promoted_1' }),
  )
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

test('staged SDK ctx.prove.isolation / mutation proof-call contract (normalize, hydrate, route aliases)', async () => {
  const claim = (id: string) => ({ kind: 'status', exchangeId: id, expected: [200] }) as never
  let verdict = true
  const calls: RpcCall[] = []
  const ctx = stagedContext((op, args) => {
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
  await assert.rejects(() => ctx.prove.isolation([] as never), /requires an argument object/)
})

test('callable ctx.canary / ctx.oast: staged SDK fallback and host-bridge wrapping keep .mint/.check/.wait/.poll', async () => {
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
})
