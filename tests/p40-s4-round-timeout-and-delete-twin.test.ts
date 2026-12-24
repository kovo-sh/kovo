/**
 * P40-S4 (Rung 1, <1s, `$0`): the registered round wall clock, the same-target destructive control guard and the
 * actionable mint-handle hint.
 *
 *   1. `DEFAULT_PROVE_ROUND_TIMEOUT_MS` / `MAX_PROVE_ROUND_TIMEOUT_MS` live in `run-safety-budgets.ts`; `kovo-run
 *      --timeout-ms <ms>` parses as a positive integer (explore and prove) and its round input clamps to
 *      `min(registered max, remaining run wall)`, counting the bound that clamped it.
 *   2. `kovo.diff` refuses as `sandbox_api_misuse` a control `DELETE` that succeeded on the exact URL the probe then
 *      deleted (`204` then `404`), naming two setup-created targets; distinct targets, a denied control `DELETE` and
 *      a non-`DELETE` control proceed and record.
 *   3. A forged / edited mint handle's refusal says `.slice()` invalidates it and names the slug mint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  kovoRunTimeoutInput,
  parseKovoRunArgv,
  renderKovoRunUsage,
  type KovoRunArgs,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  DEFAULT_PROVE_ROUND_TIMEOUT_MS,
  MAX_PROVE_ROUND_TIMEOUT_MS,
  resolveProveRoundTimeoutMs,
} from '../src/server/run-safety-budgets.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS as HOST_DEFAULT } from '../src/server/verify/coding-prove/prove-host.ts'
import { kovoDiffApi, type KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  assertNoForgedMintHandle,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

const parsed = (argv: readonly string[]): KovoRunArgs => {
  const a = parseKovoRunArgv(argv)
  assert.equal(typeof a, 'object', String(a))
  return a as KovoRunArgs
}

describe('P40-S4 registered round timeout and kovo-run --timeout-ms', () => {
  it('registers the default and a larger bounded max; the prove host re-exports the registered default', () => {
    assert.equal(DEFAULT_PROVE_ROUND_TIMEOUT_MS, 30_000)
    assert.equal(HOST_DEFAULT, DEFAULT_PROVE_ROUND_TIMEOUT_MS)
    assert.ok(MAX_PROVE_ROUND_TIMEOUT_MS > DEFAULT_PROVE_ROUND_TIMEOUT_MS)
    assert.ok(renderKovoRunUsage().includes('--timeout-ms <ms>'))
  })

  it('parses a positive integer in explore and prove mode and refuses anything else', () => {
    assert.equal(parsed(['--timeout-ms', '90000']).timeoutMs, 90_000)
    assert.equal(parsed(['--prove', 'x', '--timeout-ms=45000']).timeoutMs, 45_000)
    assert.equal(parsed([]).timeoutMs, undefined)
    for (const bad of ['abc', '0', '-5', '1.5']) {
      const err = parseKovoRunArgv(['--timeout-ms', bad])
      assert.equal(typeof err, 'string', bad)
      assert.ok((err as string).includes('--timeout-ms needs a positive integer'), String(err))
    }
  })

  it('clamps to min(registered max, remaining run wall) and counts the bound that clamped', () => {
    const counters: string[] = []
    const count = (n: string) => void counters.push(n)
    const now = () => 1_000_000
    assert.deepEqual(kovoRunTimeoutInput(parsed([]), undefined, now, count), {})
    assert.deepEqual(
      kovoRunTimeoutInput(parsed(['--timeout-ms', '90000']), undefined, now, count),
      {
        timeoutMs: 90_000,
      },
    )
    assert.deepEqual(counters, [])
    const huge = parsed(['--timeout-ms', String(MAX_PROVE_ROUND_TIMEOUT_MS * 4)])
    assert.deepEqual(
      kovoRunTimeoutInput(huge, () => null, now, count),
      {
        timeoutMs: MAX_PROVE_ROUND_TIMEOUT_MS,
      },
    )
    const wall = kovoRunTimeoutInput(parsed(['--timeout-ms', '90000']), () => 1_012_500, now, count)
    assert.deepEqual(wall, { timeoutMs: 12_500 })
    assert.deepEqual(counters, [
      'kovo_run.timeout_ms_clamped.registered_max',
      'kovo_run.timeout_ms_clamped.run_wall',
    ])
    assert.deepEqual(resolveProveRoundTimeoutMs(5_000, -10), { timeoutMs: 1, bound: 'run_wall' })
    assert.deepEqual(resolveProveRoundTimeoutMs(5_000, null), {
      timeoutMs: 5_000,
      bound: 'requested',
    })
  })
})

/** A `KovoDiffDeps` over host-recorded loopback exchanges (`recordScopedExchange`, the arm scope's own recorder). */
function harness() {
  let seq = 0
  const recorded: string[] = []
  const send = async (persona: string, method: string, path: string, status: number) => {
    seq += 1
    recordScopedExchange({
      exchangeId: `ex-${seq}`,
      seq,
      origin: 'http://127.0.0.1:4100',
      method,
      path,
      pathAndQuery: path,
      status,
      actorPersona: persona,
      usedHandles: [],
    } as unknown as RecordedProveExchange)
  }
  const deps: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => fn(...args),
    onCounter: undefined,
    bind: () => {},
    view: r => Object.freeze({ id: r.exchangeId, status: r.status }),
    isOwnerCanary: () => false,
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    record: () => void recorded.push('record'),
    crossSite: { kind: 'none' },
  }
  return { diff: kovoDiffApi(deps), send, recorded }
}

describe('P40-S4 same-target destructive control guard', () => {
  it('refuses a successful control DELETE that consumed the probe target (204 -> 404)', async () => {
    const h = harness()
    await assert.rejects(
      h.diff({
        setup: () => '/api/notes/7',
        control: (s: string) => h.send('owner', 'DELETE', s, 204),
        probe: (s: string) => h.send('outsider', 'DELETE', s, 404),
      }),
      (e: unknown) => {
        assert.ok(e instanceof ProveSandboxApiMisuseError)
        assert.equal(e.reasonCode, 'sandbox_api_misuse')
        assert.ok(e.message.includes("consumed the probe's target"), e.message)
        assert.ok(e.message.includes('create two resources in setup'), e.message)
        return true
      },
    )
    assert.deepEqual(h.recorded, [])
  })

  const proceeds: ReadonlyArray<{
    readonly name: string
    readonly control: readonly [string, string, number]
    readonly probe: readonly [string, string, number]
  }> = [
    {
      name: 'distinct targets',
      control: ['DELETE', '/api/notes/7', 204],
      probe: ['DELETE', '/api/notes/8', 404],
    },
    {
      name: 'a denied control DELETE',
      control: ['DELETE', '/api/notes/7', 403],
      probe: ['DELETE', '/api/notes/7', 204],
    },
    {
      name: 'a non-DELETE control',
      control: ['GET', '/api/notes/7', 200],
      probe: ['DELETE', '/api/notes/7', 404],
    },
  ]
  for (const c of proceeds) {
    it(`proceeds and records with ${c.name}`, async () => {
      const h = harness()
      const res = await h.diff({
        control: () => h.send('owner', ...c.control),
        probe: () => h.send('outsider', ...c.probe),
      })
      assert.deepEqual(res.probe, { id: 'ex-2', status: c.probe[2] })
      assert.deepEqual(h.recorded, ['record'])
    })
  }
})

describe('P40-S4 forged mint-handle hint', () => {
  it('says .slice() invalidates a handle and names the slug-format mint', () => {
    assert.throws(
      () => assertNoForgedMintHandle('/api/notes/__KOVO_MINT_0123abcd', 'url'),
      (e: unknown) => {
        assert.ok(e instanceof ProveSandboxApiMisuseError)
        assert.equal(e.reasonCode, 'sandbox_api_misuse')
        assert.ok(e.message.includes('h.slice()'), e.message)
        assert.ok(e.message.includes("kovo.mint('victimCanary', { format: 'slug' })"), e.message)
        return true
      },
    )
  })
})
