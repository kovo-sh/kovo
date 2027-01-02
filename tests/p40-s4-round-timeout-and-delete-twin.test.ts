/**
 * P40-S4 (Rung 1, <1s, `$0`): the registered round wall clock, destructive control rounds and the
 * actionable mint-handle hint.
 *
 *   1. `DEFAULT_PROVE_ROUND_TIMEOUT_MS` / `MAX_PROVE_ROUND_TIMEOUT_MS` live in `run-safety-budgets.ts`; `kovo-run
 *      --timeout-ms <ms>` parses as a positive integer (explore and prove) and its round input clamps to
 *      `min(registered max, remaining run wall)`, counting the bound that clamped it.
 *   2. The phase engine (`runDiffArms`) records every control / probe `DELETE` pair, same-target (`204` then `404`) included: the kernel
 *      alone judges the round.
 *   3. A forged / edited mint handle's refusal says `.slice()` invalidates it and names the slug mint.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  kovoRunTimeoutInput,
  parseKovoRunCommand,
  renderKovoRunUsage,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  DEFAULT_PROVE_ROUND_TIMEOUT_MS,
  MAX_PROVE_ROUND_TIMEOUT_MS,
  resolveProveRoundTimeoutMs,
} from '../src/server/run-safety-budgets.ts'
import { DEFAULT_PROVE_ROUND_TIMEOUT_MS as HOST_DEFAULT } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  type DiffArmCallbacks,
  type KovoDiffDeps,
  NO_BROWSER_RECEIPT,
  runDiffArms,
} from '../src/server/verify/coding-prove/prove-diff.ts'
import { recordScopedExchange } from '../src/server/verify/coding-prove/prove-exchange-scope.ts'
import {
  differentialOf,
  newRoundPhaseLedger,
} from '../src/server/verify/coding-prove/prove-phase-ledger.ts'
import { NO_READBACKS } from '../src/server/verify/coding-prove/prove-phase-runner.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  assertNoForgedMintHandle,
  ProveSandboxApiMisuseError,
} from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'

const parsed = (argv: readonly string[]) => kovoRunCommandOf('script', argv)

describe('P40-S4 registered round timeout and kovo-run --timeout-ms', () => {
  it('registers the default and a larger bounded max; the prove host re-exports the registered default', () => {
    assert.equal(DEFAULT_PROVE_ROUND_TIMEOUT_MS, 30_000)
    assert.equal(HOST_DEFAULT, DEFAULT_PROVE_ROUND_TIMEOUT_MS)
    assert.ok(MAX_PROVE_ROUND_TIMEOUT_MS > DEFAULT_PROVE_ROUND_TIMEOUT_MS)
    assert.ok(renderKovoRunUsage().includes('--timeout-ms <ms>'))
  })

  it('parses a positive integer in explore and prove mode and refuses anything else', () => {
    assert.equal(parsed(['--timeout-ms', '90000']).timeoutMs, 90_000)
    assert.equal(
      kovoRunCommandOf('prove', ['--prove', 'x', '--timeout-ms=45000']).timeoutMs,
      45_000,
    )
    assert.equal(parsed([]).timeoutMs, null)
    for (const bad of ['abc', '0', '-5', '1.5']) {
      const err = parseKovoRunCommand(['--timeout-ms', bad])
      assert.equal(typeof err, 'string', bad)
      assert.ok((err as string).includes('--timeout-ms needs a positive integer'), String(err))
    }
  })

  it('clamps to min(registered max, remaining run wall) and counts the bound that clamped', () => {
    const counters: string[] = []
    const count = (n: string) => void counters.push(n)
    const now = () => 1_000_000
    assert.deepEqual(
      kovoRunTimeoutInput(parsed([]), () => null, now, count),
      {},
    )
    assert.deepEqual(
      kovoRunTimeoutInput(parsed(['--timeout-ms', '90000']), () => null, now, count),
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
  const ledger = newRoundPhaseLedger()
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
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => {},
    afterControl: async () => {},
    observesBeforeProbe: () => true,
    afterProbe: async () => {},
    crossSite: { kind: 'none' },
  }
  const diff = (arms: Pick<DiffArmCallbacks, 'control' | 'probe'>) =>
    runDiffArms(deps, ledger, {
      setup: null,
      readbacks: NO_READBACKS,
      browserReceipt: () => NO_BROWSER_RECEIPT,
      ...arms,
    })
  return { diff, send, recorded: () => differentialOf(ledger.records) }
}

describe('P40-S4 destructive control rounds settle in the kernel', () => {
  const proceeds: ReadonlyArray<{
    readonly name: string
    readonly control: readonly [string, string, number]
    readonly probe: readonly [string, string, number]
  }> = [
    {
      name: 'a control DELETE of the same target',
      control: ['DELETE', '/api/notes/7', 204],
      probe: ['DELETE', '/api/notes/7', 404],
    },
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
      assert.deepEqual(h.recorded(), {
        victimSetup: null,
        control: 'ex-1',
        beforeRead: null,
        probe: 'ex-2',
        afterRead: null,
      })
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
