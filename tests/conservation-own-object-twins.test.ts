/**
 * Own-object race twins of `economic_conservation` (@kernel): each fork twin creates its own object and the server names
 * it with a random id.
 *   - Kernel: every pin of `tests/parity/corpus/conservation-own-object-*-tp.json`, through the evaluator itself.
 *   - KIS: a persisted, sanitized capsule replays to the live verdict and code.
 *   - Live (<5s, unmocked loopback): `runProofScript` -> fork twins -> producer -> kernel; the vulnerable card confirms,
 *     its atomic clean twin never does, and both count `coding_prove.conservation.own_object_twins`.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, it, type TestContext } from 'node:test'
import {
  evaluateEconomicConservation,
  type EconomicConservationInput,
} from '../src/server/kernel/oracles/conservation.ts'
import {
  freshTokenAbstraction,
  FRESH_STATE,
} from '../src/server/kernel/support/twin-state-binding.ts'
import type { LabForkPort } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { sanitizeKernelInputSnapshot } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { boundForkUniverse, pooledFork } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import { brandWitnessed } from './helpers/parity-universal-impact-pin.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: { readonly input: unknown }
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
}
const PINS = ['path-id', 'body-id'].flatMap(kind => {
  const url = new URL(`parity/corpus/conservation-own-object-${kind}-tp.json`, import.meta.url)
  return (JSON.parse(readFileSync(url, 'utf8')) as { readonly c23Pins: readonly Pin[] }).c23Pins
})
const inputOf = (p: Pin) => brandWitnessed(p.request.input) as EconomicConservationInput

describe('own-object twins (@kernel)', () => {
  for (const p of PINS)
    it(`${p.side === 'tp' ? 'TP twin' : 'FP'}: ${p.id}`, () => {
      const v = evaluateEconomicConservation(inputOf(p))
      assert.deepEqual([v.confirmed, v.rejectedBy], [p.expected.confirmed, p.expected.rejectedBy])
      if (p.side === 'tp') assert.equal(v.subRule, 'over_admission')
    })

  it('a token is abstracted only at a token boundary', () => {
    const abstract = freshTokenAbstraction('card_a1b2')
    assert.equal(abstract('/cards/card_a1b2/spend'), `/cards/${FRESH_STATE}/spend`)
    assert.equal(abstract('card_a1b23'), 'card_a1b23')
    assert.equal(abstract('xcard_a1b2'), 'xcard_a1b2')
  })
})

describe('own-object twins replay from a sanitized KIS capsule', () => {
  for (const p of PINS)
    it(p.id, () => {
      const input = inputOf(p)
      const verdict = evaluateEconomicConservation(input)
      const snap = captureScenarioSnapshot({ family: 'economic_conservation', input, verdict })
      const parsed = parseKernelInputSnapshot(JSON.stringify(sanitizeKernelInputSnapshot(snap)))
      assert.notEqual(parsed, null)
      const replayed = evaluateSnapshot(parsed!)
      assert.deepEqual(
        [replayed?.confirmed, replayed?.reasonCode],
        [verdict.confirmed, verdict.rejectedBy],
      )
    })
})

type Card = 'check_then_act' | 'atomic'
/** One card app instance; every card starts at 20 and is named by a random id. */
function listenCards(t: TestContext, kind: Card) {
  const cards = new Map<string, number>()
  return listenDisposable(t, (req, res) => {
    const send = (status: number, value: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(value))
    }
    req.resume()
    req.on('end', async () => {
      if (req.url === '/') return send(200, { page: 'home' })
      if (req.method === 'POST' && req.url === '/cards') {
        const id = `card_${randomBytes(8).toString('hex')}`
        cards.set(id, 20)
        return send(201, { id, currency: 'USD' })
      }
      const [, , id = '', action] = (req.url ?? '/').split('/')
      const seen = cards.get(id)
      if (seen === undefined) return send(404, { error: 'nf' })
      if (action !== 'spend') return send(200, { id, balance: seen })
      if (seen < 10) return send(409, { error: 'exhausted' })
      if (kind === 'check_then_act') await new Promise<void>(r => setTimeout(r, 20))
      cards.set(id, cards.get(id)! - 10)
      return send(200, { ok: true })
    })
  })
}
function cardLab(t: TestContext, kind: Card) {
  const port: LabForkPort = {
    forkability: forkableAtS0,
    prewarm: async () => ({ kind: 'ready' }),
    fork: async () => {
      const forkId = `kovo_fork_${randomBytes(8).toString('hex')}`
      const { origin } = await listenCards(t, kind)
      const container = `kovo-lab-fork-${forkId}`
      const fork = pooledFork(
        {
          forkId,
          backend: 'sqlite_s0',
          origin,
          containerName: container,
          fsSentinel: { kind: 'not_armed' },
          connections: [{ engine: 'sqlite', container, file: `/data/${forkId}.db` }],
        },
        async () => {},
      )
      return { kind: 'forked', fork }
    },
  }
  return boundForkUniverse(port)
}
const SCRIPT = `
  const read = c => kovo.http('member', '/cards/' + c.id)
  const spend = c => () => kovo.http('member', 'POST /cards/' + c.id + '/spend', { json: { amount: 10 } })
  await kovo.prove({
    twins: 'race',
    setup: () => kovo.http('member', 'POST /cards', { json: {} }).then(r => r.json()),
    before: read,
    probe: c => kovo.sync([spend(c), spend(c), spend(c)]),
    after: read,
  })`

describe('own-object twins end to end', () => {
  for (const kind of ['check_then_act', 'atomic'] as const)
    it(`a random-id card (${kind})`, async t => {
      const live = await listenCards(t, kind)
      const rt = await createSeamScanRuntime({
        target: live.origin,
        personas: {
          member: { tenant: 't1', role: 'member', headers: { authorization: 'Bearer member-1' } },
        },
        forkUniverse: cardLab(t, kind),
      })
      t.after(() => rt.dispose())
      const out = await rt.kernel.runProofScript({
        oracle: 'economic_conservation',
        script: SCRIPT,
      })
      const dump = JSON.stringify(out)
      if (kind === 'check_then_act') assert.equal(out.confirmed, true, dump)
      else assert.deepEqual([out.confirmed, out.reasonCode], [false, 'burst_conserved'], dump)
      assert.ok((rt.counters()['coding_prove.conservation.own_object_twins'] ?? 0) > 0, dump)
    })
})
