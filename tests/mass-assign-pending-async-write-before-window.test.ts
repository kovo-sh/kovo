// @kernel
/**
 * c60-2b9e538ff8 / c60-907f3cacc0 (<1s, $0): host order places an exchange, never the effect of an unsettled write. An
 * uncited write answered `202 Accepted`, or never answered, before a proof window may still commit inside it, so every
 * window veto refuses it unless it was sent after the window; the same write settled first keeps the finding.
 * Runs the `r305-c60202-*` corpus variants; the conserved_balance receipt twins run in
 * `proof-receipt-conserved-balance-writer-windows.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { conservedWindowWriter } from '../src/server/kernel/support/conserved-balance-window.ts'
import { isUnsettledWriteStatus } from '../src/server/kernel/support/unsettled-write.ts'
import {
  universalImpactPinVerdict,
  type UniversalImpactPin,
} from './helpers/parity-universal-impact-pin.ts'

const CORPUS = join(resolve(dirname(fileURLToPath(import.meta.url))), 'parity/corpus')
const load = <T>(id: string): T => JSON.parse(readFileSync(join(CORPUS, `${id}.json`), 'utf8')) as T
const ORIGIN = 'https://app.example.test'

describe('unsettled write status (@kernel)', () => {
  it('only 202 and an unanswered exchange are unsettled', () => {
    for (const s of [202, null]) assert.equal(isUnsettledWriteStatus(s), true, String(s))
    for (const s of [200, 201, 204, 207, 303, 403, 409, 500])
      assert.equal(isUnsettledWriteStatus(s), false, String(s))
  })
})

describe('mass assignment: a pending write before the custody window (@kernel)', () => {
  type Pin = ProtocolStateOracleRequest & {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy?: string
  }
  const { r305Pins } = load<{ r305Pins: readonly Pin[] }>(
    'r305-c60202-mass-assign-pending-write-before-window-fp',
  )
  for (const p of r305Pins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateProtocolStateOracle(p)
      assert.equal(v.confirmed, p.side === 'tp', `${v.rejectedBy}: ${v.reason}`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy ?? null)
    })
  }
})

describe('windowMutation: unsettled writes by placement (@kernel)', () => {
  const ex = (id: string, seq: number, method: string, status: number | null) =>
    ({ exchangeId: id, seq, origin: ORIGIN, method, pathAndQuery: '/x', status }) as const
  const [s, e] = [ex('s', 3, 'GET', 200), ex('e', 5, 'GET', 200)]
  const run = (w: H.ProtocolExchange) => H.windowMutation([w, s, e], [s, e], s, e, false)

  it('vetoes an unsettled write before the window, never a settled one, a read or a later write', () => {
    for (const status of [202, null]) {
      const before = ex('w', 1, 'POST', status)
      assert.equal(run(before), before)
      assert.equal(run(ex('w', 7, 'POST', status)), null)
      assert.equal(run(ex('w', 1, 'GET', status)), null)
    }
    for (const status of [200, 201, 204, 409]) assert.equal(run(ex('w', 1, 'POST', status)), null)
  })
})

describe('economic conservation: a pending write before a twin window (@kernel)', () => {
  const c = load<Parameters<typeof universalImpactPinVerdict>[0] & { c23Pins: UniversalImpactPin[] }>(
    'r305-c60202-econ-conservation-pending-write-before-window-fp',
  )
  it('every variant matches its pinned verdict and reject code', () => {
    assert.deepEqual([...new Set(c.c23Pins.map(p => p.side))].sort(), ['fp', 'tp'])
    assert.equal(universalImpactPinVerdict(c).confirmed, false)
  })
})

describe('conserved balance: the writer window reads the recorded status (@kernel)', () => {
  const entry = (exchangeId: string, seq: number, startedAt: number, status: number | null) => ({
    exchangeId,
    seq,
    startedAt,
    endedAt: startedAt + 5,
    step: { status },
  })
  const [open, close] = [entry('open', 2, 20, 200), entry('close', 3, 40, 200)]
  const writer = (w: ReturnType<typeof entry>) =>
    conservedWindowWriter([w, open, close], new Map(), ORIGIN, x => x === w, [[open, close]])

  it('a settled earlier write stays outside; a pending one is a writer', () => {
    assert.equal(writer(entry('w', 1, 0, 200)), null)
    assert.equal(writer(entry('w', 1, 0, 409)), null)
    assert.equal(writer(entry('w', 1, 0, 202)), 'w')
    assert.equal(writer(entry('w', 1, 0, null)), 'w')
    assert.equal(writer(entry('w', 4, 60, 202)), null)
  })
})
