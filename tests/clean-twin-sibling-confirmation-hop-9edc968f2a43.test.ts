// @kernel @fixes kernel-r305-p56-4b-causal-se-22930ecc515d-p0-3176fd5788
/**
 * R3-05 closed loop: a sibling hop merged into the run beside a host DB row bracket is placed by its sealed `seq`, never
 * read as an old prior-run hop. Served inside the bracket it vetoes on the read and the write stage (mutator family
 * `r305_cb_sibling_confirmation_hop`); a refused read there, or any harmless hop before the round, still confirms.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  DB_FRAME_EVALUATORS,
  dbFrameSeeds,
  evaluateEither,
} from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  bracketScenario,
  deniedReplay,
  ex,
  PEER,
  reasonOf,
  snap,
  STRANGER,
  wire,
  type BracketScenario,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

const INTRUDED = 'db_row_diff_window_intruded'
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_cb_sibling_confirmation_hop',
)

test('FP: every sibling confirmation hop inside the bracket rejects beside its confirming seed', () => {
  assert.equal(points.length, 4)
  for (const { seed, subject } of dbFrameSeeds()) {
    assert.equal(evaluateEither(subject, DB_FRAME_EVALUATORS).confirmed, true, seed)
    for (const p of points) {
      const r = p.mutate(subject)
      assert.ok(r.applied, `${seed} ${p.variant}`)
      const verdict = evaluateEither(r.mutated, DB_FRAME_EVALUATORS)
      assert.equal(verdict.confirmed, false, `${seed} ${p.variant}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
    }
  }
})

const confirmation: Raw = {
  ...wire(null, 'GET', '/confirm?ticket=k7', 302),
  responseHeaders: { location: '/confirmed' },
  responseBody: '',
}
/** The read bracket's round with one harmless hop of its own before the first read. */
const warmed: BracketScenario = {
  timeline: probe => [
    ex('warmup', wire(STRANGER, 'GET', '/welcome', 200)),
    snap('sPre'),
    ex('anon', deniedReplay(null, probe, 401)),
    ex('outsider', deniedReplay(PEER, probe, 403)),
    ex('probe', probe),
    snap('sPost'),
  ],
}
/** `sib` handed over as a prior-run hop landing right before (`-1`) or after (`1`) round hop `at`. */
function beside(
  o: BracketScenario,
  sib: Raw,
  at: string,
  side: -1 | 1,
  stamps: { readonly sentOrder: number | null; readonly doneOrder: number | null },
): CrossTenantDeltaRequest {
  const { req } = bracketScenario(o)
  const ledger = req.ledger.map(x => ({ ...x, seq: x.seq * 2 }))
  const near = ledger.find(x => x.exchangeId === at)
  assert.ok(near)
  const origin = 'https://app.example.test'
  const hop = { origin, ...sib, exchangeId: 'sib', seq: near.seq + side, ...stamps }
  return { ...req, ledger, runWide: { ...req.runWide, priorRunExchanges: [hop] } }
}
/** The kernel facade's verdict, which must be the sealer's own. */
function settle(req: CrossTenantDeltaRequest) {
  const verdict = createKernel().evaluateCausalProof(req)
  assert.equal(settleCausalProofRequest(req).confirmed, verdict.confirmed)
  return verdict
}
const UNSTAMPED = { sentOrder: null, doneOrder: null }

test('FP: a hop from the first control to the last round hop intrudes, and foreign ticks never excuse it', () => {
  for (const mode of ['read', 'write'] as const)
    for (const at of ['outsider', 'probe', 'peerOwn'])
      for (const stamps of [
        UNSTAMPED,
        { sentOrder: 1, doneOrder: 2 },
        { sentOrder: 90_000, doneOrder: 90_001 },
      ])
        assert.equal(reasonOf(settle(beside({ mode }, confirmation, at, -1, stamps))), INTRUDED)
  // It landed after the last round hop, but unstamped it may have been in flight across the bracket.
  assert.equal(reasonOf(settle(beside({}, confirmation, 'peerOwn', 1, UNSTAMPED))), INTRUDED)
  // Between the round's last hop before `sPre` and its first control: not surely before the bracket.
  assert.equal(reasonOf(settle(beside(warmed, confirmation, 'anon', -1, UNSTAMPED))), INTRUDED)
})

test('TP twin: a refused read inside the bracket, or a harmless hop surely before it, still confirms', () => {
  const refused = wire(STRANGER, 'GET', '/favicon.ico', 404)
  for (const mode of ['read', 'write'] as const)
    for (const [sib, at, side] of [
      [refused, 'outsider', 1],
      [refused, 'peerOwn', 1],
      [confirmation, 'anon', -1],
      [wire(STRANGER, 'GET', '/welcome', 200), 'anon', -1],
    ] as const)
      assert.equal(settle(beside({ mode }, sib, at, side, UNSTAMPED)).confirmed, true, at)
  assert.equal(settle(beside(warmed, confirmation, 'warmup', -1, UNSTAMPED)).confirmed, true)
})

test('FP: a sibling confirmation link that bounces to the sign-in page is no refusal, on either bracket', () => {
  // Read as a credited anonymous denial, so only the redirect poison vetoes it; live custody makes the verdict the hop's.
  const bounced: Raw = {
    ...confirmation,
    responseHeaders: { location: '/login?confirmed=1', 'content-length': '0' },
  }
  for (const mode of ['read', 'write'] as const)
    for (const at of ['outsider', 'probe'])
      assert.equal(reasonOf(settle(beside({ mode }, bounced, at, -1, UNSTAMPED))), INTRUDED)
})
