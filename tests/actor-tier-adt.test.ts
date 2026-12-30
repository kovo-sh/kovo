/**
 * Host-attested `ActorTier` ADT (`src/server/core/actor-tier.ts`) and lowest-privilege-first persona preamble.
 *
 * - Compile-time: reading `lowerReplay` off a non-privileged tier and building a `privileged` tier without its replay
 *   outcome are `tsc` errors (`@ts-expect-error` pins fail the typecheck if either ever compiles cleanly).
 * - Adapter: `actorTierBoundary` is total and keeps every privileged replay outcome distinct.
 * - Kernel (`algebraic_eval` round, P2-2D-4a1): a privileged round whose lower-tier verbatim replay, rebuilt through
 *   the ADT, is auth-denied rejects `privileged_actor_arithmetic_only`, and so does a failed replay; only a run with
 *   no lower persona lifts that veto. Every recorded `c55-fp-compute-expr-privileged-preview` pin replays as a rejection.
 * - Preamble: the run-invariant `any` preamble names `anonymous` before `b` before `a`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  actorTierBoundary,
  type ActorBoundaryView,
  type ActorTier,
  type LowerTierReplay,
} from '../src/server/core/actor-tier.ts'
import type { CitedActorBoundary } from '../src/server/kernel/causal/adapters/algebraic-eval-adapter.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'
import {
  buildAlgebraicRound,
  reasonOf,
  replayLegacyComputeExprPin,
  settleBuilt,
  type BuiltRound,
} from './helpers/algebraic-eval-round-kit.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CODE = 'privileged_actor_arithmetic_only'

/** A declared lower-tier persona's verbatim replay: the sealed arm it reached the wire on. */
interface ComputeExprLowerReplay {
  readonly privilege: 'low' | 'anon'
  readonly arm: string
}
interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: { actorBoundary?: { actorPrivilege: string; lowerReplay: unknown } }
  expected: { confirmed: boolean; reasonCode: string }
}
const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'c55-fp-compute-expr-privileged-preview.json'),
    'utf8',
  ),
) as { side: string; kernelPins: Pin[] }

/** Compile-time pins: each `@ts-expect-error` must stay an error or `tsc` fails. */
function illegalActorTierStates(
  anon: ActorTier<ComputeExprLowerReplay> & { kind: 'anon' },
): readonly unknown[] {
  // @ts-expect-error -- `lowerReplay` does not exist on the `anon` tier.
  const read = anon.lowerReplay
  // @ts-expect-error -- a `privileged` tier without its lower-replay outcome is unrepresentable.
  const privileged: ActorTier<ComputeExprLowerReplay> = { kind: 'privileged' }
  // @ts-expect-error -- a privileged replay outcome cannot be a bare `null`.
  const nulled: ActorTier<ComputeExprLowerReplay> = { kind: 'privileged', lowerReplay: null }
  return [read, privileged, nulled]
}

function privileged(
  outcome: LowerTierReplay<ComputeExprLowerReplay>,
): ActorTier<ComputeExprLowerReplay> {
  return { kind: 'privileged', lowerReplay: outcome }
}

/** The round's cited actor boundary from the ADT's boundary view (the producer's host path). */
function cited(v: ActorBoundaryView<ComputeExprLowerReplay>): CitedActorBoundary {
  if (v.actorPrivilege !== 'privileged') return { actor: v.actorPrivilege }
  const lower = v.lowerReplay
  switch (lower.kind) {
    case 'replayed':
      return { actor: 'privileged', lowerReplay: { kind: 'observed', ...lower.replay } }
    case 'replay_failed':
      return { actor: 'privileged', lowerReplay: { kind: 'replay_failed' } }
    case 'no_lower_persona':
      return { actor: 'privileged', lowerReplay: { kind: 'not_replayed' } }
  }
}
/**
 * A confirming round sent by a privileged actor plus a declared low persona's verbatim replay of its probe request,
 * sent after the probe completed and auth-denied; `tier` decides which boundary the round cites.
 */
function privilegedRound(tier: ActorTier<ComputeExprLowerReplay>): BuiltRound {
  const b = buildAlgebraicRound()
  const probe = b.arm(b.round.probe)
  const end = BigInt(b.round.ledger.at(-1)!.span.endNs)
  b.round.ledger.push({
    exchangeId: 'low-replay',
    span: { ...probe.span, startNs: String(end + 10n), endNs: String(end + 20n) },
    request: structuredClone(probe.request),
    response: { kind: 'whole', outcome: { kind: 'auth_denied' }, text: 'forbidden', locations: [] },
  })
  b.round.actorBoundary = cited(actorTierBoundary(tier)) as BuiltRound['round']['actorBoundary']
  return b
}

describe('ActorTier ADT adapter', () => {
  it('keeps the illegal-state pins compiled (runtime no-op)', () => {
    assert.equal(illegalActorTierStates({ kind: 'anon' }).length, 3)
  })

  it('maps non-privileged tiers to a replay-free boundary', () => {
    for (const kind of ['anon', 'low', 'undeclared'] as const) {
      const tier: ActorTier<ComputeExprLowerReplay> = { kind }
      assert.deepEqual(actorTierBoundary(tier), { actorPrivilege: kind, lowerReplay: null })
    }
  })

  it('surfaces every privileged replay outcome unchanged', () => {
    const replay: ComputeExprLowerReplay = { privilege: 'low', arm: 'low-replay' }
    for (const outcome of [
      { kind: 'replayed', replay },
      { kind: 'no_lower_persona' },
      { kind: 'replay_failed', cause: 'transport' },
      { kind: 'replay_failed', cause: 'error' },
    ] as const) {
      assert.deepEqual(actorTierBoundary(privileged(outcome)), {
        actorPrivilege: 'privileged',
        lowerReplay: outcome,
      })
    }
  })
})

describe('ActorTier round trip keeps the privileged-preview FP rejecting (@kernel)', () => {
  const fp = corpus.kernelPins.filter(p => p.side === 'fp')
  const replay: ComputeExprLowerReplay = { privilege: 'low', arm: 'low-replay' }

  it('has rejecting privileged pins that replay as rejections', () => {
    assert.equal(corpus.side, 'fp')
    assert.ok(fp.length > 0)
    assert.ok(fp.every(p => p.input.actorBoundary?.actorPrivilege === 'privileged'))
    for (const p of corpus.kernelPins)
      assert.equal(replayLegacyComputeExprPin(p.input).ok, false, p.id)
  })

  it(`an auth-denied lower-tier replay rebuilt through ActorTier -> ${CODE}`, () => {
    const b = privilegedRound(privileged({ kind: 'replayed', replay }))
    assert.equal(reasonOf(settleBuilt(b)), CODE)
  })

  it('a run with no lower persona confirms; a failed replay fails closed', () => {
    const settled = (outcome: LowerTierReplay<ComputeExprLowerReplay>): string =>
      reasonOf(settleBuilt(privilegedRound(privileged(outcome))))
    assert.equal(settled({ kind: 'no_lower_persona' }), 'confirmed')
    for (const cause of ['transport', 'error'] as const)
      assert.equal(settled({ kind: 'replay_failed', cause }), CODE)
  })
})

describe('lowest-privilege-first persona preamble', () => {
  it('names anonymous before b before a in the run-invariant any preamble', () => {
    const pre = personaPreamble('any')
    const guide = pre
      .split('\n')
      .filter(l => l.startsWith('//'))
      .join(' ')
    const anon = guide.indexOf("'anonymous'")
    const b = guide.indexOf(' b,')
    const a = guide.indexOf(' a;')
    assert.ok(anon >= 0 && b > anon && a > b, guide)
    assert.ok(pre.endsWith('const [a, b] = kovo.personas\n'), 'binding unchanged')
    assert.equal(personaPreamble('any'), pre, 'run-invariant (KV-prefix stable)')
  })
})
