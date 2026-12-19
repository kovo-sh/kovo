/**
 * Host-attested `ActorTier` ADT (`src/server/core/actor-tier.ts`) and lowest-privilege-first persona preamble.
 *
 * - Compile-time: reading `lowerReplay` off a non-privileged tier and building a `privileged` tier without its replay
 *   outcome are `tsc` errors (`@ts-expect-error` pins fail the typecheck if either ever compiles cleanly).
 * - Adapter: `actorTierBoundary` is total and only a `replayed` privileged outcome reaches the kernel as a replay.
 * - Kernel: every rejecting FP pin of `c55-fp-compute-expr-privileged-preview` rebuilt through the ADT still rejects
 *   `privileged_actor_arithmetic_only`; dropping the replay (no lower persona / failed replay) lifts that veto.
 * - Preamble: the run-invariant `any` preamble names `anonymous` before `b` before `a`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  actorTierBoundary,
  type ActorTier,
  type LowerTierReplay,
} from '../src/server/core/actor-tier.ts'
import {
  evaluateComputeExprOracle,
  type ComputeExprActorBoundary,
  type ComputeExprInput,
  type ComputeExprLowerReplay,
  type ComputeExprStoredInput,
} from '../src/server/kernel/oracles/compute-expr.ts'
import { personaPreamble } from '../src/server/verify/coding-prove/oracle-spec-persona-preamble.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CODE = 'privileged_actor_arithmetic_only'

interface Pin {
  id: string
  side: 'fp' | 'tp'
  input: ComputeExprInput | ComputeExprStoredInput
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

/** Rebuild a pin's privileged boundary through the ADT (the host path), keeping everything else verbatim. */
function withBoundary(
  input: ComputeExprInput | ComputeExprStoredInput,
  boundary: ComputeExprActorBoundary,
): ComputeExprInput | ComputeExprStoredInput {
  return { ...input, actorBoundary: boundary }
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

  it('surfaces a privileged replay only when it reached the wire', () => {
    const replay = corpus.kernelPins.find(p => p.input.actorBoundary?.lowerReplay)?.input
      .actorBoundary?.lowerReplay
    assert.ok(replay)
    assert.equal(actorTierBoundary(privileged({ kind: 'replayed', replay })).lowerReplay, replay)
    for (const outcome of [
      { kind: 'no_lower_persona' },
      { kind: 'replay_failed', cause: 'transport' },
      { kind: 'replay_failed', cause: 'error' },
    ] as const) {
      assert.deepEqual(actorTierBoundary(privileged(outcome)), {
        actorPrivilege: 'privileged',
        lowerReplay: null,
      })
    }
  })
})

describe('ActorTier round trip keeps c55 privileged-preview FP rejecting (@kernel)', () => {
  const fp = corpus.kernelPins.filter(p => p.side === 'fp')

  it('has rejecting privileged pins to replay', () => {
    assert.equal(corpus.side, 'fp')
    assert.ok(fp.length > 0)
    assert.ok(fp.every(p => p.input.actorBoundary?.actorPrivilege === 'privileged'))
  })

  for (const p of fp) {
    it(`${p.id} -> ${CODE} via ActorTier`, () => {
      const replay = p.input.actorBoundary?.lowerReplay
      assert.ok(replay, p.id)
      const v = evaluateComputeExprOracle(
        withBoundary(p.input, actorTierBoundary(privileged({ kind: 'replayed', replay }))),
      )
      assert.equal(v.confirmed, false, p.id)
      assert.equal(v.reasonCode, CODE, `${p.id}: ${v.reason}`)
    })

    it(`${p.id}: a dropped replay never reaches the kernel as a witness`, () => {
      const v = evaluateComputeExprOracle(
        withBoundary(p.input, actorTierBoundary(privileged({ kind: 'no_lower_persona' }))),
      )
      assert.notEqual(v.reasonCode, CODE, p.id)
    })
  }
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
