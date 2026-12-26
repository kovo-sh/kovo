/**
 * Obligation settlement and the two mutator polarities on the untouched kernel:
 * - a throw, an unreplayable capsule and a malformed refusal never settle as a clean-twin rejection;
 * - only the Tier-B recall flips no design explains fail the clean-twin fuzzer (exit 2);
 * - every near-TP mutator rewrites confirmed causal seeds into twins both kernel entrypoints reject;
 * - every noise mutator is realized, and the noise lane reports each way it can prove nothing;
 * - a causal cassette is fuzzed (not skipped), and one exposing no exchange is refused.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'

import { settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { corpusCausalSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import {
  CLEAN_TWIN_MUTATORS,
  fuzzCleanTwins,
  mutatorCategoryOf,
  NOISE_PRESERVE_MUTATORS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  capsuleVerdict,
  judgeObligation,
  jointVerdict,
  observe,
  observeCapsule,
  refusal,
  unexpectedRecallFlips,
  type Observation,
} from '../scripts/lib/clean-twin-obligation.mts'
import {
  dropExchanges,
  subjectRoot,
  withRoot,
  type FuzzSubject,
} from '../scripts/lib/clean-twin-subject.mts'
import type { TierBRecallFlip } from '../scripts/lib/clean-twin-tierb-axioms.mts'
import { cassetteFixtures } from '../scripts/lib/tp-invariance-cassettes.mts'
import { parseProofGtCassette } from '../scripts/lib/proof-gt-cassette.mts'
import {
  BASELINE_SCHEMA,
  diffBaseline,
  GATE_SEED,
  nextBaseline,
  parseBaseline,
  SAMPLER,
} from '../scripts/lib/tp-invariance-baseline.mts'
import { kisSeedsOf, type NoiseSeed, runNoiseLane } from '../scripts/lib/clean-twin-noise-lane.mts'
import { runFuzz } from '../scripts/lib/tp-invariance-engine.mts'
import { loadCorpus } from '../scripts/lib/tp-invariance-replay.mts'
import type { TpInvarianceReport } from '../scripts/lib/tp-invariance-report.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(import.meta.dirname, '..')
const tmp = mkdtempSync(join(tmpdir(), 'clean-twin-obligation-'))
after(() => rmSync(tmp, { recursive: true, force: true }))

const yes: Observation = { kind: 'confirmed', citations: ['probe'] }
const no: Observation = { kind: 'rejected', guard: 'guard_a' }
const NO_VERDICT: readonly Observation[] = [
  observe('stage', () => {
    throw new TypeError('boom')
  }),
  { kind: 'unsupported', reason: 'no hydrator' },
  refusal('stage', 'causal_spec_malformed'),
]
const REJECT = { kind: 'must_reject' } as const
const KEEP_ANY = { kind: 'must_preserve', over: 'any' } as const
const KEEP_CONFIRMED = { kind: 'must_preserve', over: 'confirmed' } as const

test('an entrypoint that reached no verdict is never credited, under any polarity', () => {
  assert.deepEqual(NO_VERDICT[0], { kind: 'threw', stage: 'stage', errorClass: 'TypeError' })
  for (const o of NO_VERDICT) {
    assert.equal(jointVerdict([no, o]).kind, 'none')
    assert.equal(judgeObligation(REJECT, [yes, yes], [no, o]).kind, 'unjudged', o.kind)
    assert.equal(judgeObligation(KEEP_ANY, [yes], [o]).kind, 'unjudged', o.kind)
    assert.equal(judgeObligation(KEEP_ANY, [o], [yes]).kind, 'unjudged', o.kind)
    // It never hides a breach its sibling entrypoint did observe.
    assert.equal(judgeObligation(REJECT, [yes, yes], [o, yes]).kind, 'violated', o.kind)
  }
  assert.equal(jointVerdict([]).kind, 'none')
  assert.equal(jointVerdict([yes, no]).kind, 'none')
})

test('each polarity settles its own breach', () => {
  const breach = (s: ReturnType<typeof judgeObligation>) =>
    s.kind === 'violated' ? s.breach : s.kind
  assert.equal(breach(judgeObligation(REJECT, [yes], [no])), 'held')
  assert.equal(breach(judgeObligation(REJECT, [yes], [yes])), 'false_positive')
  assert.equal(breach(judgeObligation(REJECT, [no], [no])), 'unjudged')
  assert.equal(breach(judgeObligation(KEEP_ANY, [yes], [yes])), 'held')
  assert.equal(breach(judgeObligation(KEEP_ANY, [yes], [no])), 'lost_confirmation')
  assert.equal(breach(judgeObligation(KEEP_ANY, [no], [yes])), 'false_positive')
  assert.equal(breach(judgeObligation(KEEP_ANY, [no], [no])), 'held')
  assert.equal(breach(judgeObligation(KEEP_CONFIRMED, [no], [no])), 'unjudged')
  const drifted: Observation = { kind: 'confirmed', citations: ['noise'] }
  assert.equal(breach(judgeObligation(KEEP_ANY, [yes], [drifted])), 'lost_confirmation')
})

test('the fuzz lane raises on a kernel throw, naming the fixture and mutator', () => {
  const seed = corpusCausalSeeds()[0]!
  const snapshot = (seed.subject as { snapshot: Record<string, unknown> }).snapshot
  const broken: FuzzSubject = {
    kind: 'kis',
    snapshot: { ...snapshot, causal: { ...(snapshot.causal as object), family: 'unregistered' } },
  }
  assert.ok(observeCapsule(broken).some(o => o.kind === 'threw'))
  assert.throws(() => capsuleVerdict(broken), /no kernel verdict on a capsule: threw:/)
  const mutator = CLEAN_TWIN_MUTATORS[0]!
  const breaking = { ...mutator, mutate: () => ({ applied: true, mutated: broken }) as const }
  assert.throws(
    () => fuzzCleanTwins([seed], capsuleVerdict, [breaking]),
    (err: Error) => err.message.startsWith(`${seed.fixture} under ${mutator.name}: `),
  )
})

const flip = (axiom: TierBRecallFlip['axiom'], rejectedBy: string): TierBRecallFlip => ({
  seed: 'seed',
  evaluator: 'evaluateCausalProof',
  axiom,
  edit: 'edit',
  rejectedBy,
})

test('Tier-B: only unexpected recall flips fail closed, with exit 2', () => {
  const designed = [
    flip('A3_citation_permutation', 'causal_spec_malformed'),
    flip('A4_exact_replay', 'causal_spec_malformed'),
  ]
  const unexpected = [
    flip('A2_principal_renaming', 'causal_spec_malformed'),
    flip('A3_citation_permutation', 'causal_effect_unwitnessed'),
    flip('A4_exact_replay', 'causal_boundary_uncontrolled'),
  ]
  assert.deepEqual(unexpectedRecallFlips([...designed, ...unexpected]), unexpected)
  const settle = (recallFlips: readonly TierBRecallFlip[]) => {
    let stderr = ''
    const at = { fixture: 'f', mutator: 'swap403To401', variant: null } as const
    const code = settleFuzzerRun(
      {
        report: {
          fixtures: 1,
          skippedBaselines: [],
          appliedCount: 1,
          applied: [{ ...at, rejectedBy: 'guard' }],
          skipped: [],
          counterexamples: [],
        },
        tierB: {
          seeds: 1,
          anchors: 1,
          checked: 4,
          evaluations: 4,
          perAxiom: {
            A1_wire_loss: 1,
            A2_principal_renaming: 1,
            A3_citation_permutation: 1,
            A4_exact_replay: 1,
          },
          unrealizedAxioms: [],
          skippedBaselines: [],
          recallFlips,
          counterexamples: [],
        },
        bmc: null,
        persisted: { capsules: 1, mutants: 1, uncapturable: [], drift: [], counterexamples: [] },
        noise: null,
        repro: ['--fast'],
        allowSealedKnownLive: false,
        scenarioSeeds: null,
        elapsedMs: 1,
        json: false,
      },
      { stdout: () => undefined, stderr: chunk => (stderr += chunk) },
    )
    return { code, stderr }
  }
  assert.equal(settle(designed).code, 0)
  for (const f of unexpected) {
    const { code, stderr } = settle([...designed, f])
    assert.equal(code, 2, f.axiom)
    assert.equal(stderr.match(/^TIERB_RECALL_FLIP /gm)?.length, 1)
  }
})

test('near-TP family: every mutator applies to confirmed causal seeds and every twin rejects', () => {
  const nearTp = CLEAN_TWIN_MUTATORS.filter(m => mutatorCategoryOf(m.name) === 'near_tp')
  assert.equal(nearTp.length, 7)
  const report = fuzzCleanTwins(corpusCausalSeeds(), capsuleVerdict, nearTp)
  assert.deepEqual(report.skippedBaselines, [])
  assert.deepEqual(report.counterexamples, [])
  for (const m of nearTp) {
    const own = report.applied.filter(a => a.mutator === m.name)
    assert.ok(own.length > 0, `${m.name} never applied`)
    for (const a of own) assert.doesNotMatch(String(a.rejectedBy), /malformed/, a.fixture)
  }
})

test('near-TP family: a rewrite whose exchange is absent skips instead of returning the true positive', () => {
  const { mutate } = CLEAN_TWIN_MUTATORS.find(m => m.name === 'sameTenantLegalRead')!
  let checked = 0
  for (const { fixture, subject } of corpusCausalSeeds()) {
    const twin = /"actorScopeTwinDenial":"([^"]+)"/.exec(JSON.stringify(subject))?.[1]
    if (twin === undefined || !mutate(subject).applied) continue
    const reduced = withRoot(subject, dropExchanges(subjectRoot(subject), new Set([twin])))
    const r = mutate(reduced)
    if (r.applied) assert.notDeepEqual(r.mutated, reduced, fixture)
    else checked++
  }
  assert.ok(checked > 0, 'no intra-tenant scope-twin seed')
})

const corpusSeeds = kisSeedsOf(loadCorpus(ROOT))
const gate = { exhaustive: false, seed: GATE_SEED }

test('noise lane: every mutator is realized on the corpus and no rejecting twin starts confirming', () => {
  const lane = runNoiseLane(corpusSeeds, NOISE_PRESERVE_MUTATORS, observeCapsule, gate)
  assert.deepEqual(lane.idle, [])
  assert.deepEqual(lane.unjudged, [])
  assert.deepEqual(lane.identityMisses, [])
  for (const side of ['tp', 'fp'] as const)
    assert.ok(
      lane.cells.some(c => c.side === side && c.confirmed === (side === 'tp')),
      side,
    )
  assert.deepEqual(
    lane.cells.filter(c => c.side === 'fp' && c.confirmed),
    [],
  )
})

test('baseline: every noise cell of a recorded capsule is recorded, not only the ones the gate draws', () => {
  const baseline = parseBaseline(
    JSON.parse(readFileSync(join(ROOT, 'scripts/tp-invariance-baseline.json'), 'utf8')) as unknown,
  )
  const recorded = new Set([...baseline.fn, ...baseline.ok])
  const known = new Set(
    [...recorded].filter(c => c.startsWith('noise.')).map(c => c.slice(c.indexOf('::') + 2)),
  )
  const mutators = NOISE_PRESERVE_MUTATORS.filter(m => m.name === 'localizedCaptionEscaped')
  // A pin added since the last `--update-baseline` has no recorded cell at all: the soak names its drops.
  const seeds = corpusSeeds.filter(s => s.side === 'tp' && known.has(s.id))
  const lane = runNoiseLane(seeds, mutators, observeCapsule, { ...gate, exhaustive: true })
  assert.ok(lane.cells.some(c => !c.confirmed))
  assert.deepEqual(
    lane.cells.filter(c => !recorded.has(c.cell)).map(c => c.cell),
    [],
  )
})

test('noise lane: a broken kernel, a mislabelled seed and an unrealized mutator are each reported', () => {
  const subject = (tag: string): FuzzSubject => ({ kind: 'kis', snapshot: { tag } })
  const seed = (id: string, side: 'tp' | 'fp'): NoiseSeed => ({
    id,
    side,
    family: 'f',
    capture: () => subject(id),
  })
  const tagOf = (s: FuzzSubject) => (s as { snapshot: { tag: string } }).snapshot.tag
  const { name } = NOISE_PRESERVE_MUTATORS[0]!
  const hum = {
    name,
    over: 'any',
    mutate: () => ({ applied: true, mutated: subject('mutant') }) as const,
  } as const
  const run = (seeds: readonly NoiseSeed[], verdicts: Readonly<Record<string, Observation>>) =>
    runNoiseLane(seeds, [hum], s => [verdicts[tagOf(s)]!], gate)

  const falsePositive = run([seed('twin', 'fp')], { twin: no, mutant: yes })
  assert.deepEqual(
    falsePositive.cells.map(c => [c.side, c.confirmed]),
    [['fp', true]],
  )
  const lost = run([seed('tp', 'tp')], { tp: yes, mutant: no })
  assert.deepEqual(
    lost.cells.map(c => [c.side, c.confirmed, c.reason]),
    [['tp', false, 'guard_a']],
  )
  assert.equal(run([seed('tp', 'tp')], { tp: yes, mutant: NO_VERDICT[0]! }).unjudged.length, 1)
  const mislabelled = run([seed('twin', 'fp')], { twin: yes, mutant: yes })
  assert.deepEqual(
    mislabelled.identityMisses.map(m => [m.side, m.confirmed]),
    [['fp', true]],
  )
  assert.deepEqual(mislabelled.idle, [name])
  assert.equal(run([seed('tp', 'tp')], { tp: NO_VERDICT[2]!, mutant: yes }).unreadable.length, 1)
})

test('baseline: surviving cells of a fixture that no longer confirms are lost, never silently dropped', () => {
  const run = {
    ...runFuzz([], () => ({ confirmed: false, reason: '' }), { combos: false, ...gate }),
    identityMisses: [{ id: 'gone', side: 'tp', confirmed: false, reason: 'guard' }],
  } as const
  const diff = diffBaseline(run, {
    schema: BASELINE_SCHEMA,
    sampler: SAMPLER,
    fn: ['x::gone'],
    ok: ['y::gone', 'y::kept'],
  })
  assert.deepEqual(diff.lost, ['y::gone'])
  assert.throws(() => nextBaseline(run, diff), /refusing to record 1 TP regression/)
})

test('baseline: surviving noise cells of a TP seed that reaches no verdict are lost, whatever its sibling does', () => {
  const { name } = NOISE_PRESERVE_MUTATORS[0]!
  const mutant: FuzzSubject = { kind: 'kis', snapshot: { tag: 'mutant' } }
  const hum = {
    name,
    over: 'any',
    mutate: () => ({ applied: true, mutated: mutant }) as const,
  } as const
  const seed = (id: string, capture: NoiseSeed['capture']): NoiseSeed => ({
    id,
    side: 'tp',
    family: 'f',
    capture,
  })
  const gone: FuzzSubject = { kind: 'kis', snapshot: { tag: 'gone' } }
  const sibling = seed('sibling', () => ({ kind: 'kis', snapshot: { tag: 'sibling' } }))
  const captureThrows = seed('gone', () => {
    throw new TypeError('unsealable')
  })
  const cases: readonly (readonly [NoiseSeed, readonly Observation[]])[] = [
    ...NO_VERDICT.map(o => [seed('gone', () => gone), [o]] as const),
    [seed('gone', () => gone), [yes, no]],
    [captureThrows, []],
  ]
  for (const [broken, observed] of cases) {
    // Exhaustive: the draw reaches both seeds whichever one ranks first.
    const lane = runNoiseLane([broken, sibling], [hum], s => (s === gone ? observed : [yes]), {
      ...gate,
      exhaustive: true,
    })
    assert.deepEqual(
      lane.cells.map(c => [c.fixtureId, c.confirmed]),
      [['sibling', true]],
    )
    const run = {
      ...runFuzz([], () => ({ confirmed: false, reason: '' }), { combos: false, ...gate }),
      ...lane,
    }
    const cell = `noise.${name}::gone`
    const ok = [cell, `noise.${name}::sibling`]
    const diff = diffBaseline(run, { schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok })
    assert.deepEqual(diff.lost, [cell], lane.unreadable[0]?.why)
    assert.throws(() => nextBaseline(run, diff), /refusing to record 1 TP regression/)
  }
})

test('real process: a baselined TP capsule with no verdict fails the run and is never rewritten away', async t => {
  const lane = runNoiseLane(corpusSeeds, NOISE_PRESERVE_MUTATORS, observeCapsule, gate)
  const gone = lane.unreadable.find(u => u.side === 'tp')
  if (gone === undefined) return t.skip('every drawn corpus TP capsule reaches a verdict')
  const cell = `noise.${NOISE_PRESERVE_MUTATORS[0]!.name}::${gone.id}`
  const path = join(tmp, 'baseline.json')
  const forged = JSON.stringify({ schema: BASELINE_SCHEMA, sampler: SAMPLER, fn: [], ok: [cell] })
  writeFileSync(path, forged)
  const cli = join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts')
  const args = [cli, '--no-combos', '--baseline', path, '--update-baseline']
  const res = await spawnAsync(t, process.execPath, args, { cwd: ROOT, timeout: 30_000 })
  assert.equal(res.status, 1, res.stderr)
  assert.ok(res.stderr.includes(`no verdict tp ${gone.id} (${gone.why})`), res.stderr)
  assert.ok(res.stderr.includes(JSON.stringify({ cell, reason: 'fixture_identity_lost' })))
  assert.match(res.stderr, /baseline not written: refusing to record 1 TP regression/)
  assert.equal(readFileSync(path, 'utf8'), forged)
})

// ---------------------------------------------------------------- causal cassettes
/** A cassette over the corpus causal seed `id` (JSON round-tripped, as a recorded bundle carries it). */
function causalCassette(caseId: string, seed: NoiseSeed) {
  const { snapshot } = JSON.parse(JSON.stringify(seed.capture())) as { snapshot: unknown }
  return {
    schema: 'proof_gt_cassette_v1',
    caseId,
    app: 'app-a',
    findingId: caseId,
    isDecoy: seed.side === 'fp',
    vulnClass: 'bola',
    oracleId: 'causal_authz',
    snapshot,
  }
}
const seedOf = (family: string, side: 'tp' | 'fp'): NoiseSeed =>
  corpusSeeds.find(s => {
    if (s.family !== family || s.side !== side) return false
    const v = jointVerdict(observeCapsule(s.capture()))
    return v.kind === (side === 'tp' ? 'confirmed' : 'rejected')
  })!

test('real process: causal cassettes are fuzzed through the typed arm walker, their ids kept off stderr', async t => {
  const path = join(tmp, 'causal.jsonl')
  const json = join(tmp, 'causal.json')
  const records = [
    causalCassette('app-a-tp', seedOf('tenancy_canary', 'tp')),
    causalCassette('app-a-twin', seedOf('tenancy_canary', 'fp')),
  ]
  writeFileSync(path, records.map(r => `${JSON.stringify(r)}\n`).join(''))
  const args = ['--cassettes', path, '--no-combos', '--seed', '0', '--json', json]
  const res = await spawnAsync(
    t,
    process.execPath,
    [join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts'), ...args],
    { cwd: ROOT, timeout: 30_000 },
  )
  assert.equal(res.status, 0, res.stderr)
  assert.match(res.stderr, / causal_cassettes_evaluated=2 seed=0x0 /)
  assert.doesNotMatch(res.stderr, /app-a-/)
  const report = JSON.parse(readFileSync(json, 'utf8')) as TpInvarianceReport
  assert.ok(report.single.tpSurvived > 0 && report.single.fpEvaluated > 0, 'vacuous causal run')
  assert.equal(report.mirrorDecoyFp, 0)
})

test('write-back: an untouched view replays to its verdict and a rewritten arm reaches the kernel', () => {
  const record = causalCassette('tp', seedOf('tenancy_canary', 'tp'))
  const { fixtures, evaluate } = cassetteFixtures([parseProofGtCassette(record, 'test')])
  const view = fixtures[0]!.source
  assert.equal(evaluate(view).confirmed, true)
  const probe = view.exchanges.find(ex => ex.arm === 'probe')!
  const denied = {
    ...view,
    exchanges: view.exchanges.map(ex => (ex === probe ? { ...ex, status: 403 } : ex)),
  }
  assert.equal(evaluate(denied).confirmed, false)
})

test('real process: a malformed --seed, or a redrawn baseline update, is a usage error', async t => {
  const cli = join(ROOT, 'scripts/kernel-tp-invariance-fuzzer.mts')
  const run = (args: readonly string[]) =>
    spawnAsync(t, process.execPath, [cli, ...args], { cwd: ROOT, timeout: 30_000 })
  const [bad, wide, redraw] = await Promise.all([
    run(['--seed', '0xzz']),
    run(['--seed', '4294967296']),
    run(['--seed', '7', '--update-baseline']),
  ])
  for (const r of [bad, wide, redraw]) assert.equal(r.status, 2, r.stderr)
})
