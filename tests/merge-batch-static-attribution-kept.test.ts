/**
 * Static attribution rounds that attribute nothing (split from tests/merge-batch-static-attribution.test.ts): a red
 * batch whose culprits no round names keeps its split, and a re-gate red on a test settles like any failed group, over
 * the real runMergeBatch on a temp git repo.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import type { RerunOnBase } from '../scripts/lib/merge-batch-main-red.mts'
import type { TriageModel } from '../scripts/lib/merge-batch-smart-triage.mts'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  b2Alone,
  type ChecksFake,
  LOST,
  NAMES,
  pinLog,
  recorded,
  run,
  setup,
  tscLog,
  type Verdict,
  without,
} from './helpers/static-attribution-batch.ts'

describe('runMergeBatch: static-only red gates', () => {
  const b2Only: Verdict = m => (m.includes('b2') ? pinLog : null)
  const pair: Verdict = m => (m.includes('b1') && m.includes('b4') ? pinLog : null)
  const keeps: ReadonlyArray<readonly [string, Verdict, ChecksFake, RegExp]> = [
    [
      'an inconclusive check run',
      b2Only,
      { kind: 'inconclusive' },
      /inconclusive \(remote: no node\)/,
    ],
    [
      'a check red on base too',
      b2Only,
      { kind: 'runs', red: () => true },
      /no failed check passes/,
    ],
    ['an interaction of two members', pair, { kind: 'runs', red: () => false }, /no member fails/],
    [
      'every member a culprit',
      b2Only,
      { kind: 'runs', red: (_p, m) => m.length > 0 },
      /every member fails/,
    ],
  ]
  for (const [what, verdict, checks, reason] of keeps)
    test(`${what} ejects nobody and keeps the split of the whole batch`, async t => {
      const names = ['b1', 'b2', 'b3', 'b4']
      const r = await run(setup(t, names), names, verdict, checks)
      assert.deepEqual(r.attributed, [])
      assert.match(r.lines.find(l => l.startsWith('STATIC_KEPT ')) ?? '', reason)
      const split = r.ledger.find(d => d.kind === 'binary_split')
      assert.deepEqual(split?.kind === 'binary_split' && split.group, names)
      if (verdict === b2Only) assert.deepEqual(r.merged, ['b1', 'b3', 'b4'])
    })

  test('a member that does not compose on the base keeps the split and runs no check', async t => {
    const { createStaticAttribution } =
      await import('../scripts/lib/merge-batch-static-attribution.mts')
    const attribution = createStaticAttribution({
      git: () => assert.fail('no line, no git read'),
      repo: '/nonexistent',
      compose: (_base, m) =>
        m.name === 'b' ? inconclusive('setup', 'conflict in x.ts') : conclusive('t'),
      rerun: async () => assert.fail('never runs a check'),
      say: () => {},
      record: () => assert.fail('nothing attributed'),
    })
    const group = ['a', 'b', 'c'].map(name => ({ name, sha: name }))
    const red = { baseSha: 'base', tip: 'tip', group, gateLog: pinLog }
    assert.deepEqual(await attribution.round(red, 2), { kind: 'kept' })
  })

  test('an unattributable second round fans out without the first culprit, which gates alone', async t => {
    const r = await run(setup(t, NAMES), NAMES, recorded, { kind: 'inconclusive' })
    const split = r.ledger.find(d => d.kind === 'binary_split')
    assert.deepEqual(split?.kind === 'binary_split' && split.group, without('b1'))
    assert.deepEqual(
      r.gated.slice(1).filter(g => g.includes('b1')),
      [['b1']],
      'b1 never rides with another member again',
    )
    assert.equal(r.asked.length, 1, 'the checks of one red gate re-run once')
    assert.deepEqual(r.merged, without('b1', 'b2'))
    assert.equal(r.row('b1').status, 'GATE_FAILED')
    assert.match(r.row('b1').note, /^gate failed/)
  })

  test('a second round red in the test phase is not attributed: no check re-run', async t => {
    const names = ['b1', 'b2', 'b3', 'b4']
    const tests = 'FAIL tests/x.test.ts\nworker-gate: FAILED_PHASES=fast behavioral suites (full)\n'
    const verdict: Verdict = m =>
      m.includes('b1') ? tscLog('b1') : m.includes('b2') ? tests : null
    const r = await run(setup(t, names), names, verdict, b2Alone)
    assert.deepEqual(r.asked, [])
    assert.deepEqual(r.merged, ['b3', 'b4'])
  })
})

describe('runMergeBatch: a re-gate red on a test after a static culprit left', () => {
  const GROUP = ['b1', 'b2', 'b3', 'b4']
  const REST = ['b2', 'b3', 'b4']
  const X = 'tests/x.test.ts'
  const xLog = [
    `FAIL ${X} (1 unlisted)`,
    '    - [unlisted] x holds',
    'worker-gate: FAILED_PHASES=fast behavioral suites (full)',
    '',
  ].join('\n')
  /** b1 breaks the typecheck and hides b3, which breaks a test. */
  const verdict: Verdict = m => (m.includes('b1') ? tscLog('b1') : m.includes('b3') ? xLog : null)
  /** A model that names `culprit` (null: nobody), and the prompts it got. */
  const modelNaming = (culprit: string | null) => {
    const prompts: string[] = []
    const model: TriageModel = async ({ prompt }) => {
      prompts.push(prompt)
      const member = { confidence: 'high', evidence: `${X} fails` }
      const members = culprit ? [{ branch: culprit, verdict: 'culprit', ...member }] : []
      return { ok: true, text: JSON.stringify({ members }) }
    }
    return { model, prompts }
  }
  type Ran = Awaited<ReturnType<typeof run>>
  /** After the batch gate the type culprit b1 gates once, alone, and fails there. */
  const typeCulpritAlone = (r: Ran) => {
    assert.deepEqual(r.gated.slice(0, 2), [GROUP, REST])
    const later = r.gated.slice(1).filter(g => g.includes('b1'))
    assert.deepEqual(later, [['b1']])
    assert.equal(r.row('b1').status, 'GATE_FAILED')
    assert.match(r.row('b1').note, /^gate failed/)
  }
  const splits = (r: Ran) => r.ledger.flatMap(d => (d.kind === 'binary_split' ? [d.group] : []))

  test('the model names one branch: it leaves and the others land from one re-gate, no split', async t => {
    const { model, prompts } = modelNaming('b3')
    const ports = { smartTriageModel: model }
    const r = await run(setup(t, GROUP), GROUP, verdict, b2Alone, [], {}, ports)
    typeCulpritAlone(r)
    assert.equal(prompts.length, 1)
    assert.deepEqual(r.gated, [GROUP, REST, ['b2', 'b4'], ['b3'], ['b1']])
    assert.deepEqual(splits(r), [])
    assert.deepEqual(r.merged, ['b2', 'b4'])
    assert.equal(r.row('b2').sha, r.row('b4').sha, 'one landing')
    assert.equal(r.row('b3').status, 'GATE_FAILED')
  })

  test('the model names nobody: the rest splits, without the type culprit', async t => {
    const { model, prompts } = modelNaming(null)
    const ports = { smartTriageModel: model }
    const r = await run(setup(t, GROUP), GROUP, verdict, b2Alone, [], {}, ports)
    typeCulpritAlone(r)
    assert.ok(prompts.length >= 1)
    assert.deepEqual(splits(r)[0], REST)
    assert.deepEqual(r.merged, ['b2', 'b4'])
    assert.equal(r.row('b3').status, 'GATE_FAILED')
  })

  test('the test is red on main too: the rest is MAIN_RED, nobody is asked and nothing splits', async t => {
    const { model, prompts } = modelNaming('b3')
    const ports = {
      smartTriageModel: model,
      rerunOnBase: async () => conclusive({ [X]: ['x holds'] }),
    }
    const r = await run(setup(t, GROUP), GROUP, verdict, b2Alone, [], {}, ports)
    typeCulpritAlone(r)
    assert.deepEqual(r.gated, [GROUP, REST, ['b1']])
    assert.deepEqual(prompts, [])
    for (const b of REST) assert.equal(r.row(b).status, 'MAIN_RED')
    assert.deepEqual(r.merged, [])
  })

  test('a batch that spent its one flaky re-gate gets no second one for the rest', async t => {
    const { model } = modelNaming('b3')
    let gates = 0
    let baseRuns = 0
    const flakyFirst: Verdict = m => (++gates === 1 ? xLog : verdict(m))
    // Main fails the test in one of each three runs: flaky there.
    const rerunOnBase: RerunOnBase = async () =>
      conclusive<Record<string, string[]>>(baseRuns++ % 3 ? {} : { [X]: ['x holds'] })
    const ports = { smartTriageModel: model, rerunOnBase }
    const r = await run(setup(t, GROUP), GROUP, flakyFirst, b2Alone, [], {}, ports)
    assert.deepEqual(r.gated.slice(0, 4), [GROUP, GROUP, REST, ['b2', 'b4']])
    assert.equal(r.gated.filter(g => g.join() === REST.join()).length, 1)
    assert.deepEqual(r.merged, ['b2', 'b4'])
  })

  test('a re-gate that lost its machine keeps the split of the rest and asks nobody', async t => {
    const { model, prompts } = modelNaming('b3')
    let gates = 0
    const env = setup(t, GROUP)
    const lost: Verdict = m => (++gates === 2 ? LOST : m.includes('b1') ? tscLog('b1') : null)
    const ports = { smartTriageModel: model }
    const r = await run(env, GROUP, lost, b2Alone, [], {}, ports)
    typeCulpritAlone(r)
    assert.deepEqual(prompts, [])
    assert.deepEqual(splits(r)[0], REST)
    assert.deepEqual(r.merged, REST)
  })
})
