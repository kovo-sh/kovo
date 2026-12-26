/**
 * Static attribution rounds that attribute nothing (split from tests/merge-batch-static-attribution.test.ts): a red
 * batch whose culprits no round names keeps its split, over the real runMergeBatch on a temp git repo.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { conclusive, inconclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  b2Alone,
  type ChecksFake,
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
