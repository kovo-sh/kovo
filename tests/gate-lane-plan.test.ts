/**
 * The merge gate's lane plan (`scripts/lib/gate-lane-plan.mts`) over the real `worker-gate.sh --print-plan` in a
 * scratch repo:
 *   - a gate-adjacent helper that is neither runner nor selector code is graph-scoped; a runner edit stays FULL;
 *   - a selector-code diff selects tip ∪ the base tree's selector (a stub base selector proves the union), and a FULL
 *     base selector keeps the lane FULL;
 *   - a modified kernel-named or kernel-tagged test takes the kernel-core lane; a deleted one stays FULL;
 *   - the retired no-LLM slice options (`--app` and friends) are refused as unknown.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { gateLaneFixture } from './helpers/gate-lane-fixture.ts'

describe('gate lane plan', { concurrency: true }, () => {
  test('a helper outside the runner and selector is graph-scoped; a runner edit keeps the full lane', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'scripts/lib/gate-worker-health.mts': 'export const health = 1\n',
      'tests/pool-health.test.ts':
        "import { health } from '../scripts/lib/gate-worker-health.mts'\nvoid health\n",
      'scripts/run-fast-tests.mjs': 'export const runner = 1\n',
    })
    put('scripts/lib/gate-worker-health.mts', 'export const health = 2\n')
    const helper = await plan()
    assert.equal(helper.mode, 'graph', helper.reason)
    assert.ok(helper.scopedTestFiles.includes('tests/pool-health.test.ts'), helper.reason)
    assert.ok(!helper.scopedTestFiles.includes('tests/unrelated.test.ts'))
    git('checkout', '-q', '--', 'scripts/lib/gate-worker-health.mts')

    put('scripts/run-fast-tests.mjs', 'export const runner = 2\n')
    const runner = await plan()
    assert.equal(runner.mode, 'full')
    assert.match(runner.reason, /scripts\/run-fast-tests\.mjs \(hard-protected\)/)
  })

  test('the retired no-LLM slice options are refused, never accepted to fail a green gate later', async t => {
    const { plan } = gateLaneFixture(t, {})
    for (const flag of ['--app', '--class', '--seed', '--split'])
      await assert.rejects(plan({}, [flag, 'app-a']), new RegExp(`unknown option: ${flag}\\b`))
  })

  test("a selector-code diff unions the base tree's selector; a FULL base selector keeps the lane full", async t => {
    const { put, plan } = gateLaneFixture(t, {
      // The base tree's selector (the tip's resolves to the real module through gate-lane-plan.mts).
      'scripts/lib/gate-graph-select.mts': [
        'export function selectMergeGateTests() {',
        "  if (process.env.STUB_BASE_FULL === '1') return { kind: 'full', reason: 'stub base full' }",
        "  return { kind: 'graph', reason: 'stub', selectedTests: ['tests/base-only.test.ts'], fastTestCount: 9 }",
        '}',
        '',
      ].join('\n'),
      'scripts/lib/test-impact-session.ts': 'export const session = 1\n',
      'tests/session-reader.test.ts':
        "import { session } from '../scripts/lib/test-impact-session.ts'\nvoid session\n",
      'tests/base-only.test.ts': 'export {}\n',
    })
    put('scripts/lib/test-impact-session.ts', 'export const session = 2\n')
    const union = await plan()
    assert.equal(union.mode, 'graph', union.reason)
    assert.match(
      union.reason,
      /selector diff \(scripts\/lib\/test-impact-session\.ts\): tip ∪ base selector/,
    )
    for (const f of ['tests/session-reader.test.ts', 'tests/base-only.test.ts'])
      assert.ok(union.scopedTestFiles.includes(f), `${f} in ${union.scopedTestFiles}`)
    assert.ok(!union.scopedTestFiles.includes('tests/unrelated.test.ts'))

    const baseFull = await plan({ STUB_BASE_FULL: '1' })
    assert.equal(baseFull.mode, 'full')
    assert.match(baseFull.reason, /base selector at [0-9a-f]{12}: stub base full$/)
  })

  test('a modified kernel-named or kernel-tagged test takes the kernel-core lane; a deleted one stays full', async t => {
    const { put, git, plan } = gateLaneFixture(t, {
      'tests/kernel-guards.test.ts': 'export {}\n',
      'tests/tagged.test.ts': '// @kernel\nexport {}\n',
    })
    put('tests/kernel-guards.test.ts', 'export const edited = 1\n')
    const named = await plan()
    assert.equal(named.mode, 'graph', named.reason)
    assert.match(
      named.reason,
      /^merge gate kernel-core \(0 kernel file\(s\)\) \+ 1 kernel test\(s\)/,
    )
    for (const f of [
      'tests/kernel-guards.test.ts',
      'tests/oracle.test.ts',
      'tests/kernel-parity-pin.test.ts',
    ])
      assert.ok(named.scopedTestFiles.includes(f), `${f} in ${named.scopedTestFiles}`)
    assert.ok(!named.scopedTestFiles.includes('tests/unrelated.test.ts'))
    git('checkout', '-q', '--', 'tests/kernel-guards.test.ts')

    put('tests/tagged.test.ts', '// @kernel\nexport const edited = 1\n')
    const tagged = await plan()
    assert.equal(tagged.mode, 'graph', tagged.reason)
    assert.ok(tagged.scopedTestFiles.includes('tests/tagged.test.ts'), tagged.reason)
    git('checkout', '-q', '--', 'tests/tagged.test.ts')

    git('rm', '-q', 'tests/kernel-guards.test.ts')
    const deleted = await plan()
    assert.equal(deleted.mode, 'full')
    assert.match(deleted.reason, /touches protected test: tests\/kernel-guards\.test\.ts$/)
  })
})
