/**
 * `no-adhoc-landed-ancestry`: a `merge-base --is-ancestor` landing check in `scripts/**` outside the ONE landed-on-main
 * primitive fails; a comment never counts; an allow-listed scope passes while the same code in any other scope fails;
 * an allow-list entry whose scope lost its site is stale (on a tree holding the primitive); the checkout passes with
 * the merge train's hold sweep routed through `landedOnMain`. The CLI runs as a real process on a fixture tree.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { createRepoContext, type FixtureFiles } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-adhoc-landed-ancestry.mts'

const RUNNER = fileURLToPath(new URL('../scripts/check-repo-invariants.mts', import.meta.url))
const REPO = fileURLToPath(new URL('..', import.meta.url))
const scratch = mkdtempSync(join(tmpdir(), 'kovo-adhoc-landed-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

let trees = 0
function tree(files: FixtureFiles): string {
  const root = join(scratch, `t${(trees += 1)}`)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const check = (files: FixtureFiles) => invariant.check(createRepoContext(tree(files)))

const ADHOC = (fn: string) =>
  [
    `export function ${fn}(git, tip) {`,
    "  return git(['merge-base', '--is-ancestor', tip, 'refs/heads/main']).status === 0",
    '}',
    '',
  ].join('\n')

describe('no-adhoc-landed-ancestry', () => {
  test('violating fixture: the module and the shell landing checks both fail', () => {
    const v = check(invariant.fixtures.violating)
    assert.equal(v.length, 2, v.join('\n'))
    assert.match(v[0]!, /^scripts\/hold-release\.sh:3: .*in `landed`/)
    assert.match(v[1]!, /^scripts\/lib\/hold-release\.mts:4: .*in `targetLanded`.*landedOnMain/)
  })

  test('clean fixture (landedOnMain, a comment naming the command) passes', () => {
    assert.deepEqual(check(invariant.fixtures.clean), [])
  })

  test('an allow-listed scope passes; the same check in another scope of that file fails', () => {
    assert.deepEqual(check({ 'scripts/lib/merge-train-stall.mts': ADHOC('onBase') }), [])
    const v = check({ 'scripts/lib/merge-train-stall.mts': ADHOC('releaseHold') })
    assert.equal(v.length, 1)
    assert.match(v[0]!, /merge-train-stall\.mts:2: .*in `releaseHold`/)
  })

  test('the hold sweep is not allow-listed: an ad-hoc ancestry release there fails', () => {
    const v = check({ 'scripts/lib/merge-train-hold-sweep.mts': ADHOC('gitTipOnMain') })
    assert.equal(v.length, 1)
    assert.match(v[0]!, /merge-train-hold-sweep\.mts:2: .*in `gitTipOnMain`/)
  })

  test('on a tree holding the primitive, an entry whose scope lost its site is stale', () => {
    const v = check({
      'scripts/lib/landed-on-main.mts': "const args = ['merge-base', '--is-ancestor', a, b]\n",
      'scripts/lib/merge-train-stall.mts': 'export const onBase = () => true\n',
    })
    assert.ok(v.length > 0)
    assert.ok(
      v.includes(
        'scripts/lib/merge-train-stall.mts#onBase: stale not-landing allow-list entry ' +
          '(no `--is-ancestor` site left in that scope): delete it',
      ),
      v.join('\n'),
    )
    assert.ok(
      v.every(l => l.includes(': stale ')),
      'the primitive itself is never a site',
    )
  })

  test('the checkout passes', () => {
    assert.deepEqual(invariant.check(createRepoContext(REPO)), [])
  })

  test('CLI (real process): the violating tree exits 1 naming the site; the clean tree exits 0', () => {
    const run = (files: FixtureFiles) =>
      spawnSync(
        process.execPath,
        [RUNNER, '--root', tree(files), '--only', 'no-adhoc-landed-ancestry'],
        { encoding: 'utf8' },
      )
    const bad = run(invariant.fixtures.violating)
    assert.equal(bad.status, 1, bad.stdout + bad.stderr)
    assert.match(bad.stdout + bad.stderr, /scripts\/lib\/hold-release\.mts:4:/)
    const good = run(invariant.fixtures.clean)
    assert.equal(good.status, 0, good.stdout + good.stderr)
  })
})
