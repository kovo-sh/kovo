/**
 * What an early-started branch's own change is comes from the recorded start base or an operator's answer, never from
 * a commit message: whatever a worker does to the start commit, no replay drops its work. Real git, real resolve CLI.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { writeEarlyStart } from '../scripts/lib/kovo-dispatch-dag-early-record.mts'
import { findUnlandedUpstreams } from '../scripts/lib/unlanded-upstream-guard.mts'
import { fixture, gitPort } from './helpers/dag-early-start-fixture.ts'

const B = 'agents/down'
const CLI = fileURLToPath(
  new URL('../scripts/lib/kovo-dispatch-dag-early-resolve.mts', import.meta.url),
)

/** `down` started on the unlanded `up`; its worker has not committed yet. */
function started() {
  const f = fixture()
  const git = (...args: string[]) => f.git(f.repo, ...args)
  const wtUp = join(f.root, 'wt/up')
  git('worktree', 'add', '-q', '-b', 'agents/up', wtUp, f.base)
  const sha = f.put(wtUp, { 'docs/up.md': 'up\n' }, 'up')
  const upstreams = [{ id: 'up', branch: 'agents/up', sha }]
  const made = writeEarlyStart(gitPort(f), f.repo, { branch: B, composed: sha, upstreams })
  assert.ok(made.kind === 'recorded')
  const { startBase } = made
  const wt = join(f.root, 'wt/down')
  git('worktree', 'add', '-q', '-b', B, wt, startBase)
  const work = (msg: string, file = 'docs/down.md') => f.put(wt, { [file]: 'down\n' }, msg)
  const head = () => git('rev-parse', B)
  const resolve = (...args: string[]) => {
    const argv = [CLI, '--branch', B, '--repo', f.repo, ...args]
    const r = spawnSync(process.execPath, argv, { env: f.env, encoding: 'utf8' })
    return { code: r.status, err: r.stderr }
  }
  return {
    f,
    git,
    wt,
    startBase,
    work,
    head,
    resolve,
    inWt: (...args: string[]) => f.git(wt, ...args),
    landUp: () => git('merge', '-q', '--no-ff', '-m', 'Merge agents/up', 'agents/up'),
    own: () => git('diff', '--name-only', `main...${B}`).split('\n').filter(Boolean),
    message: () => git('show', '-s', '--format=%B', B),
    recorded: () =>
      git('for-each-ref', '--format=%(objectname)', `refs/kovo/early-start/${B}/base`),
    /** Refused with branch and record untouched. */
    refuses(why: RegExp, ...args: string[]) {
      const tip = head()
      const r = resolve(...args)
      assert.equal(r.code, 1, r.err)
      assert.match(r.err, why)
      assert.equal(head(), tip, 'branch kept')
      assert.equal(this.recorded(), startBase, 'record kept')
    },
    /** Replayed as one marker-free commit on main; replaying again changes nothing. */
    keeps(files: string[], ...args: string[]) {
      const r = resolve(...args)
      assert.equal(r.code, 0, r.err)
      assert.deepEqual(this.own(), files)
      assert.equal(git('rev-parse', `${B}^`), git('rev-parse', 'main'))
      assert.doesNotMatch(this.message(), /early start of|"upstreams"/)
      const tip = head()
      assert.equal(resolve().code, 0)
      assert.equal(head(), tip, 'a second replay keeps the work')
      const at = { repo: f.repo, base: 'main', target: git('rev-parse', 'main'), branch: B, tip }
      assert.deepEqual(findUnlandedUpstreams(at), { kind: 'conclusive', value: [] })
    },
  }
}
const ABSENT =
  /no longer holds the start base .*--resolved \$\(git rev-parse agents\/down\) --own-base/

describe('early start: identity of the own change', { concurrency: true }, () => {
  it('ticket: work amended into the start commit survives --resolved and the next replay', () => {
    const s = started()
    s.f.put(s.wt, { 'docs/down.md': 'down\n' }, 'x')
    s.inWt('reset', '-q', '--soft', s.startBase)
    s.inWt('commit', '-q', '--amend', '--no-edit')
    s.landUp()
    assert.equal(s.resolve('--resolved', s.head()).code, 0)
    assert.deepEqual(s.own(), ['docs/down.md'])
    assert.equal(s.resolve().code, 0)
    assert.deepEqual(s.own(), ['docs/down.md'], 'the second replay dropped the work')
    assert.doesNotMatch(s.message(), /early start of|"upstreams"/)
  })

  for (const [name, args, subject] of [
    ['--amend --no-edit', ['--no-edit'], /^agents\/down: own change$/],
    ['--amend with a new message', ['-m', 'mine'], /^mine$/],
  ] as const)
    it(`${name}: refused, then replayed from the operator's own base`, () => {
      const s = started()
      s.work('x')
      s.inWt('reset', '-q', '--soft', s.startBase)
      s.inWt('commit', '-q', '--amend', ...args)
      s.refuses(ABSENT)
      s.keeps(['docs/down.md'], '--resolved', s.head(), '--own-base', `${B}^`)
      assert.match(s.message(), subject)
    })

  it('rebase: a copy of the start commit marks nothing', () => {
    const s = started()
    s.work('down')
    s.f.put(s.f.repo, { 'docs/moved.md': 'moved\n' }, 'main moved')
    s.inWt('rebase', '-q', 'main')
    s.refuses(ABSENT)
    s.refuses(/docs\/up\.md/, '--resolved', s.head()) // the fork from main: upstream code would stay
    s.refuses(/not in the history/, '--resolved', s.head(), '--own-base', s.startBase)
    s.keeps(['docs/down.md'], '--resolved', s.head(), '--own-base', `${B}^`)
    assert.equal(s.message(), 'down')
  })

  it('squash of start commit and work: no marker text is left, indented or not', () => {
    const s = started()
    s.work('down')
    const log = s.inWt('log', '-2', '--reverse')
    s.inWt('reset', '-q', '--soft', `${s.startBase}^`)
    s.inWt('commit', '-q', '-m', `Squashed:\n\n${log}`)
    s.refuses(ABSENT)
    s.keeps(['docs/down.md'], '--resolved', s.head(), '--own-base', `${B}^`)
    assert.match(s.message(), /^Squashed:/)
  })

  it('merge of main: the start base is still there, nobody is asked', () => {
    const s = started()
    s.work('down')
    s.f.put(s.f.repo, { 'docs/moved.md': 'moved\n' }, 'main moved')
    s.inWt('merge', '-q', '-m', 'merge main', 'main')
    s.keeps(['docs/down.md'])
  })

  it('a message that quotes the marker is an ordinary commit', () => {
    const s = started()
    s.work(s.git('show', '-s', '--format=%B', s.startBase))
    s.keeps(['docs/down.md'])
  })

  it('an own base that hides the own change is refused, not replayed to nothing', () => {
    const s = started()
    s.work('down')
    s.refuses(/would leave nothing of its own change/, '--resolved', s.head(), '--own-base', B)
    s.inWt('commit', '-q', '--amend', '-m', 'mine') // still on the start base: no question asked
    s.keeps(['docs/down.md'])
  })

  it('an own change main already has: the branch becomes main', () => {
    for (const rebuilt of [false, true]) {
      const s = started()
      s.work('down')
      s.landUp()
      s.f.put(s.f.repo, { 'docs/down.md': 'down\n' }, 'down, landed elsewhere')
      if (rebuilt) {
        s.inWt('reset', '-q', '--hard', s.f.base)
        s.work('down, rebuilt')
        s.refuses(ABSENT)
      }
      const r = s.resolve(...(rebuilt ? ['--resolved', s.head()] : []))
      assert.equal(r.code, 0, r.err)
      assert.equal(s.head(), s.git('rev-parse', 'main'))
      assert.equal(s.recorded(), '')
    }
  })
})
