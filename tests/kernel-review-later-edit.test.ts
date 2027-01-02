/**
 * A `Reviewed-by:` trailer covers the kernel files as they stood at its commit. Branch B is cut from the reviewed kernel
 * branch A and edits the kernel once more without a review. Queued first, B brings A's trailer into its own range, which
 * used to cover B's edit as well.
 *
 * Real git repos, the real checker process, and the real merge batch with its real kernel review.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { kernelRepo, oracle, ORACLE, OTHER, REPO_ROOT } from './helpers/kernel-review-first-repo.ts'

const CHECK = join(REPO_ROOT, 'scripts/check-kernel-review.ts')
const mb = await import(new URL('../scripts/merge-batch.mjs', import.meta.url).href)
const LATER = /was made after the accepted review/

const rule = (status: number) => `  if (t.status === ${status}) return false\n`
const REVIEWED = oracle(rule(204))
const EDITED = oracle(rule(204) + rule(206))

/** `agents/a`: a kernel edit and its accepted review. `agents/b` is cut from it and checked out. */
function fixture(t: TestContext) {
  const f = kernelRepo(t)
  const base = f.git('rev-parse', 'main')
  const edit = (file: string, text: string, message = 'fix(kernel): edit') => {
    f.write(file, text)
    return f.commit(message)
  }
  const review = (id: string, model = 'claude-opus-5-6') => {
    const at = { id, side: 'fp', expected: { confirmed: false } }
    const trailers = `Reviewed-by: ${model} ${id}\nAuthor-model: claude-opus-5-6`
    return edit(
      `tests/parity/corpus/${id}.json`,
      JSON.stringify(at),
      `review: ${id}\n\n${trailers}`,
    )
  }
  const branch = (name: string, from: string) => f.git('checkout', '-q', '-b', name, from)
  const check = () => {
    const argv = [CHECK, '--base', base, '--json', '--root', f.repo]
    const r = spawnSync(process.execPath, argv, { encoding: 'utf8', env: f.env })
    assert.ok(r.status === 0 || r.status === 1, r.stderr)
    const { violations } = JSON.parse(r.stdout) as { violations: string[] }
    assert.equal(r.status === 0, violations.length === 0)
    return violations
  }
  const refusesOnly = (file: string, commit: string) => {
    const violations = check()
    assert.equal(violations.length, 1, violations.join('\n'))
    assert.match(violations[0]!, LATER)
    assert.ok(
      violations[0]!.startsWith(`Kernel edit of ${file} in ${commit.slice(0, 12)}`),
      violations[0],
    )
  }
  branch('agents/a', base)
  edit(ORACLE, REVIEWED)
  review('fp-a')
  branch('agents/b', 'agents/a')
  return { ...f, base, edit, review, branch, check, refusesOnly }
}

test('the merge batch refuses B, which holds A and an unreviewed edit, and lands A', async t => {
  const f = fixture(t)
  f.edit(ORACLE, EDITED)
  f.git('checkout', '-q', '--detach', f.base)
  const saved = { ...process.env }
  t.after(() => {
    process.env = saved
  })
  process.env = {
    ...f.env,
    KOVO_MANIFEST_REGEN_CMD: '["true"]',
    KOVO_MANIFEST_CHECK_CMD: '["true"]',
  }
  const said = t.mock.method(process.stderr, 'write', () => true)
  const batch = async (branches: string[]) => {
    const s = await mb.runMergeBatch(
      {
        repo: f.repo,
        branches,
        base: 'main',
        stateDir: f.env.KOVO_STATE_DIR,
        remoteGate: 'off',
        opusReview: false,
      },
      {
        gate: async () => ({ ok: true }),
        landingChecks: async () => ({ ok: true, reason: '' }),
        skipSync: true,
      },
    )
    return s.results as { branch: string; status: string; note?: string }[]
  }
  const rows = await batch(['agents/b', 'agents/a'])
  said.mock.restore()
  const row = (name: string) => rows.find(r => r.branch === name)
  assert.equal(row('agents/b')?.status, 'BLOCKED_KERNEL_REVIEW', JSON.stringify(rows))
  assert.match(row('agents/b')?.note ?? '', LATER)
  assert.equal(row('agents/a')?.status, 'MERGED', JSON.stringify(rows))
  assert.equal(f.git('show', `main:${ORACLE}`), REVIEWED.trim())
})

test('a later edit is refused until an accepted review holds it', t => {
  const f = fixture(t)
  assert.deepEqual(f.check(), [], 'A alone')
  const same = f.edit(ORACLE, EDITED)
  f.refusesOnly(ORACLE, same)
  f.review('fp-b', 'self')
  f.refusesOnly(ORACLE, same) // a placeholder reviewer reviews nothing
  f.review('fp-b')
  assert.deepEqual(f.check(), [])
  f.refusesOnly(OTHER, f.edit(OTHER, 'export const other = 1\n')) // a kernel file no review touched
})

test('the order of the two in one range does not matter', t => {
  const f = fixture(t)
  const later = f.edit(ORACLE, EDITED)
  f.branch('step', f.base)
  f.git('merge', '-q', '--no-ff', '-m', 'a', 'agents/a')
  assert.deepEqual(f.check(), [])
  f.git('merge', '-q', '--no-ff', '-m', 'b', 'agents/b')
  f.refusesOnly(ORACLE, later)
})

test('two branches reviewed on their own pass together, beside commits that change no behaviour', t => {
  const f = fixture(t)
  f.edit('docs/a.md', 'a\n')
  f.edit(ORACLE, `// a comment\n${REVIEWED}`)
  f.branch('agents/c', f.base)
  f.edit(OTHER, 'export const other = 1\n')
  f.review('fp-c')
  f.git('merge', '-q', '--no-ff', '-m', 'both', 'agents/b')
  assert.deepEqual(f.check(), [])
})

test('an undone later edit passes; undoing the reviewed edit in part does not', t => {
  const f = fixture(t)
  f.edit(ORACLE, EDITED)
  f.review('fp-b')
  f.edit(ORACLE, oracle(rule(208)))
  f.edit(ORACLE, EDITED)
  assert.deepEqual(f.check(), [])
  // The text an older review read, without what the newest one read.
  f.refusesOnly(ORACLE, f.edit(ORACLE, REVIEWED))
})

test('a kernel file edited or decided by hand in a merge commit is a later edit', t => {
  const f = fixture(t)
  f.branch('agents/c', f.base)
  f.edit(OTHER, 'export const other = 1\n')
  const reviewed = f.review('fp-c')
  const merge = (from: string, by: () => void) => {
    spawnSync('git', ['merge', '-q', '--no-ff', '--no-commit', from], { cwd: f.repo, env: f.env })
    by()
    return f.commit('merge')
  }
  f.refusesOnly(
    OTHER,
    merge('agents/a', () => f.write(OTHER, 'export const other = 2\n')),
  )

  // Deleted by one reviewed branch, edited by the other: whoever merges them decides.
  f.branch('agents/d', f.base)
  f.git('rm', '-q', OTHER)
  f.commit('fix(kernel): drop')
  f.review('fp-d')
  f.refusesOnly(
    OTHER,
    merge(reviewed, () => {}),
  )
})

test('a kernel edit hidden in a merge of three branches is refused', t => {
  const f = fixture(t)
  for (const [name, file] of [
    ['x', 'docs/x.md'],
    ['y', 'docs/y.md'],
  ] as const) {
    f.branch(name, f.base)
    f.edit(file, 'text\n')
  }
  f.git('checkout', '-q', 'agents/b')
  f.git('merge', '-q', '-m', 'three', 'x', 'y')
  assert.deepEqual(f.check(), [])
  f.write(ORACLE, EDITED)
  f.git('commit', '-q', '-a', '--amend', '-m', 'three')
  f.refusesOnly(ORACLE, f.git('rev-parse', 'HEAD'))
})
