/**
 * A rejected kernel change is repaired as a whole failure class: the reviewer reports every blocking case, the author
 * repairs the shared cause, and from the second rejection on the author also reads every earlier reject note of the change.
 * The last test drives the real review chain; only the sessions are answered here.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { RejectNote } from '../scripts/lib/kernel-review-prompts.mts'
import {
  changeFamily,
  changeRejectNotes,
  persistReviewReject,
  reviewRejectsDir,
} from '../scripts/lib/kernel-review-reject-log.mts'
import { buildKernelReviewPrompt } from '../scripts/lib/kovo-dispatch-kernel-review-brief.mts'
import {
  buildKernelRevisionPrompt,
  KERNEL_REVIEW_REJECT_EXCERPT_BYTES,
} from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import {
  finding,
  HARMLESS,
  kernelRepo,
  ORACLE,
  OWN_PAGE,
  PLANTED_FP,
  verdictLine,
} from './helpers/kernel-review-first-repo.ts'
import { runReviewScriptsInProcess } from './helpers/kernel-review-rig.ts'

runReviewScriptsInProcess()

const HISTORY = '## Earlier reject notes for this change'
const unwrap = (text: string) => text.replace(/\s+/g, ' ')
const includesAll = (text: string, clauses: readonly string[]) => {
  for (const c of clauses) assert.ok(text.includes(c), `missing clause: ${c}`)
}
const revision = (rejectNotes: readonly RejectNote[]) =>
  buildKernelRevisionPrompt({
    stream: 'foo-r2',
    branch: 'agents/foo-r2',
    kernelFiles: [ORACLE],
    fixesTrailers: [],
    excerpt: 'KERNEL_REVIEW_REJECT\nthe current case',
    rejectNotes,
    alsoFailed: null,
    attempt: 1,
    maxRevisions: 1,
  })

/** Saves one rejection through the real writer, dated `at` seconds. */
function save(dir: string, stream: string, head: string, at: number, excerpt: string) {
  const detail = persistReviewReject(
    {
      stream,
      branch: `agents/${stream}`,
      head: head.repeat(40),
      reviewerModel: 'reviewer',
      detail: 'reviewer rejected',
      excerpt,
      stdout: '',
      verdict: { kind: 'absent' },
    },
    () => {},
    dir,
  )
  const path = detail.split('reject_path=')[1]
  assert.ok(path, detail)
  utimesSync(path, at, at)
}
function rejectsDir(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-reject-notes-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return join(root, 'review-rejects')
}

test('the author repairs the failure class, not the one counterexample', () => {
  const text = unwrap(revision([]))
  includesAll(text, [
    'Name the underlying failure class of each counterexample',
    'Audit every control, header, cookie and causal-order edge of the touched oracle/adapter for the same gap',
    'repair the shared structural cause',
    'delete the rule that misfires',
    'Do not layer a patch',
    'actively try to break your own fix with sibling cases of that same failure class. Pin each',
  ])
  assert.doesNotMatch(text, /counterexample minimally/)
  assert.equal(KERNEL_REVIEW_REJECT_EXCERPT_BYTES, 2048)
})

test('the reviewer lists every blocking case, each with a repro script from a file, and stays independent', () => {
  const text = unwrap(
    buildKernelReviewPrompt({
      stream: 'foo-r2',
      branch: 'agents/foo-r2',
      kernelFiles: [ORACLE],
      fixesTrailers: [],
      worktree: '/nonexistent',
    }),
  )
  includesAll(text, [
    'INDEPENDENT fresh-session reviewer',
    'Report EVERY blocking case, not only the strongest one',
    'one P0 entry per blocking case, each with a repro script of its own',
    'write each script to its own file',
    'NEVER pass its source inline in a shell command',
    'one short entry per blocking case',
  ])
  assert.ok(!text.includes(HISTORY))
})

test('reruns of a change share its family; other streams keep their own', () => {
  for (const s of ['foo', 'foo-r2', 'foo-p3', 'foo-v2', 'foo-pass2', 'foo-retry', 'foo-p2-r13'])
    assert.equal(changeFamily(s), 'foo', s)
  for (const s of ['foo-bar', 'foo-r305', 'foo-p0', 'foo-p1', 'foo-w2', 'foo-nr2', 'foo2', '-r2'])
    assert.equal(changeFamily(s), s, s)
  assert.equal(changeFamily('foo-r305-p2'), 'foo-r305')
})

test('the notes of one family are read oldest first, bounded each, and shown from the second on', t => {
  const dir = rejectsDir(t)
  const say: string[] = []
  const read = (stream: string) => changeRejectNotes(stream, l => say.push(l), dir)
  assert.deepEqual(read('foo'), [], 'no directory yet')

  save(dir, 'foo-r2', 'a', 2_000, 'second class')
  assert.equal(read('foo').length, 1)
  assert.ok(!revision(read('foo')).includes(HISTORY), 'one note is no history')

  save(dir, 'foo', 'b', 1_000, 'first class')
  save(dir, 'foo-p3', 'c', 3_000, `third class ${'é'.repeat(KERNEL_REVIEW_REJECT_EXCERPT_BYTES)}`)
  save(dir, 'foo-bar', 'd', 1_500, 'unrelated class')
  assert.deepEqual(say, [])
  const notes = read('foo-p3')
  assert.deepEqual(
    notes.map(n => n.name),
    ['foo-bbbbbbbbbbbb.md', 'foo-r2-aaaaaaaaaaaa.md', 'foo-p3-cccccccccccc.md'],
  )
  const [kept = '', cut] = notes[2]!.text.split('\n(the first ')
  assert.ok(Buffer.byteLength(kept) <= KERNEL_REVIEW_REJECT_EXCERPT_BYTES)
  assert.match(cut ?? '', /^2048 of \d+ bytes\)$/)
  assert.match(say.join('\n'), /KERNEL_REVIEW_REJECT_NOTE_TRUNCATED job=foo-p3 .*kept=2048/)

  const text = revision(notes)
  const at = [HISTORY, 'first class', 'second class', 'third class'].map(c => text.indexOf(c))
  assert.ok(!at.includes(-1), at.join())
  assert.deepEqual(
    at,
    at.toSorted((a, b) => a - b),
  )
  assert.ok(!text.includes('unrelated class'))
})

test('unreadable notes are reported and never stop the repair', t => {
  const dir = rejectsDir(t)
  writeFileSync(dir, 'a file where the directory should be')
  const say: string[] = []
  assert.deepEqual(
    changeRejectNotes('foo', l => say.push(l), dir),
    [],
  )
  assert.match(say.join('\n'), /KERNEL_REVIEW_REJECT_NOTES_READ_FAILED job=foo error=.*ENOTDIR/)
})

test('the chain hands the author the notes of an earlier run, and no reviewer sees them', t => {
  const s = kernelRepo(t)
  const dir = reviewRejectsDir(s.env)
  assert.ok(dir)
  mkdirSync(dir, { recursive: true })
  save(dir, 'feat', 'a', 1_000, 'class of the earlier run')
  s.write(ORACLE, PLANTED_FP)
  s.commit('feat: equal texts confirm')
  const { r, log, prompts } = s.review(
    [
      () => verdictLine('reject', [finding('blocking_fp_regression', OWN_PAGE)]),
      () => {
        s.write(ORACLE, HARMLESS)
        s.commit('fix: drop the equal-text rule')
        return 'done'
      },
      () => (s.pin(), verdictLine('pass')),
    ],
    { stream: 'feat-r2' },
  )
  assert.equal(r.ok, true, log)
  const [first, author, second] = prompts
  assert.ok(first && author && second && prompts.length === 3, log)
  const at = author.indexOf('class of the earlier run')
  assert.ok(at > author.indexOf(HISTORY) && author.includes(HISTORY))
  assert.ok(at < author.indexOf('### `feat-r2-'), 'the note of this run comes last')
  for (const p of [first, second]) {
    assert.ok(!p.includes(HISTORY))
    assert.ok(!p.includes('class of the earlier run'))
  }
})
