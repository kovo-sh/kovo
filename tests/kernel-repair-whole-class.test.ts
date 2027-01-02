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
import { buildKernelRevisionPrompt } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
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
const revision = (
  rejectNotes: readonly RejectNote[],
  rejection = 'KERNEL_REVIEW_REJECT\nthe current case',
) =>
  buildKernelRevisionPrompt({
    stream: 'foo-r2',
    branch: 'agents/foo-r2',
    kernelFiles: [ORACLE],
    fixesTrailers: [],
    rejection,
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

/** Over 4 KB: four P0 findings and one note between the reviewer's prose, as a session's final message holds them. */
const FINDINGS = [1, 2, 3, 4].map(n => ({
  file: ORACLE,
  line: n,
  classification: n === 4 ? 'lost_real_catch' : 'blocking_fp_regression',
  summary: `case ${n} starts ${'é detail '.repeat(150)}case ${n} ends`,
  reproScript: `// script ${n}\nconsole.log('{"confirmed": true}') // script ${n} ends`,
}))
const NOTE = { file: ORACLE, classification: 'hardening_advisory', summary: 'a hardening idea' }
const LONG_REJECT = [
  'KERNEL_REVIEW_REJECT',
  'chatter before the findings',
  verdictLine('reject', [...FINDINGS, NOTE]),
  'chatter after the findings',
].join('\n')
function hasEveryFinding(text: string) {
  for (const f of FINDINGS) includesAll(text, [`${f.file}`, f.summary, f.reproScript])
  assert.doesNotMatch(text, /chatter|a hardening idea|KERNEL_REVIEW_VERDICT|bytes\)/)
}

test('the author reads every blocking finding of a long reject in full, and none of the chatter', () => {
  assert.ok(Buffer.byteLength(LONG_REJECT) > 4096)
  const text = revision([], LONG_REJECT)
  hasEveryFinding(text)
  includesAll(text, ['Blocking finding 1 of 4', 'Blocking finding 4 of 4'])
})

test('a reject without a structured blocking finding reaches the author whole', () => {
  const long = `case ${'x'.repeat(5000)} end`
  for (const said of [
    long,
    `${long}\n${verdictLine('reject')}`,
    `${long}\n${verdictLine('reject', [NOTE])}`,
    `${long}\nKERNEL_REVIEW_VERDICT {"verdict": "rej`,
  ])
    assert.ok(revision([], `KERNEL_REVIEW_REJECT\n${said}`).includes(said), said.slice(-80))
  // An unclassified finding, and one that is no object, block as well.
  const odd = revision(
    [],
    `KERNEL_REVIEW_REJECT\n${verdictLine('reject', [{ summary: 'untyped' }, Object('bare')])}`,
  )
  includesAll(odd, ['summary: untyped', 'finding: bare'])
})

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

test('the notes of one family are read oldest first, each with all its findings, and shown from the second on', t => {
  const dir = rejectsDir(t)
  const say: string[] = []
  const read = (stream: string) => changeRejectNotes(stream, l => say.push(l), dir)
  assert.deepEqual(read('foo'), [], 'no directory yet')

  save(dir, 'foo-r2', 'a', 2_000, 'second class')
  assert.equal(read('foo').length, 1)
  assert.ok(!revision(read('foo')).includes(HISTORY), 'one note is no history')

  save(dir, 'foo', 'b', 1_000, 'first class')
  const unstructured = `third class ${'é'.repeat(5000)} third end`
  save(dir, 'foo-p3', 'c', 3_000, unstructured)
  save(dir, 'foo-p4', 'e', 4_000, LONG_REJECT)
  save(dir, 'foo-bar', 'd', 1_500, 'unrelated class')
  const notes = read('foo-p3')
  assert.deepEqual(
    notes.map(n => n.name),
    [
      'foo-bbbbbbbbbbbb.md',
      'foo-r2-aaaaaaaaaaaa.md',
      'foo-p3-cccccccccccc.md',
      'foo-p4-eeeeeeeeeeee.md',
    ],
  )
  assert.deepEqual(say, [])
  assert.ok(notes[2]!.text.includes(unstructured), 'no finding to extract: the whole note')
  hasEveryFinding(notes[3]!.text)
  assert.match(notes[3]!.text, /^- detail: reviewer rejected$/m)

  const text = revision(notes)
  const at = [HISTORY, 'first class', 'second class', 'third class', 'case 1 starts'].map(c =>
    text.indexOf(c),
  )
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
  const many = Array.from({ length: 10 }, (_, i) => ({
    ...finding('blocking_fp_regression', OWN_PAGE),
    summary: `sibling ${i} ${'detail '.repeat(200)}sibling ${i} ends`,
  }))
  const { r, log, prompts } = s.review(
    [
      () => verdictLine('reject', many),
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
  // The host's own lines are capped; the reviewer's findings are not, here and in the saved note.
  const [current = '', history = ''] = author.split(HISTORY)
  includesAll(current, ['host-verified findings:', ...many.map(f => f.summary)])
  includesAll(
    history,
    many.map(f => f.summary),
  )
  const at = author.indexOf('class of the earlier run')
  assert.ok(at > author.indexOf(HISTORY) && author.includes(HISTORY))
  assert.ok(at < author.indexOf('### `feat-r2-'), 'the note of this run comes last')
  for (const p of [first, second]) {
    assert.ok(!p.includes(HISTORY))
    assert.ok(!p.includes('class of the earlier run'))
  }
})
