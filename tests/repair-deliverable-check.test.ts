/**
 * repair-deliverable-check.mts through the kovo-dispatch auto-repair brief (`autoRepairBrief`): a cutover-shaped
 * stream's repair prompt keeps the job's own `## Deliverable Check` verbatim (the real brief lint CLI admits it; the
 * prompt alone is rejected `deliverable-check-required`), falls back to the branch-path manifest over
 * `main...agents/<stream>`, escalates an empty diff, and leaves any other stream's prompt untouched.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { MAX_PROMPT_BYTES } from '../scripts/lib/kovo-dispatch-usage.mts'
import { parseDeliverableCheck } from '../scripts/lib/cutover-manifest-check.mts'
import { autoRepairBrief, buildRepairPrompt } from '../scripts/lib/kovo-dispatch-repair-brief.mts'

const LINT = new URL('../scripts/check-worker-brief.mjs', import.meta.url).pathname
const STREAM = 'app-retire-legacy-r2'
const BRANCH = `agents/${STREAM}`
const ORIGINAL_CHECK = [
  '## Deliverable Check',
  '',
  '```json',
  '{ "must_exist": [{ "kind": "export", "file": "src/new.ts", "name": "next" }],',
  '  "must_not_exist": [{ "kind": "file", "path": "src/old.ts" }] }',
  '```',
].join('\n')

function fixture(t: TestContext, { change = true, edit = 0 } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-repair-deliverable-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const env = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Repair fixture',
    GIT_AUTHOR_EMAIL: 'repair@example.test',
    GIT_COMMITTER_NAME: 'Repair fixture',
    GIT_COMMITTER_EMAIL: 'repair@example.test',
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'src/old.ts'), 'export const old = 1\n')
  writeFileSync(join(repo, 'src/keep.ts'), 'export const keep = 1\n')
  const edited = Array.from({ length: edit }, (_, i) => `src/edited-by-the-branch-${i}.ts`)
  for (const f of edited) writeFileSync(join(repo, f), 'export const n = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', BRANCH)
  for (const f of edited) writeFileSync(join(repo, f), 'export const n = 2\n')
  if (edit > 0) git('commit', '-q', '-am', 'edit')
  if (change) {
    git('rm', '-q', 'src/old.ts')
    writeFileSync(join(repo, 'src/new.ts'), 'export const next = 1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'retire legacy')
  }
  const prompt = buildRepairPrompt({
    stream: STREAM,
    branch: BRANCH,
    reason: 'format',
    summary: 'oxfmt: src/new.ts',
    phaseTails: '',
    rebase: { conflict: false, note: 'rebased cleanly' },
    attempt: 1,
    attempts: 2,
    touchesKernel: false,
    autoSalvage: null,
  })
  const says: string[] = []
  const brief = (stream: string, originalPromptFile: string | null) =>
    autoRepairBrief(prompt, {
      stream,
      branch: BRANCH,
      originalPromptFile,
      repo,
      say: l => says.push(l),
    })
  const lint = (text: string) => {
    const file = join(root, `${Math.random().toString(16).slice(2)}.md`)
    writeFileSync(file, text)
    return spawnSync(process.execPath, [LINT, file, '--require-deliverable-check', '--json'], {
      encoding: 'utf8',
      cwd: repo, // the lint resolves the manifest's typed rules against the checked-out branch
    })
  }
  return { root, prompt, says, brief, lint }
}

test("an auto-repair brief of a cutover stream keeps the original brief's section verbatim", t => {
  const f = fixture(t)
  const original = join(f.root, 'orig.md')
  writeFileSync(original, `# Retire legacy\n\nDo it.\n\n${ORIGINAL_CHECK}\n\n## Exit\n- done\n`)
  const out = f.brief(STREAM, original)
  assert.equal(out.kind, 'brief')
  if (out.kind !== 'brief') return
  assert.ok(out.text.startsWith(f.prompt))
  assert.ok(out.text.includes(`${ORIGINAL_CHECK}\n`), out.text)
  assert.ok(!out.text.includes('## Exit'), 'only the Deliverable Check section is copied')
  const ok = f.lint(out.text)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)

  // Negative control (main before this fix): the bare repair prompt is rejected.
  const rejected = f.lint(f.prompt)
  assert.equal(rejected.status, 1)
  assert.match(rejected.stdout, /deliverable-check-required/)
})

test('an original without a section: the branch-path manifest over main...agents/<stream>', t => {
  const f = fixture(t)
  const plain = join(f.root, 'plain.md')
  writeFileSync(plain, '# Retire legacy\n\nDo it.\n')
  const out = f.brief(STREAM, plain)
  assert.equal(out.kind, 'brief')
  if (out.kind !== 'brief') return
  const parsed = parseDeliverableCheck(out.text)
  assert.equal(parsed.kind, 'present')
  if (parsed.kind !== 'present') return
  assert.deepEqual(parsed.manifest, {
    must_exist: [{ kind: 'file', path: 'src/new.ts' }],
    must_not_exist: [{ kind: 'file', path: 'src/old.ts' }],
    exit_commands: [],
  })
  const ok = f.lint(out.text)
  assert.equal(ok.status, 0, ok.stdout + ok.stderr)
})

test('an unreadable original brief escalates (its rules are unknown), never a fallback manifest', t => {
  const f = fixture(t)
  const out = f.brief(STREAM, join(f.root, 'missing.md'))
  assert.equal(out.kind, 'escalate')
  if (out.kind === 'escalate') assert.equal(out.reason, 'original_brief_unreadable')
})

test('an empty branch diff escalates instead of dispatching a brief the lint rejects', t => {
  const f = fixture(t, { change: false })
  const out = f.brief(STREAM, null)
  assert.equal(out.kind, 'escalate')
  if (out.kind === 'escalate') assert.equal(out.reason, 'empty_branch_diff')
})

test('a stream that is not cutover-shaped keeps its repair prompt unchanged', t => {
  const f = fixture(t, { change: false })
  const out = f.brief('app-feature-r2', null)
  assert.deepEqual(out, { kind: 'brief', text: f.prompt })
})

test('a huge branch: only the paths it adds or deletes are listed, so the brief fits the dispatcher', t => {
  const f = fixture(t, { edit: 1_500 })
  const out = f.brief(STREAM, null)
  assert.equal(out.kind, 'brief')
  if (out.kind !== 'brief') return
  assert.ok(Buffer.byteLength(out.text) < MAX_PROMPT_BYTES, `${Buffer.byteLength(out.text)} bytes`)
  const parsed = parseDeliverableCheck(out.text)
  assert.deepEqual(parsed.kind === 'present' && parsed.manifest, {
    must_exist: [{ kind: 'file', path: 'src/new.ts' }],
    must_not_exist: [{ kind: 'file', path: 'src/old.ts' }],
    exit_commands: [],
  })
})

test('a branch that only edits files still gets a manifest: the edited paths', t => {
  const f = fixture(t, { change: false, edit: 2 })
  const out = f.brief(STREAM, null)
  assert.equal(out.kind, 'brief')
  if (out.kind !== 'brief') return
  const parsed = parseDeliverableCheck(out.text)
  assert.deepEqual(parsed.kind === 'present' && parsed.manifest.must_exist, [
    { kind: 'file', path: 'src/edited-by-the-branch-0.ts' },
    { kind: 'file', path: 'src/edited-by-the-branch-1.ts' },
  ])
})
