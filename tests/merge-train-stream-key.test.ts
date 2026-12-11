/**
 * Merge-train stream key is canonical: merge-stream landing enqueues `train.enqueue('agents/<x>', { stream:
 * 'agents/<x>' })`. The ticket must still be keyed `<x>` so a GATE_FAILED orphan's repair manifest is one the
 * real `kovo-dispatch.mjs` accepts (it rejects `agents/<x>` with exit 2 AFTER the sweep recorded the sha as
 * repaired — a silently stuck ticket). A ticket that cannot be dispatched fails loudly into the ledger.
 * Real process: the actual `kovo-dispatch.mjs --dry-run --json` plans the sweep's argv.
 */
import { after, describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const q = (await import(pathToFileURL(join(LIB, 'merge-train-queue.mjs')).href)) as Rec
const sweep = (await import(pathToFileURL(join(LIB, 'merge-train-orphan-sweep.mts')).href)) as Rec
const key = (await import(pathToFileURL(join(LIB, 'merge-train-stream-key.mts')).href)) as Rec

const MINUTE = 60_000
const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = (prefix: string) => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), prefix)))
  roots.push(d)
  return d
}

/** Temp repo with branch `branch` one commit ahead of main; returns { dir, sha }. */
function repoWith(branch: string) {
  const dir = tmp('kovo-stream-key-repo-')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'README.md'), 'r\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  git('checkout', '-q', '-b', branch)
  writeFileSync(join(dir, 'notes.md'), 'n\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  return { dir, sha }
}

const cliEnv = { ...process.env, KOVO_POOL_OFF: '1', CI: '' }
const dryRun = (cwd: string, argv: readonly string[]) =>
  spawnSync(process.execPath, [SCRIPT, ...argv, '--dry-run', '--json'], {
    cwd,
    encoding: 'utf8',
    env: cliEnv,
  })

/** Enqueue `ticket` (landing shape), fail it, optionally rewrite the stored entry, run one sweep. */
function sweepFailed(branch: string, ticket: Rec, edit?: (e: Rec) => void) {
  const f = repoWith(branch)
  const state = tmp('kovo-stream-key-state-')
  const file = join(state, 'merge-train-queue.json')
  q.enqueueBranch({ branch, sha: f.sha, lease: ['notes.md'], ...ticket }, { file })
  q.markFailed(branch, f.sha, { file, status: 'GATE_FAILED', reason: 'gate red' })
  if (edit) q.withQueue(file, (qq: Rec) => edit(qq.entries[0]))
  const launched: { args: string[] }[] = []
  const says: string[] = []
  sweep.sweepOrphanRepairs({
    file,
    env: { KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
    repo: f.dir,
    intervalMs: MINUTE,
    now: () => Date.now() + 2 * MINUTE,
    say: (l: string) => says.push(l),
    processTable: () => [],
    acquireClaim: () => ({ release() {} }),
    kernelDiff: () => [],
    spawnDispatch: (job: { args: string[] }) => (launched.push(job), 4242),
  })
  return { ...f, state, file, launched, says, entry: q.readQueue(file).entries[0] as Rec }
}

describe('merge-train stream key is canonical across landing and orphan repair', () => {
  test('landing-shape ticket (stream = agents/<x>) is keyed <x> and its repair dispatch is accepted', () => {
    const r = sweepFailed('agents/landed', { stream: 'agents/landed' })
    assert.equal(r.launched.length, 1, r.says.join('\n'))
    assert.equal(r.entry.stream, 'landed')
    const d = dryRun(r.dir, r.launched[0].args)
    assert.equal(d.status, 0, `real kovo-dispatch rejected the orphan repair: ${d.stderr}`)
    assert.equal(JSON.parse(d.stdout).jobs[0].branch, 'agents/landed')
  })

  test('a legacy entry already stored as agents/<x> is repaired under the canonical key', () => {
    const r = sweepFailed('agents/legacy', {}, e => (e.stream = 'agents/legacy'))
    assert.equal(r.launched.length, 1, r.says.join('\n'))
    const d = dryRun(r.dir, r.launched[0].args)
    assert.equal(d.status, 0, d.stderr)
    assert.ok(
      r.says.some(l => l.includes('ORPHAN_REPAIR stream=legacy ')),
      r.says.join('\n'),
    )
  })

  test('clean twin: a dispatch-shaped ticket (stream = <x>) keeps its key and dispatches', () => {
    const r = sweepFailed('agents/plain', { stream: 'plain' })
    assert.equal(r.entry.stream, 'plain')
    assert.equal(r.launched.length, 1)
    assert.equal(dryRun(r.dir, r.launched[0].args).status, 0)
  })

  test('an undispatchable ticket never spawns a doomed repair: ORPHAN_REPAIR_FAILED + ledger record', () => {
    const r = sweepFailed('agents/a/b', {})
    assert.equal(r.launched.length, 0)
    assert.ok(
      r.says.some(l => /ORPHAN_REPAIR_FAILED branch=agents\/a\/b /.test(l)),
      r.says.join('\n'),
    )
    const ledger = join(r.state, 'dispatch-rejections.jsonl')
    assert.ok(existsSync(ledger), 'failure ledger written')
    assert.match(readFileSync(ledger, 'utf8'), /"reason":"ORPHAN_REPAIR_FAILED"/)
    assert.equal(r.entry.orphanRepairSha, undefined, 'never recorded as repaired')
  })

  test('DISPATCH_STREAM_RE matches the real kovo-dispatch stream grammar', () => {
    const dir = tmp('kovo-stream-key-grammar-')
    const brief = join(dir, 'b.md')
    writeFileSync(brief, 'b\n')
    for (const stream of ['ok-1.x', 'agents/x', 'a/b', '-lead', 'x'.repeat(65)]) {
      const m = join(dir, 'm.json')
      writeFileSync(m, JSON.stringify({ jobs: [{ stream, promptFile: brief }] }))
      const d = dryRun(dir, ['--dag', m])
      const rejected = /invalid stream/.test(d.stderr)
      assert.equal(!rejected, key.DISPATCH_STREAM_RE.test(stream), `${stream}: ${d.stderr}`)
    }
  })

  test('streamKeyOf strips only the dispatch branch prefix', () => {
    assert.equal(key.streamKeyOf('agents/foo'), 'foo')
    assert.equal(key.streamKeyOf('foo'), 'foo')
    assert.equal(key.streamKeyOf('ci-heal/x'), 'ci-heal/x')
  })
})
