/**
 * Merge-train stream key is canonical: merge-stream landing enqueues `train.enqueue('agents/<x>', { stream:
 * 'agents/<x>' })`. The ticket must still be keyed `<x>` so a GATE_FAILED orphan's repair manifest is one the
 * real `kovo-dispatch.mjs` accepts (it rejects `agents/<x>` with exit 2 AFTER the sweep recorded the sha as
 * repaired — a silently stuck ticket). A ticket that cannot be dispatched is surfaced exhausted into the ledger.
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
  // A gate log naming one failing test: the bounded gate-repair decision dispatches one round (no escalation).
  const logPath = join(state, 'gate.log')
  writeFileSync(
    logPath,
    'worker-gate: FAILED_PHASES=fast-tests\nFAIL tests/stream-key-fixture.test.ts\n',
  )
  q.withQueue(file, (qq: Rec) => (qq.entries[0].logPath = logPath))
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

  // An undispatchable stream fails identically on every sweep (merge-train-orphan-ticket.mts `unpreparable`): the
  // round is spent and the ticket is surfaced ORPHAN_REPAIR_EXHAUSTED once, never retried as ORPHAN_REPAIR_FAILED.
  test('an undispatchable ticket never spawns a doomed repair: ORPHAN_REPAIR_EXHAUSTED + ledger record', () => {
    const r = sweepFailed('agents/a/b', {})
    assert.equal(r.launched.length, 0)
    assert.ok(
      r.says.some(l =>
        /ORPHAN_REPAIR_EXHAUSTED branch=agents\/a\/b .*undispatchable orphan/.test(l),
      ),
      r.says.join('\n'),
    )
    assert.ok(!r.says.some(l => l.includes('ORPHAN_REPAIR_FAILED')), r.says.join('\n'))
    const ledger = join(r.state, 'dispatch-rejections.jsonl')
    assert.ok(existsSync(ledger), 'failure ledger written')
    assert.match(readFileSync(ledger, 'utf8'), /"reason":"ORPHAN_REPAIR_EXHAUSTED"/)
    assert.equal(r.entry.orphanRepairSha, r.sha, 'the round is spent')
    assert.equal(r.entry.orphanRepairExhaustedSha, r.sha, 'surfaced once, never re-tried')
    // pmr-aa7002dce2ae: the sweep writes through the one ledger writer, never its own copy of the file name.
    // The sweep's ledger writer lives beside its subsystem-lock helper (merge-train-orphan-lock.mts).
    const src = ['merge-train-orphan-sweep.mts', 'merge-train-orphan-lock.mts']
      .map(f => readFileSync(join(LIB, f), 'utf8'))
      .join('\n')
    assert.doesNotMatch(src, /'dispatch-rejections\.jsonl'|appendFileSync/)
    assert.match(src, /appendDispatchRejection\(/)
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

  test('the stream grammar has one owner: no other scripts/** file re-declares it (pmr-a3b592838bb9)', () => {
    const literal = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/'
    const hits = spawnSync('git', ['grep', '-nF', literal, '--', 'scripts'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    const streamDecls = hits.stdout.split('\n').filter(l => /STREAM_RE\s*=/.test(l))
    assert.deepEqual(
      streamDecls.map(l => l.split(':')[0]),
      ['scripts/lib/merge-train-stream-key.mts'],
    )
    const prefix = spawnSync('git', ['grep', '-nF', "BRANCH_PREFIX = 'agents/'", '--', 'scripts'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    })
    assert.deepEqual(
      prefix.stdout
        .trim()
        .split('\n')
        .map(l => l.split(':')[0]),
      ['scripts/lib/merge-train-stream-key.mts'],
    )
  })

  test('DAG resliceOf must be a stream name (kovo-dispatch usage error otherwise)', () => {
    const dir = tmp('kovo-stream-key-reslice-')
    const brief = join(dir, 'b.md')
    writeFileSync(brief, 'b\n')
    const m = join(dir, 'm.json')
    for (const [resliceOf, ok] of [
      ['foo', true],
      ['-bad', false],
      [7, false],
    ] as const) {
      writeFileSync(
        m,
        JSON.stringify({ jobs: [{ stream: 'foo-r2', promptFile: brief, resliceOf }] }),
      )
      const d = dryRun(dir, ['--dag', m])
      assert.equal(
        /resliceOf must be a stream name/.test(d.stderr),
        !ok,
        `${resliceOf}: ${d.stderr}`,
      )
    }
  })

  test('streamKeyOf strips only the dispatch branch prefix', () => {
    assert.equal(key.streamKeyOf('agents/foo'), 'foo')
    assert.equal(key.streamKeyOf('foo'), 'foo')
    assert.equal(key.streamKeyOf('ci-heal/x'), 'ci-heal/x')
  })
  test('a 200-char test path yields a bounded, deterministic, digest-distinct flaky stream kovo-dispatch accepts', async () => {
    const { flakyStream } = (await import(
      pathToFileURL(join(LIB, 'flaky-test-ledger.mts')).href
    )) as Rec
    const long = (tail: string) => `tests/${'deeply/nested-'.repeat(13)}${tail}.test.ts`
    const a = long('alpha-case-one')
    const b = long('alpha-case-two')
    assert.ok(a.length >= 200 && b.length >= 200, `${a.length}`)
    const sa = flakyStream(a) as string
    const sb = flakyStream(b) as string
    for (const s of [sa, sb]) {
      assert.ok(key.DISPATCH_STREAM_RE.test(s), `${s} (${s.length} chars)`)
      assert.match(s, /^fix-flaky-deeply-nested-.*-[0-9a-f]{12}$/)
    }
    assert.equal(flakyStream(a), sa, 'deterministic')
    assert.notEqual(sa, sb, 'paths sharing a long prefix keep distinct streams')
    assert.equal(
      flakyStream('tests/short.test.ts'),
      'fix-flaky-short',
      'a fitting slug stays verbatim',
    )
    const reserved = `fix-p0-${key.compactStreamSlug('fix-p0-', 'x'.repeat(80), '-w')}-w`
    assert.ok(key.DISPATCH_STREAM_RE.test(reserved) && reserved.length === 64, reserved)
    // Real process: kovo-dispatch accepts the compacted stream as a DAG job stream.
    const dir = tmp('kovo-stream-key-flaky-')
    const brief = join(dir, 'b.md')
    writeFileSync(brief, 'b\n')
    const m = join(dir, 'm.json')
    writeFileSync(m, JSON.stringify({ jobs: [{ stream: sa, promptFile: brief }] }))
    const d = dryRun(dir, ['--dag', m])
    assert.doesNotMatch(d.stderr, /invalid stream/, d.stderr)
  })
})
