/**
 * `--append` runs the launch's one per-job validator (`validateDispatchJobs`): an appended `implement` job that names an
 * emergency without its reference is rejected with the same message and code (exit 2) a launch throws, at the appender
 * and again at runner pickup. The retired sync-review opt-in (every kernel review now runs before landing) is accepted and
 * dropped on both paths: no reason is asked for and nothing of it reaches the job. One real `kovo-dispatch.mjs --append`
 * spawn; the rest run the exported `main` in process against a live-run descriptor; the runner side is the real `openDagRun`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
type Job = { stream: string; promptFile: string; model: string; mode: string; [k: string]: unknown }
const { resolveRepoContext, normalizeJob, parseDispatchArgs, KovoDispatchUsageError } =
  (await import(pathToFileURL(DISPATCH).href)) as {
    resolveRepoContext(cwd: string): { mainRepo: string }
    normalizeJob(raw: Record<string, unknown>, at: { baseDir: string; where: string }): Job
    parseDispatchArgs(
      argv: string[],
      o: { env: Record<string, string>; cwd: string; notice: (line: string) => void },
    ): unknown
    KovoDispatchUsageError: new (message: string) => Error
  }
const { openDagRun } = await import('../scripts/lib/kovo-dispatch-dag-inbox.mts')

const dir = mkdtempSync(join(tmpdir(), 'dag-append-validator-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const stateDir = join(dir, 'state')
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_POOL_OFF: '1',
  KOVO_PENDING_SIGNOFFS_PATH: join(dir, 'pending-signoffs.jsonl'),
}
const mainRepo = resolveRepoContext(REPO).mainRepo
const BASE_SHA = '0123456789abcdef0123456789abcdef01234567'
const BRIEF = join(dir, 'brief.md')
writeFileSync(BRIEF, '# Task sync-review\n\n## Goal\nAdd a small helper and one focused test.\n')
/** An emergency exemption without the reference it needs: refused by validateDispatchJobs whatever the lease. */
const BAD = { emergency: 'fp-p0' }

function manifest(name: string, job: Record<string, unknown>): string {
  const path = join(dir, name)
  writeFileSync(
    path,
    JSON.stringify([{ id: job.stream, promptFile: BRIEF, mode: 'implement', ...job }]),
  )
  return path
}

/** What a launch of the same job reports: the thrown usage error (message + code) and the notice lines. */
function launch(path: string): { error: (Error & { code?: string }) | null; notices: string[] } {
  const notices: string[] = []
  try {
    parseDispatchArgs(['--dag', path], { env, cwd: REPO, notice: line => void notices.push(line) })
    return { error: null, notices }
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    return { error: err as Error & { code?: string }, notices }
  }
}

/** A hand-written live-run descriptor owned by this (alive) test process. */
function descriptor(runId: string): void {
  mkdirSync(join(stateDir, 'dag-runs', runId, 'inbox'), { recursive: true })
  const meta = {
    version: 1,
    runId,
    pid: process.pid,
    startTs: Date.now(),
    repo: mainRepo,
    ownerRoom: null,
    baseRef: BASE_SHA,
    waveTitle: '',
    appendDeadlineTs: Date.now() + 3_600_000,
    closed: false,
    closedTs: null,
    nodes: [],
  }
  writeFileSync(join(stateDir, 'dag-runs', runId, 'meta.json'), JSON.stringify(meta))
}

const append = (...args: string[]) => runKovoDispatchCli(['--append', ...args], { cwd: REPO, env })

describe('--append runs the launch job validator', () => {
  it('an appended job a launch refuses is refused with the same message', async () => {
    descriptor('run-bad')
    const launched = launch(manifest('launch-bad.json', { stream: 'bad-job', ...BAD }))
    assert.equal(launched.error?.code, 'REPEAT_PATCH_TRIPWIRE_TRIGGERED')
    const message = launched.error.message
    assert.match(message, /bad-job/)

    const single = [
      '--stream',
      'bad-job',
      '--prompt-file',
      BRIEF,
      '--emergency',
      'fp-p0',
      '--dry-run',
    ]
    const argv = [DISPATCH, '--append', 'run-bad', ...single]
    const r = spawnSync(process.execPath, argv, { cwd: REPO, env, encoding: 'utf8' }) // the real process
    assert.equal(r.status, 2, r.stderr)
    assert.equal(r.stderr, `[kovo-dispatch] error: ${message}\n`)

    const viaDag = await append(
      'run-bad',
      '--dag',
      manifest('append-bad.json', { stream: 'bad-job', ...BAD }),
    )
    assert.equal(viaDag.code, 2, viaDag.stderr)
    assert.equal(viaDag.stderr, `[kovo-dispatch] error: ${message}\n`)
  })

  it('the retired sync-review opt-in needs no reason and reaches no job, at launch and on --append', async () => {
    descriptor('run-sync')
    const keys = { syncKernelReview: true, syncKernelReviewReason: 'release cut' }
    for (const job of [{ syncKernelReview: true }, keys]) {
      const path = manifest('sync.json', { stream: 'sync-job', ...job })
      const opts = parseDispatchArgs(['--dag', path], { env, cwd: REPO, notice: () => {} }) as {
        jobs: Job[]
      }
      assert.deepEqual(
        Object.keys(opts.jobs[0]!).filter(k => /sync/i.test(k)),
        [],
      )
    }
    const single = ['--stream', 'sync-job', '--prompt-file', BRIEF]
    const flags = ['--sync-kernel-review', '--sync-kernel-review-reason', 'release cut']
    for (const extra of [flags.slice(0, 1), flags]) {
      parseDispatchArgs([...single, ...extra], { env, cwd: REPO, notice: () => {} })
      const r = await append('run-sync', ...single, ...extra, '--dry-run')
      assert.equal(r.code, 0, r.stderr)
      assert.match(r.stdout, /APPEND_DRY_RUN run_id=run-sync jobs=sync-job/)
      assert.doesNotMatch(r.stderr, /SYNC_KERNEL_REVIEW/)
    }
  })

  it('the runner re-check at pickup rejects a record that skipped the appender', () => {
    const lines: string[] = []
    const run = openDagRun({
      env,
      repo: mainRepo,
      baseRef: BASE_SHA,
      waveTitle: '',
      appendWindowSec: 3600,
      normalizeJob,
      UsageError: KovoDispatchUsageError,
      say: line => void lines.push(line),
      signoffs: { admit: () => {} },
      pollMs: 3_600_000,
    })
    try {
      const nodes: unknown[] = []
      run.start({
        nodes,
        started: new Set(),
        results: new Map(),
        pump: () => {},
        isAborted: () => false,
      } as never)
      const entries = [
        {
          id: 'bad-raw',
          stream: 'bad-raw',
          promptFile: BRIEF,
          mode: 'implement',
          ...BAD,
        },
      ]
      const record = {
        version: 1,
        runId: run.runId,
        appendedTs: Date.now(),
        baseDir: dir,
        autoChain: true,
        allowDeepDagReason: null,
        entries,
      }
      writeFileSync(join(run.dir, 'inbox', 'raw.json'), JSON.stringify(record))
      assert.equal(run.settle(), false) // nothing admitted
      assert.equal(nodes.length, 0)
      assert.match(
        lines.join('\n'),
        /DAG_APPEND_REJECTED run_id=\S+ file=raw\.json reason="REPEAT_PATCH_TRIPWIRE_TRIGGERED: .*bad-raw/,
      )
    } finally {
      run.close()
    }
  })
})
