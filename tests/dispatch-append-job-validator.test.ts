/**
 * `--append` runs the launch's one per-job validator (`validateDispatchJobs`): an appended job asking for the sync
 * R3-05 lane (`--sync-kernel-review`, or DAG `"syncKernelReview": true`) without a reason is rejected with the same
 * SYNC_KERNEL_REVIEW_REQUIRES_REASON message (exit 2) a launch throws, at the appender and again at runner pickup;
 * with a reason it prints the same SYNC_KERNEL_REVIEW_OPT_IN audit line. One real `kovo-dispatch.mjs --append`
 * spawn; the rest run the exported `main` in process against a live-run descriptor; the runner side is the real
 * `openDagRun`.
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
const REASON = 'human approval for the release-cut gate'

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
  it('an appended --sync-kernel-review job without a reason is rejected exactly as at launch', async () => {
    descriptor('run-sync')
    const launched = launch(
      manifest('launch-none.json', { stream: 'sync-none', syncKernelReview: true }),
    )
    assert.equal(launched.error?.code, 'SYNC_KERNEL_REVIEW_REQUIRES_REASON')
    const message = launched.error.message
    assert.match(
      message,
      /^SYNC_KERNEL_REVIEW_REQUIRES_REASON: job sync-none sets "syncKernelReview": true/,
    )

    const single = [
      '--stream',
      'sync-none',
      '--prompt-file',
      BRIEF,
      '--sync-kernel-review',
      '--dry-run',
    ]
    const argv = [DISPATCH, '--append', 'run-sync', ...single]
    const r = spawnSync(process.execPath, argv, { cwd: REPO, env, encoding: 'utf8' }) // the real process
    assert.equal(r.status, 2, r.stderr)
    assert.equal(r.stderr, `[kovo-dispatch] error: ${message}\n`)

    const viaDag = await append(
      'run-sync',
      '--dag',
      manifest('append-none.json', { stream: 'sync-none', syncKernelReview: true }),
    )
    assert.equal(viaDag.code, 2, viaDag.stderr)
    assert.equal(viaDag.stderr, `[kovo-dispatch] error: ${message}\n`)
  })

  it('with a reason the appended job is admitted and audited with the launch SYNC_KERNEL_REVIEW_OPT_IN line', async () => {
    descriptor('run-sync-ok')
    const job = { stream: 'sync-ok', syncKernelReview: true, syncKernelReviewReason: REASON }
    const launched = launch(manifest('launch-ok.json', job))
    assert.equal(launched.error, null)
    const optIn = launched.notices.filter(l => l.includes('SYNC_KERNEL_REVIEW_OPT_IN'))
    assert.deepEqual(optIn, [
      `[kovo-dispatch] SYNC_KERNEL_REVIEW_OPT_IN stream=sync-ok reason=${JSON.stringify(REASON)}`,
    ])

    const flags = ['--sync-kernel-review', '--sync-kernel-review-reason', REASON]
    const r = await append(
      'run-sync-ok',
      '--stream',
      'sync-ok',
      '--prompt-file',
      BRIEF,
      ...flags,
      '--dry-run',
    )
    assert.equal(r.code, 0, r.stderr)
    assert.deepEqual(
      r.stderr.split('\n').filter(l => l.includes('SYNC_KERNEL_REVIEW_OPT_IN')),
      optIn,
    )
    assert.match(r.stdout, /APPEND_DRY_RUN run_id=run-sync-ok jobs=sync-ok/)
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
      cliKernelLane: {
        allowKernel: undefined,
        kernelReview: undefined,
        syncKernelReview: undefined,
      },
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
          id: 'sync-raw',
          stream: 'sync-raw',
          promptFile: BRIEF,
          mode: 'implement',
          syncKernelReview: true,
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
        /DAG_APPEND_REJECTED run_id=\S+ file=raw\.json reason="SYNC_KERNEL_REVIEW_REQUIRES_REASON: job sync-raw sets/,
      )
    } finally {
      run.close()
    }
  })
})
