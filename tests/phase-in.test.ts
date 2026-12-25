/**
 * OPUS56-NONCYBER-PHASE-IN: a non-kernel `implement` job that names no model runs on `opus-56` (claude-opus-5-6);
 * explicit `--model opus` and every model-less kernel / R3-05 / review job stay on `opus` (claude-opus-5-5). An
 * explicit `opus-56` may run `--mode review`; any other mode with `--allow-kernel`, `--kernel-review` or
 * `--sync-kernel-review` (kernel authoring) is refused pre-spawn with OPUS56_LANE_REFUSED (exit 2) by the one per-job validator, at launch and on `--append` (appender + runner pickup,
 * which also sees the launch's CLI-wide kernel lane). An exit-42 / quota stop on `opus-56` escalates to `opus`.
 *
 * Real chain: the shipped parseDispatchArgs / validateDispatchJobs / openDagRun / escalation ladder in process, plus
 * the real scripts/kovo-dispatch.mjs spawned end to end (`--dry-run` admits nothing past the plan).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { cyberTierFor } from '../scripts/lib/dispatch-cyber-env.mts'
import { isClaudeDispatchModel } from '../scripts/lib/dispatch-model-choices.mts'
import { openDagRun } from '../scripts/lib/kovo-dispatch-dag-inbox.mts'
import {
  AUTO_ESCALATE_LADDER,
  OPUS56_MODEL,
  classifyEscalationTrigger,
  nextEscalationModel,
} from '../scripts/lib/kovo-dispatch-escalation.mts'
import {
  NO_CLI_KERNEL_LANE,
  OPUS56_LANE_REFUSED,
} from '../scripts/lib/kovo-dispatch-job-validate.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Job = { stream: string; promptFile: string; model: string; mode: string; [k: string]: unknown }
const REPO = resolve(import.meta.dirname, '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const { parseDispatchArgs, normalizeJob, resolveRepoContext, MODEL_MAP, KovoDispatchUsageError } =
  (await import(pathToFileURL(DISPATCH).href)) as {
    parseDispatchArgs(
      argv: string[],
      o: { env: Record<string, string>; cwd: string },
    ): { jobs: Job[] }
    normalizeJob(raw: Record<string, unknown>, at: { baseDir: string; where: string }): Job
    resolveRepoContext(cwd: string): { mainRepo: string }
    MODEL_MAP: Record<string, { expectedModel: string; workerModel?: string }>
    KovoDispatchUsageError: new (message: string) => Error
  }

const dir = mkdtempSync(join(tmpdir(), 'kovo-opus56-phase-in-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const stateDir = join(dir, 'state')
const PROMPT = join(dir, 'brief.md')
writeFileSync(PROMPT, '# Task phase-in\n\n## Goal\nAdd a small helper and one focused test.\n')
const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_POOL_OFF: '1',
  KOVO_PENDING_SIGNOFFS_PATH: join(dir, 'pending-signoffs.jsonl'),
}
const REASON = 'human approval for the release-cut gate'
const single = (...extra: string[]) => ['--stream', 'p56', '--prompt-file', PROMPT, ...extra]
const parse = (argv: string[]) => parseDispatchArgs(argv, { env, cwd: REPO })
const modelOf = (argv: string[]) => parse(argv).jobs.map(j => j.model)
let dags = 0
const dag = (job: Record<string, unknown>) => {
  const path = join(dir, `dag-${dags++}.json`)
  writeFileSync(path, JSON.stringify([{ id: 'a', stream: 'p56-dag', promptFile: PROMPT, ...job }]))
  return path
}
const laneRefused = (fn: () => unknown, lane: RegExp) =>
  assert.throws(fn, (err: Error & { code?: string }) => {
    assert.ok(err instanceof KovoDispatchUsageError, String(err))
    assert.equal(err.code, OPUS56_LANE_REFUSED)
    assert.match(err.message, new RegExp(`^${OPUS56_LANE_REFUSED}: job \\S+ runs --model opus-56`))
    assert.match(err.message, lane)
    return true
  })

describe('opus-56 non-kernel implement default', () => {
  test('a model-less non-kernel implement job defaults to opus-56 (claude-opus-5-6)', () => {
    assert.equal(OPUS56_MODEL, 'opus-56')
    assert.deepEqual(MODEL_MAP[OPUS56_MODEL], {
      alias: 'opus-56',
      expectedModel: 'claude-opus-5-6',
    })
    assert.ok(isClaudeDispatchModel(OPUS56_MODEL))
    assert.deepEqual(modelOf(single()), [OPUS56_MODEL])
    assert.deepEqual(modelOf(single('--mode', 'implement')), [OPUS56_MODEL])
    assert.deepEqual(modelOf(['--dag', dag({})]), [OPUS56_MODEL])
    assert.equal(
      normalizeJob({ stream: 's', promptFile: PROMPT }, { baseDir: dir, where: 'job' }).model,
      OPUS56_MODEL,
    )
  })

  test('explicit opus, kernel / R3-05 lanes and read-only modes stay on opus (claude-opus-5-5)', () => {
    assert.equal(MODEL_MAP.opus.expectedModel, 'claude-opus-5-5')
    assert.deepEqual(modelOf(single('--model', 'opus')), ['opus'])
    assert.deepEqual(modelOf(['--dag', dag({ model: 'opus' })]), ['opus'])
    for (const mode of ['research', 'review'])
      assert.deepEqual(modelOf(single('--mode', mode)), ['opus'])
    // CLI-wide kernel lane flags (single job and DAG alike) keep a model-less job on opus.
    for (const flags of [
      ['--allow-kernel'],
      ['--kernel-review'],
      ['--sync-kernel-review', '--sync-kernel-review-reason', REASON],
    ]) {
      assert.deepEqual(modelOf(single(...flags)), ['opus'], flags.join(' '))
      assert.deepEqual(modelOf(['--dag', dag({}), ...flags]), ['opus'], `--dag ${flags.join(' ')}`)
    }
    for (const lane of [
      { allowKernel: true },
      { kernelReview: true },
      { syncKernelReview: true, syncKernelReviewReason: REASON },
    ])
      assert.deepEqual(modelOf(['--dag', dag(lane)]), ['opus'], JSON.stringify(lane))
  })
})

describe('OPUS56_LANE_REFUSED', () => {
  test('launch: opus-56 authoring on any kernel / R3-05 lane is refused, reviews are admitted (CLI flags and per-job keys)', () => {
    laneRefused(() => parse(single('--model', OPUS56_MODEL, '--allow-kernel')), /allowKernel/)
    laneRefused(() => parse(single('--model', OPUS56_MODEL, '--kernel-review')), /kernelReview/)
    const sync = ['--sync-kernel-review', '--sync-kernel-review-reason', REASON]
    laneRefused(() => parse(single('--model', OPUS56_MODEL, ...sync)), /syncKernelReview/)
    const m = { model: OPUS56_MODEL }
    laneRefused(() => parse(['--dag', dag({ ...m, allowKernel: true })]), /allowKernel/)
    laneRefused(() => parse(['--dag', dag({ ...m, kernelReview: true })]), /kernelReview/)
    laneRefused(
      () => parse(['--dag', dag({ ...m, syncKernelReview: true, syncKernelReviewReason: REASON })]),
      /syncKernelReview/,
    )
    laneRefused(() => parse(['--dag', dag(m), '--allow-kernel']), /allowKernel/)
    // Clean twins: opus-56 on a review (R3-05 review lanes included) or a non-kernel job is admitted.
    for (const flags of [[], ['--kernel-review'], sync])
      assert.deepEqual(modelOf(single('--model', OPUS56_MODEL, '--mode', 'review', ...flags)), [
        OPUS56_MODEL,
      ])
    assert.deepEqual(modelOf(['--dag', dag({ ...m, mode: 'review' })]), [OPUS56_MODEL])
    assert.deepEqual(modelOf(single('--model', OPUS56_MODEL)), [OPUS56_MODEL])
    assert.deepEqual(modelOf(single('--model', OPUS56_MODEL, '--mode', 'research')), [OPUS56_MODEL])
  })

  test('the real dispatcher plans opus-56 by default, opus on request, and refuses a kernel lane (exit 2)', async t => {
    const run = (args: string[]) =>
      spawnAsync(t, process.execPath, [DISPATCH, ...args], { cwd: REPO, env, signal: t.signal })
    const [byDefault, explicit, kernel] = await Promise.all([
      run(single('--dry-run')),
      run(single('--model', 'opus', '--dry-run')),
      run(single('--model', OPUS56_MODEL, '--allow-kernel', '--dry-run')),
    ])
    const planOf = (stdout: string) =>
      (JSON.parse(stdout) as { jobs: { model: string; expectedModel: string }[] }).jobs.map(j => [
        j.model,
        j.expectedModel,
      ])
    assert.equal(byDefault.status, 0, byDefault.stderr)
    assert.deepEqual(planOf(byDefault.stdout), [[OPUS56_MODEL, 'claude-opus-5-6']])
    assert.equal(explicit.status, 0, explicit.stderr)
    assert.deepEqual(planOf(explicit.stdout), [['opus', 'claude-opus-5-5']])
    assert.equal(kernel.status, 2, kernel.stderr)
    assert.match(
      kernel.stderr,
      new RegExp(
        `\\[kovo-dispatch\\] error: ${OPUS56_LANE_REFUSED}: job p56 runs --model opus-56 .*allowKernel`,
      ),
    )
  })

  test('--append: the appender and the runner pickup refuse opus-56 kernel authoring', async t => {
    const mainRepo = resolveRepoContext(REPO).mainRepo
    const runId = 'run-opus56'
    mkdirSync(join(stateDir, 'dag-runs', runId, 'inbox'), { recursive: true })
    const meta = {
      version: 1,
      runId,
      pid: process.pid,
      startTs: Date.now(),
      repo: mainRepo,
      ownerRoom: null,
      baseRef: '0123456789abcdef0123456789abcdef01234567',
      waveTitle: '',
      appendDeadlineTs: Date.now() + 3_600_000,
      closed: false,
      closedTs: null,
      nodes: [],
    }
    writeFileSync(join(stateDir, 'dag-runs', runId, 'meta.json'), JSON.stringify(meta))
    const append = (...args: string[]) =>
      runKovoDispatchCli(['--append', runId, ...args, '--dry-run'], { cwd: REPO, env })
    const m = { model: OPUS56_MODEL, mode: 'implement' }
    const cases: [string[], RegExp][] = [
      [
        single(
          '--model',
          OPUS56_MODEL,
          '--sync-kernel-review',
          '--sync-kernel-review-reason',
          REASON,
        ),
        /syncKernelReview/,
      ],
      [['--dag', dag({ ...m, allowKernel: true })], /allowKernel/],
      [['--dag', dag({ ...m, kernelReview: true })], /kernelReview/],
    ]
    const realArgs = [
      DISPATCH,
      '--append',
      runId,
      ...single('--model', OPUS56_MODEL, '--sync-kernel-review'),
      '--sync-kernel-review-reason',
      REASON,
      '--dry-run',
    ]
    const [real, ok, review, ...refusals] = await Promise.all([
      spawnAsync(t, process.execPath, realArgs, { cwd: REPO, env, signal: t.signal }),
      append(...single('--model', OPUS56_MODEL)), // clean twin: non-kernel implement
      append(...single('--model', OPUS56_MODEL, '--mode', 'review')), // clean twin: a code review
      ...cases.map(([args]) => append(...args)),
    ])
    cases.forEach(([args, lane], i) => {
      const r = refusals[i]
      assert.equal(r.code, 2, `${args.join(' ')}: ${r.stderr}`)
      assert.match(
        r.stderr,
        new RegExp(`^\\[kovo-dispatch\\] error: ${OPUS56_LANE_REFUSED}: .*${lane.source}`),
      )
    })
    assert.equal(real.status, 2, real.stderr)
    assert.match(real.stderr, new RegExp(`${OPUS56_LANE_REFUSED}: .*syncKernelReview`))
    assert.equal(ok.code, 0, ok.stderr)
    assert.equal(review.code, 0, review.stderr)

    // Runner pickup: an appended node inherits the launch's CLI-wide --allow-kernel, so opus-56 is refused there.
    const lines: string[] = []
    const run = openDagRun({
      env,
      repo: mainRepo,
      baseRef: meta.baseRef,
      waveTitle: '',
      appendWindowSec: 3600,
      normalizeJob,
      cliKernelLane: { ...NO_CLI_KERNEL_LANE, allowKernel: true },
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
      const entries = [{ id: 'p56-raw', stream: 'p56-raw', promptFile: PROMPT, ...m }]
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
        new RegExp(
          `DAG_APPEND_REJECTED run_id=\\S+ file=raw\\.json reason="${OPUS56_LANE_REFUSED}: job p56-raw .*allowKernel`,
        ),
      )
    } finally {
      run.close()
    }
  })
})

describe('opus-56 escalation', () => {
  const ready = () => true
  test('AUTO_ESCALATE_LADDER walks opus-56 -> opus on exit 42 and quota exhaustion', () => {
    assert.deepEqual(AUTO_ESCALATE_LADDER.slice(0, 2), [OPUS56_MODEL, 'opus'])
    assert.equal(cyberTierFor(OPUS56_MODEL), null) // no Tier-1.5 hop: a safety stop falls straight to opus
    const logText = () => ''
    const handoff = { stream: 'p56', model: OPUS56_MODEL, exit: 42 }
    for (const verdict of ['genuine-safety-stop', 'fallback-credit']) {
      const trigger = classifyEscalationTrigger(handoff, { handoffVerdict: () => verdict, logText })
      assert.equal(trigger.kind, 'fall-forward')
      if (trigger.kind !== 'fall-forward') continue
      assert.equal(
        nextEscalationModel(OPUS56_MODEL, trigger.reason, { mode: 'implement', cyberReady: ready }),
        'opus',
      )
    }
    const quota = { stream: 'p56', model: OPUS56_MODEL, exit: 3, detail: 'quota-gated:red' }
    const gated = classifyEscalationTrigger(quota, { handoffVerdict: () => 'none', logText })
    assert.deepEqual(gated, { kind: 'fall-forward', reason: 'quota-gated' })
    assert.equal(
      nextEscalationModel(OPUS56_MODEL, 'quota-gated', { mode: 'implement', cyberReady: ready }),
      'opus',
    )
    // opus keeps its own Tier-1.5 hop and ladder rung.
    assert.equal(
      nextEscalationModel('opus', 'genuine-safety-stop', { mode: 'implement', cyberReady: ready }),
      'opus-cyber',
    )
  })
})
