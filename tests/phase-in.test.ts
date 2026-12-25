/**
 * One Opus generation: every Opus lane (model-less, `opus`, its `opus-56` synonym; any mode, kernel / R3-05 lanes
 * included) runs claude-opus-5-6, at launch and on `--append`, and every mode defaults to `medium` effort while an
 * explicit `--effort` / per-job `"effort"` / reviewer effort still wins.
 *
 * Real chain: the shipped parseDispatchArgs / escalation ladder in process, plus the real scripts/kovo-dispatch.mjs,
 * scripts/dispatch-worker.mjs and scripts/opus-diff-review.mjs spawned end to end.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { isClaudeDispatchModel } from '../scripts/lib/dispatch-model-choices.mts'
import {
  AUTO_ESCALATE_LADDER,
  OPUS56_MODEL,
  classifyEscalationTrigger,
  nextEscalationModel,
} from '../scripts/lib/kovo-dispatch-escalation.mts'
import { escalateRepairTier } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

type Job = { stream: string; promptFile: string; model: string; mode: string; [k: string]: unknown }
const REPO = resolve(import.meta.dirname, '..')
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const { parseDispatchArgs, resolveRepoContext, MODEL_MAP } = (await import(
  pathToFileURL(DISPATCH).href
)) as {
  parseDispatchArgs(
    argv: string[],
    o: { env: Record<string, string>; cwd: string },
  ): { jobs: Job[] }
  resolveRepoContext(cwd: string): { mainRepo: string }
  MODEL_MAP: Record<string, { expectedModel: string; workerModel?: string }>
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
const { CLAUDE_EFFORT_BY_MODE, DEFAULT_EXPECTED_MODEL } = (await import(
  pathToFileURL(join(REPO, 'scripts', 'dispatch-worker.mjs')).href
)) as { CLAUDE_EFFORT_BY_MODE: Record<string, string>; DEFAULT_EXPECTED_MODEL: string }
const MODES = ['implement', 'review', 'research', 'ops']
const SYNC = ['--sync-kernel-review', '--sync-kernel-review-reason', REASON]
const KERNEL_LANES = [['--allow-kernel'], ['--kernel-review'], SYNC]
const flagOf = (args: string[], flag: string) => args[args.indexOf(flag) + 1]

describe('every Opus lane runs claude-opus-5-6', () => {
  test('model-less jobs default to opus and both aliases pin claude-opus-5-6', () => {
    assert.equal(DEFAULT_EXPECTED_MODEL, 'claude-opus-5-6')
    for (const alias of ['opus', OPUS56_MODEL, 'opus-cyber', 'opus-cyber-56'])
      assert.equal(MODEL_MAP[alias].expectedModel, 'claude-opus-5-6', alias)
    assert.ok(isClaudeDispatchModel(OPUS56_MODEL))
    for (const mode of MODES) assert.deepEqual(modelOf(single('--mode', mode)), ['opus'], mode)
    assert.deepEqual(modelOf(['--dag', dag({})]), ['opus'])
  })

  test('both aliases are admitted on every kernel / R3-05 lane (CLI flags and per-job keys)', () => {
    for (const model of ['opus', OPUS56_MODEL]) {
      for (const flags of KERNEL_LANES)
        assert.deepEqual(modelOf(single('--model', model, ...flags)), [model], flags.join(' '))
      for (const lane of [
        { allowKernel: true },
        { kernelReview: true },
        { syncKernelReview: true, syncKernelReviewReason: REASON },
      ])
        assert.deepEqual(modelOf(['--dag', dag({ model, ...lane })]), [model], JSON.stringify(lane))
    }
  })

  test('the real dispatcher plans claude-opus-5-6 for the default and an opus-56 kernel job', async t => {
    const plans = await Promise.all(
      [single(), single('--model', OPUS56_MODEL, '--allow-kernel')].map(args =>
        spawnAsync(t, process.execPath, [DISPATCH, ...args, '--dry-run'], {
          cwd: REPO,
          env,
          signal: t.signal,
        }),
      ),
    )
    const planned = plans.map(r => {
      assert.equal(r.status, 0, r.stderr)
      const { jobs } = JSON.parse(r.stdout) as { jobs: { model: string; expectedModel: string }[] }
      return jobs.map(j => [j.model, j.expectedModel])
    })
    assert.deepEqual(planned, [[['opus', 'claude-opus-5-6']], [[OPUS56_MODEL, 'claude-opus-5-6']]])
  })

  test('--append admits an opus-56 kernel job', async () => {
    const runId = 'run-opus56'
    mkdirSync(join(stateDir, 'dag-runs', runId, 'inbox'), { recursive: true })
    const meta = {
      version: 1,
      runId,
      pid: process.pid,
      startTs: Date.now(),
      repo: resolveRepoContext(REPO).mainRepo,
      ownerRoom: null,
      baseRef: '0123456789abcdef0123456789abcdef01234567',
      waveTitle: '',
      appendDeadlineTs: Date.now() + 3_600_000,
      closed: false,
      closedTs: null,
      nodes: [],
    }
    writeFileSync(join(stateDir, 'dag-runs', runId, 'meta.json'), JSON.stringify(meta))
    const manifest = dag({ model: OPUS56_MODEL, mode: 'implement', allowKernel: true })
    const args = ['--append', runId, '--dag', manifest, '--dry-run']
    const r = await runKovoDispatchCli(args, { cwd: REPO, env })
    assert.equal(r.code, 0, r.stderr)
  })
})

describe('opus-56 escalates from the opus rung', () => {
  test('exit 42 and quota stops never retry the same model under its other alias', () => {
    assert.equal(AUTO_ESCALATE_LADDER[0], 'opus')
    assert.ok(!AUTO_ESCALATE_LADDER.includes(OPUS56_MODEL))
    const next = (model: string, reason: string, mode = 'implement') =>
      nextEscalationModel(model, reason, { mode, cyberReady: () => true })
    for (const model of ['opus', OPUS56_MODEL]) {
      assert.equal(next(model, 'genuine-safety-stop'), 'opus-cyber')
      assert.equal(next(model, 'genuine-safety-stop', 'review'), 'opus-cyber')
      const row = { stream: 'p56', model, exit: 3, detail: 'quota-gated:red' }
      const gated = classifyEscalationTrigger(row, {
        handoffVerdict: () => 'none',
        logText: () => '',
      })
      assert.deepEqual(gated, { kind: 'fall-forward', reason: 'quota-gated' })
      assert.equal(next(model, 'quota-gated'), AUTO_ESCALATE_LADDER[1])
    }
  })
})

describe('medium default effort', () => {
  test('every mode defaults to medium; --effort and per-job effort override it', async t => {
    assert.deepEqual(CLAUDE_EFFORT_BY_MODE, Object.fromEntries(MODES.map(mode => [mode, 'medium'])))
    const worker = (...extra: string[]) =>
      spawnAsync(
        t,
        process.execPath,
        [join(REPO, 'scripts', 'dispatch-worker.mjs'), '--prompt', 'p', '--dry-run', ...extra],
        { cwd: REPO, env, signal: t.signal },
      )
    const plan = (...args: string[]) =>
      spawnAsync(t, process.execPath, [DISPATCH, ...args, '--dry-run', '--json'], {
        cwd: REPO,
        env,
        signal: t.signal,
      })
    const [byDefault, high, cli, perJob] = await Promise.all([
      worker(),
      worker('--effort', 'high'),
      plan(...single('--effort', 'high')),
      plan('--dag', dag({ effort: 'low' }), '--effort', 'high'),
    ])
    for (const r of [byDefault, high, cli, perJob]) assert.equal(r.status, 0, r.stderr)
    const workerEffort = (stdout: string) =>
      flagOf((JSON.parse(stdout) as { args: string[] }).args, '--effort')
    assert.equal(workerEffort(byDefault.stdout), 'medium')
    assert.equal(workerEffort(high.stdout), 'high')
    const jobEffort = (stdout: string) =>
      flagOf(
        (
          JSON.parse(stdout) as {
            jobs: { worker: { argv: string[] } }[]
          }
        ).jobs[0].worker.argv,
        '--effort',
      )
    assert.equal(jobEffort(cli.stdout), 'high')
    assert.equal(jobEffort(perJob.stdout), 'low')
  })

  test('a repair that repeats its failure at the default effort still escalates to high', () => {
    const up = (model: string, effort: string | null) =>
      escalateRepairTier({ model, effort }, () => false)
    assert.deepEqual(up('opus', null), { model: 'opus', effort: 'high' })
    assert.equal(up('opus', 'high'), null)
    assert.equal(up('opencode', null), null) // no Claude effort to raise
  })

  test('the real opus-diff-review runs its reviewer at medium unless --effort names a level', () => {
    const box = mkdtempSync(join(dir, 'review-'))
    const repo = join(box, 'repo')
    const bin = join(box, 'bin')
    const log = join(box, 'calls.jsonl')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    mkdirSync(bin)
    const shim = join(bin, 'claude')
    writeFileSync(
      shim,
      `#!${process.execPath}
const a = process.argv.slice(2)
require('node:fs').appendFileSync(${JSON.stringify(log)}, JSON.stringify(a) + '\\n')
const model = a[a.indexOf('--model') + 1]
const out = v => process.stdout.write(JSON.stringify(v) + '\\n')
const result = '{"verdict":"PASS","findings":[]}'
out({ type: 'system', subtype: 'init', model, session_id: 's1' })
out({ type: 'assistant', message: { model, content: [{ type: 'text', text: result }] } })
out({ type: 'result', subtype: 'success', is_error: false, result })
`,
    )
    chmodSync(shim, 0o755)
    const boxEnv = {
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      HOME: box,
      KOVO_STATE_DIR: join(box, 'state'),
      ANTHROPIC_API_KEY: 'test-only',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_CONFIG_NOSYSTEM: '1',
    }
    const git = (...args: string[]) => {
      const id = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
      const r = spawnSync('git', [...id, ...args], { cwd: repo, encoding: 'utf8', env: boxEnv })
      assert.equal(r.status, 0, r.stderr)
    }
    git('init', '-q', '-b', 'main')
    for (const v of [1, 2]) {
      writeFileSync(join(repo, 'scripts', 'a.mjs'), `export const a = ${v}\n`)
      git('add', '-A')
      git('commit', '-q', '-m', `v${v}`)
    }
    const review = (...extra: string[]) =>
      spawnSync(
        process.execPath,
        [
          join(REPO, 'scripts', 'opus-diff-review.mjs'),
          ...['--base', 'HEAD~1', '--cwd', repo, '--local', '--json', ...extra],
        ],
        { cwd: repo, encoding: 'utf8', env: boxEnv },
      )
    // Same diff twice: a verdict cached at the default effort never answers an explicit --effort.
    for (const r of [review(), review('--effort', 'high')]) {
      assert.equal(r.status, 0, r.stderr)
      assert.equal((JSON.parse(r.stdout) as { verdict: string }).verdict, 'PASS', r.stdout)
    }
    const calls = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as string[])
    assert.deepEqual(
      calls.map(a => [flagOf(a, '--model'), flagOf(a, '--effort')]),
      [
        ['claude-opus-5-6', 'medium'],
        ['claude-opus-5-6', 'high'],
      ],
    )
    const bad = review('--effort', 'bogus')
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /--effort must be one of/)
  })
})
