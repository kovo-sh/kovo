/**
 * ci-auto-heal.mjs: zero-ping verify.yml watcher + bounded Opus self-healer, and merge-stream.sh's
 * stale-SHA CI guard. Hermetic: fake exec or a gh shim and an isolated Git repo.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Fn = (...args: any[]) => any
const mod = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'ci-auto-heal.mjs')).href
)) as Record<string, any> & {
  main: Fn
  classifyRuns: Fn
  buildDossier: Fn
  parseArgs: Fn
}
const { verifyCiOnlyFailure } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'ci-heal-local-verify.mts')).href
)) as typeof import('../scripts/lib/ci-heal-local-verify.mts')
const { parseRedLock } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')).href
)) as { parseRedLock: (text: string) => { sha?: string; source?: string; failedTests: string[] } }
const { lintWorkerBrief } = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'check-worker-brief.mjs')).href
)) as { lintWorkerBrief: (brief: string) => { findings: { id: string }[] } }

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const KERNEL_FILE = 'src/server/composite-receipt.ts'
const HEAD = 'c'.repeat(40)
const OLD = 'b'.repeat(40)
const GREEN_SHA = 'a'.repeat(40)

interface Call {
  cmd: string
  args: string[]
}
interface Reply {
  code?: number
  stdout?: string
  stderr?: string
}
type Responder = (cmd: string, args: string[]) => Reply | undefined

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'ci-auto-heal-'))
  tmpRoots.push(dir)
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [KERNEL_FILE], entries: [] }),
  )
  const env = {
    KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
    KOVO_GATE_STATE_DIR: join(dir, 'state'),
    KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
    KOVO_GH_BIN: 'gh',
  }
  const lockFile = join(dir, 'state', 'main-red.lock')
  const stateFile = join(dir, 'state', 'ci-heal-state.json')
  return { dir, root, env, lockFile, stateFile }
}

function fakeExec(runs: unknown[], respond: Responder = () => undefined) {
  const calls: Call[] = []
  const exec = (cmd: string, args: string[]) => {
    calls.push({ cmd, args })
    const custom = respond(cmd, args)
    if (custom)
      return { code: custom.code ?? 0, stdout: custom.stdout ?? '', stderr: custom.stderr ?? '' }
    if (cmd === 'gh' && args[0] === 'run' && args[1] === 'list')
      return { code: 0, stdout: JSON.stringify(runs), stderr: '' }
    return { code: 0, stdout: '', stderr: '' }
  }
  return { exec, calls }
}

function initEmptyRepo(cwd: string) {
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd, encoding: 'utf8', input: '' }).trim()
  git('init', '-q', '-b', 'main')
  const tree = git('mktree')
  const head = git('-c', 'user.email=t@t', '-c', 'user.name=t', 'commit-tree', tree, '-m', 'base')
  git('update-ref', 'refs/heads/main', head)
  return head
}

function attemptLog(sb: ReturnType<typeof sandbox>) {
  return readFileSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal-log.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
}

function attemptEvents(sb: ReturnType<typeof sandbox>) {
  return readFileSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal-log.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
    .filter(event => event.type === 'heal_attempt')
}

function run(sb: ReturnType<typeof sandbox>, argv: string[], exec: Fn) {
  const out: string[] = []
  const code = mod.main([...argv, '--root', sb.root], {
    exec,
    env: sb.env,
    now: () => '2026-12-04T00:00:00Z',
    stdout: (s: string) => out.push(s),
  })
  const text = out.join('')
  return { code, text, json: text.trim() ? JSON.parse(text.trim().split('\n').pop()!) : null }
}

const failedRun = (id = 900, sha = HEAD) => ({
  databaseId: id,
  headSha: sha,
  status: 'completed',
  conclusion: 'failure',
  createdAt: '2026-12-04T10:00:00Z',
  url: `https://example.invalid/runs/${id}`,
})
const greenRun = {
  databaseId: 800,
  headSha: GREEN_SHA,
  status: 'completed',
  conclusion: 'success',
  createdAt: '2026-12-04T09:00:00Z',
  url: '',
}

const realJobs = {
  jobs: [
    {
      name: 'fast-tests (1)',
      conclusion: 'failure',
      steps: [
        { name: 'Set up job', conclusion: 'success' },
        { name: 'Run fast hermetic unit suites', conclusion: 'failure' },
      ],
    },
  ],
}
const realLog = [
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z Failing test files (unlisted failures):',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z   FAIL tests/widget.test.ts (1 unlisted / 4 cases, 120ms) — exit 1',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z     - [unlisted] widget renders (tests/widget.test.ts:12:3)',
  'fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z       AssertionError: expected 1 to equal 2',
].join('\n')
const transientJobs = {
  jobs: [
    {
      name: 'static',
      conclusion: 'failure',
      steps: [{ name: 'Set up job', conclusion: 'failure' }],
    },
  ],
}
const transientLog =
  'static\tSet up job\t2026-12-04T10:00:01.000Z ##[error]The runner has received a shutdown signal.'

function ghFailure(jobs: unknown, log: string, extra: Responder = () => undefined): Responder {
  return (cmd, args) => {
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--json'))
      return { stdout: JSON.stringify(jobs) }
    if (cmd === 'gh' && args[1] === 'view' && args.includes('--log-failed')) return { stdout: log }
    if (cmd === 'git' && args.includes('log')) return { stdout: `${HEAD}\tfeat: widget tweak\n` }
    return extra(cmd, args)
  }
}

const isMutating = (c: Call) =>
  (c.cmd === 'git' && ['push', 'revert', 'reset'].some(v => c.args.includes(v))) ||
  (c.cmd === 'bash' && c.args[0] === 'scripts/merge-stream.sh') ||
  (c.cmd === 'node' && c.args[0] === 'scripts/kovo-dispatch.mjs') ||
  (c.cmd === 'gh' && c.args[1] === 'rerun')

describe('ci-auto-heal classification', () => {
  it('GREEN: clears a stale main-red.lock whose SHA is an ancestor of the green SHA, silently', () => {
    const sb = sandbox()
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    writeFileSync(
      sb.lockFile,
      `locked_at=x\nbase=main\nsha=${OLD}\nreason=old red\nsource=ci_check\n`,
    )
    writeFileSync(
      sb.stateFile,
      JSON.stringify({ version: 1, consecutive: 1, runs: {}, lastGreen: null }),
    )
    const { exec, calls } = fakeExec(
      [
        {
          ...greenRun,
          status: 'completed',
          conclusion: 'cancelled',
          createdAt: '2026-12-04T11:00:00Z',
        },
        greenRun,
      ],
      (cmd, args) =>
        cmd === 'git' && args.includes('merge-base')
          ? { code: args.includes(OLD) ? 0 : 1 }
          : undefined,
    )
    // --check is inspect-only for locks: it reports the stale lock but never removes it.
    const inspect = run(sb, ['--check', '--json'], exec)
    assert.equal(inspect.json.staleLock, true)
    assert.equal(inspect.json.lockCleared, false)
    assert.equal(existsSync(sb.lockFile), true)
    const res = run(sb, ['--heal'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.text, '', 'green must be silent without --json')
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(
      JSON.parse(readFileSync(sb.stateFile, 'utf8')).consecutive,
      0,
      'green resets the consecutive heal counter',
    )
    assert.equal(calls.some(isMutating), false)

    // A lock for an unrelated (non-ancestor) SHA, or a manual lock without sha=, stays.
    writeFileSync(sb.lockFile, `sha=${'d'.repeat(40)}\nreason=manual\n`)
    assert.equal(run(sb, ['--heal', '--json'], exec).json.lockCleared, false)
    assert.equal(existsSync(sb.lockFile), true)
  })

  it('GREEN never removes a manual --set-red-lock or merge_batch_main_red lock, even on a covered sha', () => {
    const sb = sandbox()
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    const { exec } = fakeExec([greenRun])
    for (const source of ['manual', 'merge_batch_main_red', '']) {
      const text = `locked_at=x\nbase=main\nsha=${GREEN_SHA}\nreason=held\n${source ? `source=${source}\n` : ''}`
      writeFileSync(sb.lockFile, text)
      const res = run(sb, ['--heal', '--json'], exec)
      assert.equal(res.json.status, 'GREEN')
      assert.deepEqual([res.json.staleLock, res.json.lockCleared], [false, false], source)
      assert.equal(readFileSync(sb.lockFile, 'utf8'), text, source)
    }
  })

  it('FAILED superseded by a newer cancelled push that descends from it: no lock, no dossier, no heal', () => {
    const NEWER = 'e'.repeat(40)
    const runs = [
      { ...failedRun(902, NEWER), conclusion: 'cancelled', createdAt: '2026-12-04T11:00:00Z' },
      failedRun(901, HEAD),
    ]
    const descends =
      (code: number): Responder =>
      (cmd, args) =>
        cmd === 'git' && args.includes('merge-base') ? { code } : undefined
    const sb = sandbox()
    const { exec, calls } = fakeExec(runs, ghFailure(realJobs, realLog, descends(0)))
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.json.status, 'NOOP_SUPERSEDED')
    assert.deepEqual(res.json.supersededBy, { runId: '902', headSha: NEWER })
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(
      calls.some(c => c.args[1] === 'view' || isMutating(c)),
      false,
    )
    // An unrelated (non-descendant) cancelled run proves nothing: the failure still locks.
    const other = sandbox()
    const red = fakeExec(runs, ghFailure(realJobs, realLog, descends(1)))
    assert.equal(run(other, ['--check', '--json'], red.exec).json.status, 'FAILED')
    assert.ok(readFileSync(other.lockFile, 'utf8').includes(`sha=${HEAD}`))
  })

  const NEWER = 'e'.repeat(40)
  const pendingRun = (id = 902, sha = NEWER) => ({
    databaseId: id,
    headSha: sha,
    status: 'in_progress',
    conclusion: '',
    createdAt: '2026-12-04T11:00:00Z',
  })
  // origin/main is ahead of the failed head and descends from it (the busy merge-train shape).
  const originAhead: Responder = (cmd, args) => {
    if (cmd === 'git' && args.includes('merge-base')) return { code: 0 }
    if (cmd === 'git' && args.includes('rev-parse')) return { stdout: `${NEWER}\n` }
    return undefined
  }

  it('a newer descendant run in_progress: the completed failure is recorded, never locked or healed', () => {
    const sb = sandbox()
    const cancelled = { ...pendingRun(903), status: 'completed', conclusion: 'cancelled' }
    const runs = [cancelled, pendingRun(), failedRun(901, OLD), greenRun]
    const { exec, calls } = fakeExec(runs, ghFailure(realJobs, realLog, originAhead))
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.json.status, 'NOOP_AWAITING_NEWER_RUN')
    assert.equal(res.json.runId, '901')
    assert.deepEqual(res.json.awaitingNewerRun, { runId: '902', headSha: NEWER })
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(
      calls.some(c => isMutating(c) || c.cmd === 'node'),
      false,
    )
    const state = JSON.parse(readFileSync(sb.stateFile, 'utf8'))
    assert.deepEqual(state.runs['901'].awaitingNewerRun, { runId: '902', headSha: NEWER })
    assert.equal(attemptLog(sb).at(-1).type, 'awaiting_newer_run')
  })

  it('IN_PROGRESS starvation: the awaited run failing too locks behind a newer pending run', () => {
    const sb = sandbox()
    const first = [pendingRun(), failedRun(901, OLD), greenRun]
    run(sb, ['--check', '--json'], fakeExec(first, ghFailure(realJobs, realLog, originAhead)).exec)
    const awaitedRed = { ...failedRun(902, NEWER), createdAt: '2026-12-04T11:00:00Z' }
    const runs = [
      { ...pendingRun(904, 'f'.repeat(40)), createdAt: '2026-12-04T12:00:00Z' },
      awaitedRed,
    ]
    const { exec, calls } = fakeExec(runs, ghFailure(realJobs, realLog, originAhead))
    const res = run(sb, ['--check', '--json'], exec)
    assert.equal(res.code, 1)
    assert.equal(res.json.status, 'FAILED')
    assert.equal(res.json.runId, '902')
    const newerInProgress = { runId: '904', headSha: 'f'.repeat(40), status: 'in_progress' }
    assert.deepEqual(res.json.newerInProgress, newerInProgress)
    assert.deepEqual(res.json.dossier.newerInProgress, newerInProgress)
    const lock = readFileSync(sb.lockFile, 'utf8')
    assert.ok(lock.includes(`sha=${NEWER}`) && lock.includes('run #902'))
    assert.ok(calls.some(c => c.args[1] === 'view' && c.args[2] === '902'))
    assert.equal(calls.some(isMutating), false)
    assert.deepEqual(
      attemptLog(sb).find(e => e.type === 'failed')?.newerInProgress,
      newerInProgress,
    )
    // A queued (not running) newer run is no reason to wait; the heal plan says a newer run is pending.
    const queued = [{ ...pendingRun(), status: 'queued' }, failedRun(901, OLD), greenRun]
    const dry = run(
      sandbox(),
      ['--heal', '--dry-run', '--json'],
      fakeExec(queued, ghFailure(realJobs, realLog, originAhead)).exec,
    )
    assert.equal(dry.json.status, 'HEAL_OPUS')
    assert.equal(dry.json.runId, '901')
    assert.match(
      readFileSync(dry.json.promptFile, 'utf8'),
      /Newer run 902 at `e{40}` is still pending/,
    )
  })

  it('IN_PROGRESS: a pending newest run over a completed green run stays NOOP_IN_PROGRESS', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([
      pendingRun(),
      greenRun,
      { ...failedRun(700, OLD), createdAt: '2026-12-04T08:00:00Z' },
    ])
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0)
    assert.equal(res.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(res.json.runId, '902')
    assert.equal(res.json.newerInProgress, undefined)
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(
      calls.some(c => c.args[1] === 'view' || isMutating(c)),
      false,
    )
    assert.equal(
      mod.classifyRuns([{ ...failedRun(), status: 'queued', conclusion: null }]).state,
      'IN_PROGRESS',
    )
  })

  it('IN_PROGRESS: an all-cancelled tail behind a pending run has no verdict (no lock)', () => {
    const sb = sandbox()
    const cancelled = (id: number) => ({ ...failedRun(id, OLD), conclusion: 'cancelled' })
    const { exec, calls } = fakeExec([pendingRun(), cancelled(901), cancelled(900)])
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.json.status, 'NOOP_IN_PROGRESS')
    assert.equal(res.json.runId, '902')
    assert.equal(existsSync(sb.lockFile), false)
    assert.equal(
      calls.some(c => c.args[1] === 'view' || isMutating(c)),
      false,
    )
  })

  it('IN_PROGRESS CLI: the real script locks main for a failure behind a pending run', () => {
    const sb = sandbox()
    const replies = {
      list: JSON.stringify([pendingRun(), failedRun(901, OLD)]),
      jobs: JSON.stringify(realJobs),
      '--log-failed': realLog,
    }
    const gh = join(sb.dir, 'fake-gh')
    writeFileSync(
      gh,
      [
        `#!${process.execPath}`,
        `const replies = ${JSON.stringify(replies)}`,
        "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
        'process.stdout.write(replies[key])',
      ].join('\n'),
      { mode: 0o755 },
    )
    const args = [
      join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'),
      '--root',
      sb.root,
      '--check',
      '--json',
    ]
    const env = { ...process.env, ...sb.env, KOVO_GH_BIN: gh }
    const result = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 4_000 })
    assert.equal(result.status, 1, result.error?.message ?? result.stderr)
    const out = JSON.parse(result.stdout.trim().split('\n').pop()!)
    assert.equal(out.status, 'FAILED')
    assert.equal(out.runId, '901')
    assert.equal(out.newerInProgress.runId, '902')
    const lock = parseRedLock(readFileSync(sb.lockFile, 'utf8'))
    assert.equal(lock.sha, OLD)
    // merge-train-red-revert bisects a ci_auto_heal lock only from the failing test files it names.
    assert.equal(lock.source, 'ci_auto_heal')
    assert.deepEqual(lock.failedTests, ['tests/widget.test.ts'])
  })

  it('FAILED (--check): exits 1, records state + lock, extracts structured tuples only', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun(), greenRun], ghFailure(realJobs, realLog))
    const res = run(sb, ['--check', '--json'], exec)
    assert.equal(res.code, 1)
    assert.equal(res.json.status, 'FAILED')
    const [job] = res.json.dossier.failedJobs
    assert.deepEqual(job.failedSteps, ['Run fast hermetic unit suites'])
    assert.deepEqual(job.failingTests, ['tests/widget.test.ts :: widget renders'])
    assert.equal(res.json.dossier.transient, false)
    assert.deepEqual(res.json.dossier.suspectCommits, [
      { sha: HEAD, subject: 'feat: widget tweak' },
    ])
    assert.ok(
      calls.some(c => c.cmd === 'git' && c.args.includes(`${GREEN_SHA}..${HEAD}`)),
      'suspects span last green..failed head',
    )
    assert.ok(readFileSync(sb.lockFile, 'utf8').includes(`sha=${HEAD}`))
    assert.ok(JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['900'])
    assert.equal(calls.some(isMutating), false)
  })
})

describe('ci-auto-heal healing ladder', () => {
  it('RERUN_TRANSIENT: reruns failed jobs at most once per runId, then escalates', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec([failedRun()], ghFailure(transientJobs, transientLog))
    const first = run(sb, ['--heal', '--json'], exec)
    assert.equal(first.code, 0)
    assert.equal(first.json.status, 'RERUN_TRANSIENT')
    assert.equal(first.json.reason, 'runner_lost')
    const second = run(sb, ['--heal', '--json'], exec)
    assert.equal(second.code, 2)
    assert.equal(second.json.status, 'COORDINATOR_ESCALATE')
    assert.equal(calls.filter(c => c.cmd === 'gh' && c.args[1] === 'rerun').length, 1)
    assert.deepEqual(calls.find(c => c.args[1] === 'rerun')!.args, [
      'run',
      'rerun',
      '900',
      '--repo',
      'kovo-sh/kovo',
      '--failed',
    ])
    assert.equal(
      calls.some(c => c.cmd === 'node'),
      false,
      'transient flakes never dispatch an LLM',
    )
  })

  it('HEAL_OPUS dry-run: attempt 1 plan, attempt 2 plan with kernel-review detection', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) => {
        if (cmd === 'git' && args.includes('rev-parse')) return { code: 0 }
        if (cmd === 'git' && args.includes('diff')) return { stdout: `docs/x.md\n${KERNEL_FILE}\n` }
        return undefined
      }),
    )
    const a1 = run(sb, ['--heal', '--dry-run', '--json'], exec)
    assert.equal(a1.code, 0)
    assert.equal(a1.json.status, 'HEAL_OPUS')
    assert.equal(a1.json.attempt, 1)
    assert.deepEqual(a1.json.plan.dispatch, [
      'node',
      'scripts/kovo-dispatch.mjs',
      '--stream',
      'ci-heal-900',
      '--prompt-file',
      a1.json.promptFile,
      '--model',
      'opus',
      '--mode',
      'implement',
      '--pool',
      'auto',
      '--allow-kernel',
      '--hold',
      '--merge-priority',
      'critical',
    ])
    assert.deepEqual(a1.json.plan.merge, [
      'bash',
      'scripts/merge-stream.sh',
      'agents/ci-heal-900',
      '--base',
      'main',
      '--clear-red-lock-if',
      'none',
      '--remote-gate',
      'auto',
      '--json',
    ])
    assert.equal(a1.json.plan.kernelReview, true)
    assert.deepEqual(a1.json.plan.kernelFiles, [KERNEL_FILE])
    assert.ok(a1.json.promptFile.endsWith('ci-heal-900-attempt1.prompt.md'))
    const prompt = readFileSync(a1.json.promptFile, 'utf8')
    assert.deepEqual(lintWorkerBrief(prompt).findings, [])
    assert.ok(prompt.includes('NEVER skip, delete'))
    assert.ok(prompt.includes('NEVER raise a ratchet baseline'))
    assert.ok(prompt.includes('agents/ci-heal-900'))
    assert.ok(prompt.includes('tests/widget.test.ts :: widget renders'))
    assert.equal(existsSync(sb.stateFile), false, 'dry-run never writes state')
    assert.equal(existsSync(sb.lockFile), false, 'dry-run never writes the lock')

    mkdirSync(dirname(sb.stateFile), { recursive: true })
    writeFileSync(
      sb.stateFile,
      JSON.stringify({ version: 1, consecutive: 1, runs: {}, lastGreen: null }),
    )
    const a2 = run(sb, ['--heal', '--dry-run', '--json'], exec)
    assert.equal(a2.json.attempt, 2)
    assert.ok(a2.json.promptFile.endsWith('ci-heal-900-attempt2.prompt.md'))
    assert.equal(calls.some(isMutating), false)
  })

  it('HEAL_OPUS live: kernel-touching fix gets a fresh Opus R3-05 review, then merge + push', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) =>
        cmd === 'git' && args.includes('diff') ? { stdout: `${KERNEL_FILE}\n` } : undefined,
      ),
    )
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 0, res.text)
    assert.equal(res.json.status, 'HEALED')
    assert.equal(res.json.kernelReviewed, true)
    const steps = calls.filter(isMutating).map(c => `${c.cmd} ${c.args.slice(0, 5).join(' ')}`)
    assert.deepEqual(
      steps.map(s => s.split(' ').slice(0, 2).join(' ')),
      [
        'node scripts/kovo-dispatch.mjs',
        'node scripts/kovo-dispatch.mjs',
        'bash scripts/merge-stream.sh',
        'git -C',
      ],
    )
    // Both the heal and its R3-05 review dispatch opt into the kovo-dispatch kernel-manifest guard; without it
    // job-done fails KERNEL_MANIFEST_VIOLATION and this kernel-review path is unreachable.
    const dispatches = calls.filter(
      c => c.cmd === 'node' && c.args[0] === 'scripts/kovo-dispatch.mjs',
    )
    assert.equal(dispatches.length, 2)
    for (const d of dispatches) assert.ok(d.args.includes('--allow-kernel'), d.args.join(' '))
    // ci-auto-heal lands kernel branches itself (R3-05 -> merge-stream): never the dispatcher's auto-merge default.
    for (const d of dispatches) assert.ok(d.args.includes('--hold'), d.args.join(' '))
    for (const d of dispatches) {
      const at = d.args.indexOf('--merge-priority')
      assert.equal(d.args[at + 1], 'critical', `heal dispatches fix main: ${d.args.join(' ')}`)
    }
    // The auto-neutralized heal brief lints clean: no automated --allow-raw-security-terms override on either dispatch.
    for (const d of dispatches) assert.equal(d.args.includes('--allow-raw-security-terms'), false)
    assert.ok(
      dispatches[1].args.includes(
        join(sb.env.KOVO_CI_HEAL_PROMPT_DIR, 'ci-heal-900-attempt1-kernel-review.prompt.md'),
      ),
    )
    const review = readFileSync(
      join(sb.env.KOVO_CI_HEAL_PROMPT_DIR, 'ci-heal-900-attempt1-kernel-review.prompt.md'),
      'utf8',
    )
    assert.ok(review.includes('Reviewed-by: claude-opus-5-5 <bypass-case-id>'))
    assert.ok(review.includes('"side": "fp"'))
    assert.ok(calls.some(c => c.cmd === 'git' && c.args.join(' ').endsWith('push origin main')))
    const state = JSON.parse(readFileSync(sb.stateFile, 'utf8'))
    assert.equal(state.consecutive, 1)
    assert.equal(state.runs['900'].attempts[0].outcome, 'merged')
    assert.equal(
      existsSync(join(sb.env.KOVO_CI_HEAL_STATE_DIR, 'ci-heal.pid')),
      false,
      'pid lock released',
    )
    assert.ok(attemptEvents(sb).some(e => e.outcome === 'merged'))

    // The merged heal awaits CI on the new origin HEAD: no second dispatch for the same failed run.
    const awaiting = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) =>
        cmd === 'git' && args.includes('rev-parse') ? { stdout: `${'e'.repeat(40)}\n` } : undefined,
      ),
    )
    const again = run(sb, ['--heal', '--json'], awaiting.exec)
    assert.equal(again.json.status, 'NOOP_AWAITING_CI')
    assert.equal(awaiting.calls.some(isMutating), false)
  })

  it('HEALED keeps a lock rewritten while the heal ran (only the observed lock is cleared)', () => {
    const sb = sandbox()
    const manual = `locked_at=y\nbase=main\nsha=${HEAD}\nreason=operator hold\nsource=manual\n`
    const { exec } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) => {
        if (cmd === 'bash' && args[0] === 'scripts/merge-stream.sh')
          writeFileSync(sb.lockFile, manual)
        return undefined
      }),
    )
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.json.status, 'HEALED')
    assert.equal(readFileSync(sb.lockFile, 'utf8'), manual)
    const state = JSON.parse(readFileSync(sb.stateFile, 'utf8'))
    assert.equal(state.runs['900'].attempts[0].lockCleared, false)
  })

  it('HEALED clears only its own CI lock: merge-batch and other-run locks stay', () => {
    const stamp = (run: number, source: string) =>
      `locked_at=y\nbase=main\nsha=${HEAD}\nreason=CI verify.yml run #${run} concluded failure on main\nsource=${source}\n`
    // A manual freeze never reaches HEALED: ci-auto-heal-operator-freeze-lock.test.ts pins HEAL_BLOCKED_OPERATOR_LOCK.
    const cases: [string, string | null, boolean][] = [
      ['merge-batch main-red', stamp(900, 'merge_batch_main_red'), false],
      ['ci lock of another run', stamp(899, 'ci_check'), false],
      ['ci_check lock of this run', stamp(900, 'ci_check'), true],
      ['own ci_auto_heal lock', null, true],
    ]
    for (const [label, pre, cleared] of cases) {
      const sb = sandbox()
      mkdirSync(dirname(sb.lockFile), { recursive: true })
      if (pre) writeFileSync(sb.lockFile, pre)
      const res = run(
        sb,
        ['--heal', '--json'],
        fakeExec([failedRun()], ghFailure(realJobs, realLog)).exec,
      )
      assert.equal(res.json.status, 'HEALED', label)
      assert.equal(existsSync(sb.lockFile), !cleared, label)
      if (pre && !cleared) assert.equal(readFileSync(sb.lockFile, 'utf8'), pre, label)
      const state = JSON.parse(readFileSync(sb.stateFile, 'utf8'))
      assert.equal(state.runs['900'].attempts[0].lockCleared, cleared, label)
    }
  })

  it('COORDINATOR_ESCALATE: exits 2 once 2 attempts and the owned fix failed, keeps the lock, never touches main', () => {
    const sb = sandbox()
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    const lockText = `sha=${HEAD}\nreason=red\nsource=ci_check\n`
    writeFileSync(sb.lockFile, lockText)
    const { exec, calls } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) =>
        cmd === 'node' && args[0] === 'scripts/kovo-dispatch.mjs' ? { code: 1 } : undefined,
      ),
    )
    const res = run(sb, ['--heal'], exec)
    assert.equal(res.code, 2)
    assert.equal(res.json.status, 'COORDINATOR_ESCALATE', 'escalation always emits JSON')
    assert.equal(res.json.runId, '900')
    assert.equal(res.json.headSha, HEAD)
    assert.equal(res.json.attempts, 2)
    assert.deepEqual(res.json.failedJobs, ['fast-tests (1)'])
    assert.deepEqual(res.json.failingTests, ['tests/widget.test.ts :: widget renders'])
    assert.match(
      res.json.reason,
      /^max_attempts_exhausted\(2\);owned_fix=ci-heal-900-owned:failed:/,
    )
    const dispatches = calls.filter(c => c.cmd === 'node').map(c => c.args)
    assert.deepEqual(
      dispatches.map(a => [a[a.indexOf('--stream') + 1], a[a.indexOf('--merge-priority') + 1]]),
      [
        ['ci-heal-900', 'critical'],
        ['ci-heal-900', 'critical'],
        ['ci-heal-900-owned', 'critical'],
      ],
      'two attempts, then exactly ONE owned fix job on the same dispatch path',
    )
    const brief = readFileSync(dispatches[2]![dispatches[2]!.indexOf('--prompt-file') + 1]!, 'utf8')
    assert.ok(brief.includes('owned fix after 2 failed heal attempts'), brief)
    assert.ok(brief.includes('fast-tests (1)') && brief.includes('tests/widget.test.ts'), brief)
    assert.ok(
      brief.includes('Error snippet (bounded, redacted)'),
      'the GitHub log excerpt travels in the brief',
    )
    assert.equal(
      JSON.parse(readFileSync(sb.stateFile, 'utf8')).runs['900'].ownedFix.status,
      'failed',
    )
    assert.equal(
      calls.some(
        c =>
          c.cmd === 'bash' ||
          (c.cmd === 'git' &&
            ['push', 'revert', 'reset', 'checkout'].some(v => c.args.includes(v))),
      ),
      false,
    )
    assert.equal(readFileSync(sb.lockFile, 'utf8'), lockText)

    // Subsequent ticks keep escalating without new dispatches (one owned fix per run).
    const again = run(sb, ['--heal'], exec)
    assert.equal(again.code, 2)
    assert.equal(again.json.repeat, true)
    assert.equal(calls.filter(c => c.cmd === 'node').length, 3)
  })

  it('logs a bounded, redacted stderr tail for dispatcher exit 2', () => {
    const sb = sandbox()
    const diagnostic = 'BRIEF_LINT_FAIL stream=ci-heal-900'
    const stderr = `discard this prefix\n${'x'.repeat(32 * 1024)}\n\x1b[31m${diagnostic}\x1b[0m ghp_${'x'.repeat(36)}\n`
    const { exec } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, cmd => (cmd === 'node' ? { code: 2, stderr } : undefined)),
    )
    assert.equal(run(sb, ['--heal', '--max-attempts', '1'], exec).code, 2)
    const [attempt] = attemptEvents(sb)
    assert.equal(attempt.outcome, 'dispatch_failed')
    assert.equal(attempt.exit, 2)
    assert.ok(attempt.reason.endsWith(`${diagnostic} [redacted]`))
    assert.doesNotMatch(attempt.reason, /discard this prefix|\x1b|ghp_/)
  })

  it('CLI neutralizes quoted CI wording, passes dispatcher lint without the override, records a later usage error', () => {
    const sb = sandbox()
    const head = initEmptyRepo(sb.root)
    symlinkSync(
      join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'),
      join(sb.root, 'scripts/kovo-dispatch.mjs'),
    )
    const failingTest = 'not ok 1 - "rejects exploit fixture"'
    const replies = {
      list: JSON.stringify([failedRun(900, head)]),
      jobs: JSON.stringify(realJobs),
      '--log-failed': `fast-tests (1)\tRun fast hermetic unit suites\t2026-12-04T10:01:00.000Z ${failingTest}`,
    }
    const gh = join(sb.dir, 'fake-gh')
    writeFileSync(
      gh,
      [
        `#!${process.execPath}`,
        `const replies = ${JSON.stringify(replies)}`,
        "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
        'process.stdout.write(replies[key])',
      ].join('\n'),
      { mode: 0o755 },
    )
    const script = join(REPO_ROOT, 'scripts/ci-auto-heal.mjs')
    const args = [script, '--root', sb.root, '--heal', '--json', '--max-attempts', '1']
    // The real dispatcher fails pool validation before launching any worker.
    const env = { ...process.env, ...sb.env, KOVO_GH_BIN: gh, KOVO_COMPUTE_POOL: '[]' }
    const result = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 4_000 })
    assert.equal(result.status, 2, result.error?.message ?? result.stderr)
    const prompt = readFileSync(
      join(sb.env.KOVO_CI_HEAL_PROMPT_DIR, 'ci-heal-900-attempt1.prompt.md'),
      'utf8',
    )
    assert.ok(
      prompt.includes('\nnot ok 1 - "rejects variant_arm fixture"\n'),
      'quoted CI wording is neutralized',
    )
    assert.deepEqual(lintWorkerBrief(prompt).findings, [])
    const [attempt] = attemptEvents(sb)
    assert.equal(attempt.outcome, 'dispatch_failed')
    assert.equal(attempt.exit, 2)
    assert.match(attempt.reason, /KOVO_COMPUTE_POOL: the compute pool is empty/)
  })

  it('COORDINATOR_ESCALATE: a verdict-flip merge rejection escalates immediately', () => {
    const sb = sandbox()
    const { exec, calls } = fakeExec(
      [failedRun()],
      ghFailure(realJobs, realLog, (cmd, args) =>
        cmd === 'bash'
          ? {
              code: 1,
              stdout: JSON.stringify({
                ok: false,
                status: 'FAIL',
                reason: 'check-verdict-flip: missing Verdict-flip trailer',
              }),
            }
          : undefined,
      ),
    )
    const res = run(sb, ['--heal', '--json'], exec)
    assert.equal(res.code, 2)
    assert.equal(res.json.reason, 'merge_rejected_verdict_flip')
    assert.equal(calls.filter(c => c.cmd === 'node').length, 1)
    assert.equal(
      calls.some(c => c.cmd === 'git' && c.args.includes('push')),
      false,
    )
  })
})

describe('ci-auto-heal dossier bounds', () => {
  it('error snippets stay <= 40 lines total, lines are clipped, secrets redacted', () => {
    const jobs = {
      jobs: ['a', 'b'].map(name => ({
        name,
        conclusion: 'failure',
        steps: [{ name: 'tests', conclusion: 'failure' }],
      })),
    }
    const token = `ghp_${'Z'.repeat(36)}`
    const lines: string[] = []
    for (const job of ['a', 'b']) {
      for (let i = 0; i < 400; i += 1)
        lines.push(
          `${job}\ttests\t2026-12-04T10:00:00.000Z Error: boom ${i} ${token} ${'x'.repeat(i === 0 ? 900 : 0)}`,
        )
      lines.push(`${job}\ttests\t2026-12-04T10:00:00.000Z not ok 7 - ${job} case fails # time=3ms`)
    }
    const d = mod.buildDossier({ run: failedRun(), jobsJson: jobs, logText: lines.join('\n') })
    const total = d.failedJobs.reduce(
      (n: number, j: { errorSnippet: string[] }) => n + j.errorSnippet.length,
      0,
    )
    assert.ok(total <= 40, `snippet lines ${total}`)
    for (const j of d.failedJobs)
      for (const l of j.errorSnippet) {
        assert.ok(l.length <= 300)
        assert.equal(l.includes(token), false)
      }
    assert.deepEqual(d.failingTests, ['a case fails', 'b case fails'])
    assert.equal(d.transient, false)
  })

  it('registry 5xx in a setup step reruns as infra_setup_flake; aggregator step is derived', () => {
    const agg = 'Require every verification job and matrix shard to succeed'
    const aggJob = {
      name: 'verify',
      conclusion: 'failure',
      steps: [{ name: agg, conclusion: 'failure' }],
    }
    const smoke = {
      name: 'docker-smoke',
      conclusion: 'failure',
      steps: [{ name: 'Set up Docker Buildx', conclusion: 'failure' }],
    }
    const regLog =
      'docker-smoke\tSet up Docker Buildx\t2026-12-04T10:00:01.000Z Error response from daemon: Head ' +
      '"https://registry-1.docker.io/v2/moby/buildkit/manifests/buildx-stable-1": ' +
      'received unexpected HTTP status: 500 Internal Server Error'
    const aggLog = `verify\t${agg}\t2026-12-04T10:02:00.000Z ##[error]Process completed with exit code 1.`
    const d = mod.buildDossier({
      run: failedRun(),
      jobsJson: { jobs: [smoke, aggJob] },
      logText: `${regLog}\n${aggLog}`,
    })
    assert.equal(d.transientReason, 'infra_setup_flake')
    const withTest = mod.buildDossier({
      run: failedRun(),
      jobsJson: { jobs: [smoke, aggJob, ...realJobs.jobs] },
      logText: `${regLog}\n${aggLog}\n${realLog}`,
    })
    assert.equal(withTest.transient, false)
    const aggOnly = mod.buildDossier({
      run: failedRun(),
      jobsJson: { jobs: [aggJob] },
      logText: `${aggLog}\nverify\t${agg}\t2026-12-04T10:02:00.000Z 500 Internal Server Error`,
    })
    assert.equal(aggOnly.transient, false)
  })

  it('CLI usage errors exit 64 (distinct from the escalation exit 2)', () => {
    assert.equal(mod.main(['--max-attempts', '0'], { stdout: () => {}, stderr: () => {} }), 64)
    assert.equal(mod.parseArgs(['--heal', '--max-attempts=2']).mode, 'heal')
  })
})

describe('merge-stream.sh stale-SHA CI guard', () => {
  function mergeStreamCiCheck(runsFor: (head: string) => unknown[]) {
    const dir = mkdtempSync(join(tmpdir(), 'ci-heal-ms-'))
    tmpRoots.push(dir)
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    const head = initEmptyRepo(repo)
    const gh = join(dir, 'fake-gh')
    writeFileSync(gh, `#!/usr/bin/env bash\nprintf '%s\\n' '${JSON.stringify(runsFor(head))}'\n`)
    chmodSync(gh, 0o755)
    const stateDir = join(dir, 'state')
    const res = spawnSync(
      'bash',
      [
        join(REPO_ROOT, 'scripts', 'merge-stream.sh'),
        'main',
        '--base',
        'main',
        '--gate-cmd',
        'true',
        '--dry-run',
        '--json',
      ],
      {
        cwd: repo,
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_GATE_STATE_DIR: stateDir,
          KOVO_CI_HEAL_STATE_DIR: stateDir,
          KOVO_GH_BIN: gh,
        },
      },
    )
    return {
      locked: existsSync(join(stateDir, 'main-red.lock')),
      status: JSON.parse(res.stdout.trim().split('\n').pop()!).status as string,
    }
  }

  it('does not re-lock main on an older failure when a newer run (or a run for HEAD) is in flight', () => {
    // gh lists the older failed run first: the newest non-cancelled run (by createdAt) wins.
    const listedFirst = mergeStreamCiCheck(head => [
      {
        databaseId: 1,
        headSha: OLD,
        status: 'completed',
        conclusion: 'failure',
        createdAt: '2026-12-04T10:00:00Z',
      },
      {
        databaseId: 2,
        headSha: head,
        status: 'in_progress',
        conclusion: '',
        createdAt: '2026-12-04T11:00:00Z',
      },
    ])
    assert.equal(listedFirst.locked, false)
    assert.notEqual(listedFirst.status, 'BLOCKED_RED_MAIN')
    // A later-created failed rerun of an OLD sha never outranks the queued run for the current HEAD.
    const headRun = mergeStreamCiCheck(head => [
      {
        databaseId: 1,
        headSha: OLD,
        status: 'completed',
        conclusion: 'failure',
        createdAt: '2026-12-04T12:00:00Z',
      },
      {
        databaseId: 2,
        headSha: head,
        status: 'queued',
        conclusion: '',
        createdAt: '2026-12-04T11:00:00Z',
      },
    ])
    assert.equal(headRun.locked, false)
  })

  it('still locks when the newest non-cancelled run failed (a newer cancelled run proves nothing)', () => {
    const red = mergeStreamCiCheck(() => [
      {
        databaseId: 3,
        headSha: HEAD,
        status: 'completed',
        conclusion: 'cancelled',
        createdAt: '2026-12-04T12:00:00Z',
      },
      {
        databaseId: 1,
        headSha: OLD,
        status: 'completed',
        conclusion: 'failure',
        createdAt: '2026-12-04T10:00:00Z',
      },
    ])
    assert.equal(red.locked, true)
    assert.equal(red.status, 'BLOCKED_RED_MAIN')
  })
})

// Relocated from the retired tests/wave-post-review.test.ts (verdict-flip classifier regression pins).
describe('ci-auto-heal verdict-flip classifier', () => {
  const PASS_LINE = 'ok 22ms in-proc verdict-flip & gate-repair guard'
  const FAIL_LINES = [
    'FAILED: verdict-flip & gate-repair guard',
    'check-verdict-flip [HEAD~1..HEAD]: FAIL (1 violation(s) across 1 commit(s)):',
    'check-verdict-flip: missing Verdict-flip trailer',
  ]

  it('never matches a passing in-proc step; matches real verdict-flip failures', () => {
    assert.equal(mod.VERDICT_FLIP_RE.test(PASS_LINE), false)
    assert.equal(
      mod.VERDICT_FLIP_RE.test('check-verdict-flip [x]: PASS (3 commit(s) scanned, failures=0)'),
      false,
    )
    for (const line of FAIL_LINES) assert.equal(mod.VERDICT_FLIP_RE.test(line), true, line)
  })

  function healOnce(mergeLog: string) {
    const dir = mkdtempSync(join(tmpdir(), 'ci-heal-vf-'))
    tmpRoots.push(dir)
    const root = join(dir, 'repo')
    mkdirSync(join(root, 'scripts'), { recursive: true })
    writeFileSync(
      join(root, 'scripts', 'kernel-manifest.json'),
      JSON.stringify({ version: 1, files: [], entries: [] }),
    )
    const log = join(dir, 'merge.log')
    writeFileSync(log, mergeLog)
    const sha = 'c'.repeat(40)
    const run = {
      databaseId: 900,
      headSha: sha,
      status: 'completed',
      conclusion: 'failure',
      createdAt: '2026-12-04T10:00:00Z',
      url: '',
    }
    const jobs = {
      jobs: [
        {
          name: 'fast-tests (1)',
          conclusion: 'failure',
          steps: [{ name: 'Run fast hermetic unit suites', conclusion: 'failure' }],
        },
      ],
    }
    const exec = (cmd: string, args: string[]) => {
      const reply = (stdout = '', code = 0) => ({ code, stdout, stderr: '' })
      if (cmd === 'gh' && args[1] === 'list') return reply(JSON.stringify([run]))
      if (cmd === 'gh' && args.includes('--json')) return reply(JSON.stringify(jobs))
      if (cmd === 'gh' && args.includes('--log-failed'))
        return reply(
          'fast-tests (1)\tRun\t2026-12-04T10:01:00.000Z   FAIL tests/widget.test.ts — exit 1',
        )
      if (cmd === 'bash')
        return reply(
          JSON.stringify({ ok: false, status: 'FAIL', reason: 'worker-gate failed', log }),
          1,
        )
      return reply()
    }
    const out: string[] = []
    const env = {
      KOVO_CI_HEAL_STATE_DIR: join(dir, 'state'),
      KOVO_GATE_STATE_DIR: join(dir, 'state'),
      KOVO_CI_HEAL_PROMPT_DIR: join(dir, 'prompts'),
      KOVO_GH_BIN: 'gh',
    }
    const code = mod.main(['--heal', '--json', '--root', root], {
      exec,
      env,
      now: () => '2026-12-04T00:00:00Z',
      stdout: (s: string) => out.push(s),
    })
    return { code, json: JSON.parse(out.join('').trim().split('\n').pop()!) }
  }

  it('a downstream flake after a passing verdict-flip step is NOT merge_rejected_verdict_flip', () => {
    const res = healOnce(
      `ok 4ms in-proc fix-provenance guard\n${PASS_LINE}\nFAILED: fast behavioral suites / quarantine / orphan check\n`,
    )
    assert.equal(res.json.status, 'COORDINATOR_ESCALATE')
    assert.notEqual(res.json.reason, 'merge_rejected_verdict_flip')
    assert.match(res.json.reason, /^max_attempts_exhausted/)
  })

  it('an actual verdict-flip guard failure in the merge log still escalates immediately', () => {
    const res = healOnce(
      `${PASS_LINE.replace('verdict-flip', 'contract')}\nFAILED: verdict-flip & gate-repair guard\n`,
    )
    assert.equal(res.json.reason, 'merge_rejected_verdict_flip')
  })
})

describe('ci-auto-heal subprocess verdicts', () => {
  const faults = [
    () => mod.defaultExec('/bin/sh', ['-c', 'exit 75']),
    () => mod.defaultExec('/bin/sleep', ['30'], { timeout: 250 }),
    () => mod.defaultExec('/missing-ci-heal-test-command', []),
    () => mod.defaultExec('/bin/sh', ['-c', 'kill -TERM $$']),
  ]

  it('local re-verification reports process faults as inconclusive and real failures as local red', () => {
    const sb = sandbox()
    const file = 'tests/slow.test.ts'
    mkdirSync(join(sb.root, 'tests'), { recursive: true })
    writeFileSync(join(sb.root, file), '')
    const [exit75, budgetKill, missing, signaled] = faults
    for (const [runTest, expected] of [
      ...[exit75, missing, signaled].map(fault => [fault, 'inconclusive'] as const),
      // Hitting the local file budget reproduces the GHA timeout: a conclusive local failure, never a deferral.
      [budgetKill, 'local_fail'] as const,
      [() => mod.defaultExec('/bin/sh', ['-c', 'exit 1']), 'local_fail'] as const,
      // Exit 0 without a node:test summary, or with zero passing cases, ran nothing: no verdict, never green.
      [() => mod.defaultExec('/bin/sh', ['-c', 'exit 0']), 'inconclusive'] as const,
      [() => mod.defaultExec('/bin/sh', ['-c', 'echo "ℹ pass 0"']), 'inconclusive'] as const,
      [() => mod.defaultExec('/bin/sh', ['-c', 'echo "ℹ pass 2"']), 'local_green'] as const,
    ]) {
      const { exec } = fakeExec([])
      const result = mod.verifyTimedOutFilesLocally({
        exec: (cmd: string, args: string[]) =>
          cmd === 'bash' && args.includes('npx') ? runTest() : exec(cmd, args),
        root: sb.root,
        headSha: HEAD,
        files: [file],
        placement: { kind: 'local' },
      })
      assert.equal(result.verdict, expected)
    }
  })

  // The same unknown-never-green guard on the CI_ONLY branch: every verdict path but a positive, counted pass in the
  // failing CI job's attested toolchain is never `ci_only` (so main-red.lock is written).
  it('CI_ONLY re-verification: faults, no-verdict, zero-test and unattested / mismatched environments are never ci_only', () => {
    const sb = sandbox()
    const file = 'tests/widget.test.ts'
    mkdirSync(join(sb.root, 'tests'), { recursive: true })
    writeFileSync(join(sb.root, file), '')
    const job = 'fast-tests (1)'
    const step = 'Run fast hermetic unit suites (shard 1/4, quarantine & orphan enforced)'
    const jobsJson = {
      jobs: [{ name: job, conclusion: 'failure', steps: [{ name: step, conclusion: 'failure' }] }],
    }
    const ci = { node: 'v26.14.0', ts: '5.9.3' }
    const attestLine = `Fast-test toolchain: node=${ci.node} ts=${ci.ts}`
    const logText = (attest: boolean) =>
      [
        ...(attest ? [attestLine] : []),
        'Fast-test summary (1.0s): 0/1 files passed, 1 failed (0/1 cases passed)',
        `  FAIL ${file} (1 unlisted / 1 cases, 9ms) — 1 failing case`,
      ]
        .map(msg => `${job}\t${step}\t2026-12-13T00:00:00.0000000Z ${msg}`)
        .join('\n')
    const report = (toolchain: object | null, tests = 1, pass = tests) =>
      JSON.stringify({
        ok: true,
        ...(toolchain ? { toolchain: { kind: 'attested', toolchain } } : {}),
        files: [{ file, tests, pass, ok: true }],
        failedFiles: [],
      })
    const sh =
      (out: string, code = 0) =>
      () =>
        mod.defaultExec('/bin/sh', ['-c', `printf '%s' '${out}'; exit ${code}`])
    const [exit75, budgetKill, missing, signaled] = faults
    for (const [name, rerun, expected, attest = true] of [
      ['infra exit 75', exit75, 'inconclusive'],
      ['wall-clock kill', budgetKill, 'inconclusive'],
      ['spawn error', missing, 'inconclusive'],
      ['signal', signaled, 'inconclusive'],
      ['no report (no verdict)', sh(''), 'inconclusive'],
      ['zero tests', sh(report(ci, 0, 0)), 'inconclusive'],
      ['zero passing cases', sh(report(ci, 2, 0)), 'inconclusive'],
      ['re-run never attested its toolchain', sh(report(null)), 'unverifiable'],
      ['node differs from CI', sh(report({ ...ci, node: 'v24.23.0' })), 'unverifiable'],
      ['typescript differs from CI', sh(report({ ...ci, ts: '5.8.0' })), 'unverifiable'],
      ['CI job never attested its toolchain', sh(report(ci)), 'unverifiable', false],
      ['counted pass in the CI environment', sh(report(ci)), 'ci_only'],
    ] as const) {
      const { exec } = fakeExec([])
      const result = verifyCiOnlyFailure({
        exec: (cmd: string, args: string[]) => (cmd === 'bash' ? rerun() : exec(cmd, args)),
        root: sb.root,
        headSha: HEAD,
        jobsJson,
        logText: logText(attest),
        maxFiles: 5,
        placement: { kind: 'local' },
      })
      assert.equal(result.verdict, expected, `${name}: ${JSON.stringify(result)}`)
    }
  })

  it('CLI: an inconclusive local verification is no evidence; a reproduced timeout still locks main', () => {
    const sb = sandbox()
    const head = initEmptyRepo(sb.root)
    mkdirSync(join(sb.root, 'tests'))
    writeFileSync(join(sb.root, 'tests/widget.test.ts'), '')
    const replies = {
      list: JSON.stringify([{ ...failedRun(900, head), attempt: 2 }]),
      jobs: JSON.stringify(realJobs),
      '--log-failed':
        'FAIL tests/widget.test.ts (1 unlisted / 0 cases) — <timeout> — TIMEOUT (>110s)',
    }
    const gh = join(sb.dir, 'fake-gh')
    writeFileSync(
      gh,
      [
        `#!${process.execPath}`,
        `const replies = ${JSON.stringify(replies)}`,
        "const key = process.argv[3] === 'list' ? 'list' : process.argv.at(-1)",
        'process.stdout.write(replies[key])',
      ].join('\n'),
      { mode: 0o755 },
    )
    const bin = join(sb.dir, 'bin')
    mkdirSync(bin)
    const npx = join(bin, 'npx')
    const cli = (testCode: number, out = '') => {
      writeFileSync(npx, `#!/bin/sh\nprintf '${out}'\nexit ${testCode}\n`, { mode: 0o755 })
      const r = spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'), '--root', sb.root, '--check', '--json'],
        {
          env: { ...process.env, ...sb.env, KOVO_GH_BIN: gh, PATH: `${bin}:${process.env.PATH}` },
          encoding: 'utf8',
          timeout: 4_000,
        },
      )
      return { code: r.status, status: JSON.parse(r.stdout).status }
    }
    // A local fault or a zero-test exit 0 never defers every tick with exit 0 (main red, unlocked): attempt 2 locks.
    for (const [code, out] of [
      [75, ''],
      [0, 'ℹ pass 0\\n'],
    ] as const) {
      rmSync(sb.lockFile, { force: true })
      rmSync(sb.stateFile, { force: true })
      assert.deepEqual(cli(code, out), { code: 1, status: 'FAILED' })
      assert.equal(existsSync(sb.lockFile), true)
    }
    rmSync(sb.lockFile, { force: true })
    rmSync(sb.stateFile, { force: true })
    assert.deepEqual(cli(0, 'ℹ tests 1\\nℹ pass 1\\n'), {
      code: 0,
      status: 'LOCAL_GREEN_CI_TIMEOUT',
    })
    assert.equal(existsSync(sb.lockFile), false)
    rmSync(sb.stateFile, { force: true }) // the conclusive green above is cached per run attempt
    assert.deepEqual(cli(1), { code: 1, status: 'FAILED' })
    assert.equal(existsSync(sb.lockFile), true)
  })

  it('kernel review defers and refunds a heal attempt on process faults', () => {
    for (const [runReview, expected] of [
      ...faults.map(fault => [fault, 'kernel_review_deferred'] as const),
      [() => mod.defaultExec('/bin/sh', ['-c', 'exit 1']), 'kernel_review_failed'] as const,
    ]) {
      const sb = sandbox()
      const { exec } = fakeExec(
        [failedRun()],
        ghFailure(realJobs, realLog, (cmd, args) =>
          cmd === 'git' && args.includes('diff') ? { stdout: `${KERNEL_FILE}\n` } : undefined,
        ),
      )
      const result = run(
        sb,
        ['--heal', '--max-attempts', '1', '--json'],
        (cmd: string, args: string[]) =>
          cmd === 'node' && args.some(arg => arg.endsWith('-kernel-review.prompt.md'))
            ? runReview()
            : exec(cmd, args),
      )
      assert.equal(
        result.json.status,
        expected === 'kernel_review_failed' ? 'COORDINATOR_ESCALATE' : 'HEAL_DEFERRED',
      )
      assert.equal(attemptEvents(sb)[0].outcome, expected)
      assert.equal(
        JSON.parse(readFileSync(sb.stateFile, 'utf8')).consecutive,
        expected === 'kernel_review_failed' ? 1 : 0,
      )
    }
  })
})

describe('ci-auto-heal local re-verify + lock safety (real processes)', () => {
  it('a checkout whose tracked tree differs from the run head is unverifiable (never re-run)', () => {
    const sb = sandbox()
    mkdirSync(join(sb.root, 'tests'), { recursive: true })
    writeFileSync(join(sb.root, 'tests', 'slow.test.ts'), '')
    const { exec, calls } = fakeExec([], (cmd, args) =>
      cmd === 'git' && args.includes('diff') ? { code: 1 } : undefined,
    )
    const v = mod.verifyTimedOutFilesLocally({
      exec,
      root: sb.root,
      headSha: HEAD,
      files: ['tests/slow.test.ts'],
      placement: { kind: 'local' },
    })
    assert.equal(v.verdict, 'unverifiable')
    assert.equal(v.reason, 'local_checkout_differs_from_run_head')
    assert.equal(
      calls.some(c => c.cmd === 'npx' || c.args.includes('npx')),
      false,
    )
    assert.ok(calls.some(c => c.args.join(' ').endsWith(`diff --quiet ${HEAD} --`)))
  })

  it('a timed exec reaps the whole process group (no orphaned grandchildren)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'ci-heal-pgrp-'))
    tmpRoots.push(dir)
    const pidFile = join(dir, 'grandchild.pid')
    const r = mod.defaultExec('bash', ['-c', `sleep 30 & echo $! > '${pidFile}'; wait`], {
      timeout: 500,
    })
    assert.notEqual(r.code, 0, 'a timeout kill is never exit 0')
    const pid = Number(readFileSync(pidFile, 'utf8'))
    const alive = () => {
      try {
        process.kill(pid, 0)
        return true
      } catch {
        return false
      }
    }
    const deadline = Date.now() + 2_000
    while (alive() && Date.now() < deadline) spawnSync('sleep', ['0.05'])
    assert.equal(alive(), false, 'the grandchild must not outlive the exec budget')
  })

  it('real CLI: --heal on green retires a covered ci_check lock but never a manual one; --check never', () => {
    const sb = sandbox()
    const head = initEmptyRepo(sb.root)
    const gh = join(sb.dir, 'fake-gh')
    const runs = [{ ...greenRun, headSha: head }]
    writeFileSync(gh, `#!/usr/bin/env bash\nprintf '%s\\n' '${JSON.stringify(runs)}'\n`, {
      mode: 0o755,
    })
    const env = { ...process.env, ...sb.env, KOVO_GH_BIN: gh }
    const cli = (mode: string) => {
      const args = [join(REPO_ROOT, 'scripts/ci-auto-heal.mjs'), mode, '--json', '--root', sb.root]
      const res = spawnSync(process.execPath, args, { env, encoding: 'utf8', timeout: 4_000 })
      assert.equal(res.status, 0, res.stderr)
      return JSON.parse(res.stdout.trim().split('\n').pop()!)
    }
    mkdirSync(dirname(sb.lockFile), { recursive: true })
    const manual = `locked_at=x\nbase=main\nsha=${head}\nreason=operator hold\n`
    writeFileSync(sb.lockFile, manual)
    assert.equal(cli('--heal').lockCleared, false)
    assert.equal(readFileSync(sb.lockFile, 'utf8'), manual)
    writeFileSync(sb.lockFile, `${manual}source=ci_check\n`)
    assert.deepEqual(
      [cli('--check').lockCleared, existsSync(sb.lockFile)],
      [false, true],
      '--check is inspect-only for locks',
    )
    assert.equal(cli('--heal').lockCleared, true)
    assert.equal(existsSync(sb.lockFile), false)
  })
})
