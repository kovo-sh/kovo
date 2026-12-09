/**
 * Per-job / CLI Claude `--effort` on kovo-dispatch + dispatch-worker, and the implement velocity
 * preamble's validation-discipline rules. Real processes only: `node scripts/kovo-dispatch.mjs --dag
 * --dry-run --json` in a temp git repo, and `node scripts/dispatch-worker.mjs` against a stub claude
 * (KOVO_DISPATCH_CLAUDE_BIN) that records its argv and emits a clean stream-json session.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildVelocityPreamble,
  CLAUDE_EFFORT_LEVELS,
} from '../scripts/lib/dispatch-velocity-preamble.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DISPATCH_WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const EXPECTED_MODEL = 'claude-opus-5-5'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-effort-')))
  tmpRoots.push(d)
  return d
}

function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  const git = (...args: string[]) =>
    execFileSync('git', [
      '-C',
      repo,
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@t',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Summarize the dispatcher log format.\n')
  return { root, repo }
}

function childEnv(extra: Record<string, string> = {}): Record<string, string> {
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('CLAUDE_CODE_')) env[k] = v
  return { ...env, KOVO_POOL_OFF: '1', CI: '', ...extra }
}

interface Run {
  status: number | null
  stdout: string
  stderr: string
}
/** Async child `node` run (lets the independent real-process cases overlap under `concurrency: true`). */
function runNode(args: string[], opts: { cwd: string; env: Record<string, string> }): Promise<Run> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, args, {
      ...opts,
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 10_000,
    })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', c => (stdout += c))
    child.stderr.on('data', c => (stderr += c))
    child.once('error', fail)
    child.once('close', status => done({ status, stdout, stderr }))
  })
}

interface JobPlan {
  stream: string
  effort?: string
  worker: { argv: string[] }
  runBatchJob: { cmd: string }
}

let shared: ReturnType<typeof makeRepo> | null = null
let dagSeq = 0
/** Dry runs never mutate the repo, so every case shares one temp checkout (own manifest per call). */
function dryRunDag(jobs: unknown[], extraArgs: string[] = []) {
  shared ??= makeRepo()
  const { root, repo } = shared
  const manifest = join(root, `dag-${++dagSeq}.json`)
  writeFileSync(manifest, JSON.stringify(jobs))
  const args = [KOVO_DISPATCH, '--dag', manifest, '--dry-run', '--json', ...extraArgs]
  return runNode(args, { cwd: repo, env: childEnv() })
}

const effortArg = (argv: string[]) =>
  argv.includes('--effort') ? argv[argv.indexOf('--effort') + 1] : undefined
const job = (stream: string, extra: Record<string, unknown> = {}) => ({
  stream,
  promptFile: 'brief.md',
  mode: 'research',
  ...extra,
})

describe(
  'kovo-dispatch --effort (real process, --dag --dry-run --json)',
  { concurrency: true },
  () => {
    it('forwards per-job "effort" and the CLI --effort default to worker argv + the worker-exec command', async () => {
      const r = await dryRunDag(
        [job('e-job', { effort: 'medium' }), job('e-default')],
        ['--effort', 'low'],
      )
      assert.equal(r.status, 0, r.stderr)
      const plan = JSON.parse(r.stdout) as { jobs: JobPlan[] }
      const byStream = new Map(plan.jobs.map(j => [j.stream, j]))
      for (const [stream, want] of [
        ['e-job', 'medium'],
        ['e-default', 'low'],
      ] as const) {
        const j = byStream.get(stream)!
        assert.equal(j.effort, want, `${stream} plan.effort`)
        assert.equal(effortArg(j.worker.argv), want, `${stream} dispatch-worker argv`)
        assert.match(
          j.runBatchJob.cmd,
          new RegExp(`'--effort' '?${want}'?`),
          `${stream} worker-exec command`,
        )
      }
    })

    it('omitting --effort keeps the plan, worker argv, and worker-exec command unchanged', async () => {
      const plain = await dryRunDag([job('c-two')])
      assert.equal(plain.status, 0, plain.stderr)
      const [p] = (JSON.parse(plain.stdout) as { jobs: JobPlan[] }).jobs
      assert.equal(p.effort, undefined)
      assert.equal(p.worker.argv.includes('--effort'), false)
      assert.doesNotMatch(p.runBatchJob.cmd, /--effort/)
    })

    it('rejects invalid effort values (CLI, per-job, codex job) with exit 2', async () => {
      const [cli, perJob, codex] = await Promise.all([
        dryRunDag([job('bad-cli')], ['--effort', 'turbo']),
        dryRunDag([job('bad-job', { effort: 'extreme' })]),
        dryRunDag([
          { stream: 'cx', promptFile: 'brief.md', mode: 'research', model: 'sol', effort: 'low' },
        ]),
      ])
      assert.equal(cli.status, 2)
      assert.match(cli.stderr, /--effort must be one of low\|medium\|high\|max \(got "turbo"\)/)

      assert.equal(perJob.status, 2)
      assert.match(perJob.stderr, /\(bad-job\) effort must be one of/)

      assert.equal(codex.status, 2)
      assert.match(codex.stderr, /effort only applies to Claude models/)
    })
  },
)

describe('dispatch-worker --effort (real process, stub claude)', { concurrency: true }, () => {
  function stubClaude() {
    const dir = tmp()
    const log = join(dir, 'argv.json')
    const bin = join(dir, 'claude-stub.mjs')
    const frames = [
      { type: 'system', subtype: 'init', model: EXPECTED_MODEL, session_id: 's' },
      {
        type: 'assistant',
        message: {
          model: EXPECTED_MODEL,
          role: 'assistant',
          content: [{ type: 'text', text: 'ok' }],
        },
      },
      {
        type: 'result',
        subtype: 'success',
        is_error: false,
        safety_stops: 0,
        result: 'done',
        usage: { input_tokens: 1, output_tokens: 1, fallback_credit: null },
        modelUsage: { [EXPECTED_MODEL]: { inputTokens: 1, outputTokens: 1 } },
      },
    ]
    writeFileSync(
      bin,
      `#!/usr/bin/env node
import { writeFileSync } from 'node:fs'
writeFileSync(${JSON.stringify(log)}, JSON.stringify(process.argv.slice(2)))
for (const f of ${JSON.stringify(frames)}) process.stdout.write(JSON.stringify(f) + '\\n')
`,
    )
    chmodSync(bin, 0o755)
    return { dir, bin, log }
  }

  async function runWorker(extraArgs: string[]) {
    const s = stubClaude()
    const env = childEnv({
      KOVO_DISPATCH_CLAUDE_BIN: s.bin,
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_WORKER_REGISTRY: '0',
      KOVO_STATE_DIR: join(s.dir, 'state'),
      KOVO_DISPATCH_LOG_DIR: join(s.dir, 'logs'),
      KOVO_DISPATCH_RESEARCH_HANDOFF_DIR: join(s.dir, 'handoffs'),
    })
    const args = [
      DISPATCH_WORKER,
      '--mode',
      'research',
      '--worktree',
      s.dir,
      '--prompt',
      'Read only.',
      ...extraArgs,
    ]
    const r = await runNode(args, { cwd: s.dir, env })
    return { ...r, readArgv: () => JSON.parse(readFileSync(s.log, 'utf8')) as string[] }
  }

  it('passes --effort medium to the spawned claude; default stays the per-mode high', async () => {
    const [r, d] = await Promise.all([runWorker(['--effort', 'medium']), runWorker([])])
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.equal(effortArg(r.readArgv()), 'medium')
    assert.equal(d.status, 0, `${d.stdout}\n${d.stderr}`)
    assert.equal(effortArg(d.readArgv()), 'high')
  })

  it('--dry-run --json reflects the effort; an invalid value exits 2 before spawning', async () => {
    const [r, bad] = await Promise.all([
      runWorker(['--effort', 'max', '--dry-run']),
      runWorker(['--effort', 'ultra']),
    ])
    assert.equal(r.status, 0, r.stderr)
    const plan = JSON.parse(r.stdout) as { effort: string; args: string[] }
    assert.equal(plan.effort, 'max')
    assert.equal(effortArg(plan.args), 'max')

    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /--effort must be one of/)
    assert.throws(() => bad.readArgv(), /ENOENT/, 'claude never spawned')
  })
})

describe('implement velocity preamble: validation discipline', () => {
  const { text } = buildVelocityPreamble('Task.', {
    worktree: '/tmp/wt',
    readFile: () => '--preflight',
    baseline: null,
  })

  it('bans nested editing / tsc / test subagents and keeps subagents read-only', () => {
    assert.match(
      text,
      /Do NOT spawn nested `Agent` subagents that edit files or run `tsc` \/ `node --test` \/ `vitest`/,
    )
    assert.match(text, /subagents stay read-only/)
    assert.doesNotMatch(
      text,
      /subagents for parallel edits/,
      'no contradicting edit fan-out advice',
    )
  })

  it('batches edits, then one tsc + preflight; keeps the warm tsc buildinfo', () => {
    assert.match(
      text,
      /Batch edits first, then run `tsc` and `bash scripts\/worker-gate\.sh --preflight` ONCE at the end/,
    )
    assert.match(text, /never delete `\.kovo\/tsc\.tsbuildinfo`/)
  })

  it('exposes the accepted effort levels', () => {
    assert.deepEqual([...CLAUDE_EFFORT_LEVELS], ['low', 'medium', 'high', 'max'])
  })
})
