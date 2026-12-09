/**
 * Optional Codex CLI sub-agent backend (scripts/lib/dispatch-codex.mjs) for kovo-dispatch + dispatch-worker:
 * model / service-tier resolution, explicit `codex exec` argv per mode (prompt on stdin only), JSONL folding,
 * a fake codex binary end-to-end (result relay, host commit), and dry-run plans. Hermetic: temp dirs, $0.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const DISPATCH_WORKER = join(REPO_ROOT, 'scripts', 'dispatch-worker.mjs')
const codex = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-codex.mjs')).href
)) as Record<string, any>
const kd = (await import(pathToFileURL(KOVO_DISPATCH).href)) as Record<string, any>

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dispatch-codex-')))
  tmpRoots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function makeRepo() {
  const root = tmp()
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Summarize the pool node uptime table. MARKER-7c1\n')
  return { root, repo, brief: join(root, 'brief.md') }
}

/** Realistic `codex exec --json` stream (warning item, reasoning, final agent_message, usage). */
const JSONL_OK = [
  { type: 'thread.started', thread_id: 'th-1' },
  {
    type: 'item.completed',
    item: { id: 'item_0', type: 'error', message: 'tier note\nsecond line' },
  },
  { type: 'turn.started' },
  { type: 'item.completed', item: { id: 'item_1', type: 'reasoning', text: 'thinking' } },
  { type: 'item.completed', item: { id: 'item_2', type: 'agent_message', text: 'draft' } },
  { type: 'item.completed', item: { id: 'item_3', type: 'agent_message', text: 'FINAL ANSWER' } },
  {
    type: 'turn.completed',
    usage: { input_tokens: 120, cached_input_tokens: 40, output_tokens: 9 },
  },
]
  .map(e => JSON.stringify(e))
  .join('\n')

/**
 * Fake codex: reads the stdin prompt, echoes whether MARKER-7c1 arrived on stdin (never argv), records argv,
 * and in workspace-write mode creates a file in its `-C` dir (exercises the host commit).
 */
function fakeCodex(dir: string, { fail = false } = {}) {
  const bin = join(dir, 'fake-codex.cjs')
  const events = fail
    ? `[{type:'thread.started',thread_id:'t'},{type:'turn.failed',error:{message:'boom'}}]`
    : `[{type:'thread.started',thread_id:'t'},{type:'item.completed',item:{type:'agent_message',text}},` +
      `{type:'turn.completed',usage:{input_tokens:5,output_tokens:2}}]`
  writeFileSync(
    bin,
    `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
let stdin = ''
process.stdin.on('data', c => (stdin += c)).on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  fs.writeFileSync(path.join(${JSON.stringify(dir)}, 'argv.json'), JSON.stringify(argv))
  if (argv[argv.indexOf('-s') + 1] === 'workspace-write') fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const text = 'stdin-marker=' + stdin.includes('MARKER-7c1') + ' argv-marker=' + argv.join(' ').includes('MARKER-7c1')
  for (const e of ${events}) process.stdout.write(JSON.stringify(e) + '\\n')
})
`,
  )
  chmodSync(bin, 0o755)
  return bin
}

function cli(script: string, args: string[], cwd: string, env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [script, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
    timeout: 15_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

describe('codex model resolution', () => {
  it('maps aliases to exact ids + default tiers; explicit --service-tier wins; sol-61 rejects ultrafast', () => {
    const r = (m: string, t?: string) => codex.resolveCodexModel(m, t)
    assert.deepEqual(
      [r('sol'), r('sol-62'), r('gpt-6.2-sol')].map(x => [x.model, x.serviceTier]),
      Array(3).fill(['gpt-6.2-sol', 'ultrafast']),
    )
    assert.deepEqual([r('sol-61').model, r('sol-61').serviceTier], ['gpt-6.1-sol', 'priority'])
    const tier = (m: string) => {
      const x = r(m)
      return [x.model, x.reasoningEffort, x.daybreak, x.serviceTier]
    }
    assert.deepEqual(tier('sol'), ['gpt-6.2-sol', 'high', false, 'ultrafast'])
    assert.deepEqual(tier('sol-fast'), ['gpt-6.2-sol', 'high', false, 'fast'])
    assert.deepEqual(tier('sol-6'), ['gpt-6-sol', 'high', true, 'fast'])
    assert.deepEqual(tier('gpt-6-sol'), tier('sol-6'))
    assert.throws(
      () => r('sol-6', 'ultrafast'),
      /gpt-6-sol does not support service tier ultrafast/,
    )
    assert.deepEqual([r('astra').model, r('astra').serviceTier], ['gpt-6.2-astra', 'priority'])
    assert.equal(r('sol', 'priority').serviceTier, 'priority')
    assert.deepEqual(
      [r('gpt-6.3-nova').model, r('gpt-6.3-nova').serviceTier],
      ['gpt-6.3-nova', 'priority'],
    )
    assert.throws(() => r('sol-61', 'ultrafast'), /does not support service tier ultrafast/)
    assert.throws(() => r('sol', 'Bad Tier'), /--service-tier/)
    assert.equal(r('opus'), null)
    assert.equal(codex.isCodexModel('fable'), false)
    assert.equal(codex.isCodexModel('gpt-6'), false)
  })

  it('kovo-dispatch resolveModel + normalizeJob accept codex models and reject serviceTier on Claude models', () => {
    assert.deepEqual(kd.resolveModel('astra'), {
      alias: 'astra',
      expectedModel: 'gpt-6.2-astra',
      backend: 'codex',
      serviceTier: 'priority',
    })
    const job = kd.normalizeJob({
      stream: 's',
      promptFile: 'p.md',
      model: 'sol-61',
      mode: 'research',
      serviceTier: 'flex',
    })
    assert.equal(job.serviceTier, 'flex')
    assert.throws(
      () =>
        kd.normalizeJob({
          stream: 's',
          promptFile: 'p.md',
          model: 'opus',
          serviceTier: 'priority',
        }),
      /serviceTier only applies to codex models/,
    )
    assert.throws(
      () =>
        kd.normalizeJob({
          stream: 's',
          promptFile: 'p.md',
          model: 'sol-61',
          serviceTier: 'ultrafast',
        }),
      /does not support service tier/,
    )
  })
})

describe('buildCodexExecArgv', () => {
  it('always passes the tier + approval policy explicitly, a sandbox per mode, and reads the prompt from stdin', () => {
    const sandboxes: Record<string, string> = {
      research: 'read-only',
      ops: 'workspace-write',
      implement: 'workspace-write',
    }
    for (const [mode, sandbox] of Object.entries(sandboxes)) {
      const argv = codex.buildCodexExecArgv({
        mode,
        model: 'gpt-6.2-sol',
        serviceTier: 'ultrafast',
        reasoningEffort: 'high',
        cwd: '/w',
      })
      assert.deepEqual(argv.slice(0, 4), ['exec', '--ephemeral', '--skip-git-repo-check', '--json'])
      assert.equal(argv[argv.indexOf('-m') + 1], 'gpt-6.2-sol')
      assert.ok(argv.includes('service_tier="ultrafast"'))
      assert.ok(argv.includes('approval_policy="never"'))
      assert.ok(argv.includes('model_reasoning_effort="high"'))
      assert.equal(argv[argv.indexOf('daybreak=false') - 1], '-c')
      assert.equal(argv.includes('daybreak=true'), false)
      assert.equal(argv[argv.indexOf('-s') + 1], sandbox)
      assert.equal(argv[argv.indexOf('-C') + 1], '/w')
      assert.equal(argv.at(-1), '-', 'prompt is read from stdin, never argv')
      assert.equal(argv.includes('sandbox_workspace_write.network_access=true'), mode === 'ops')
    }
    const base = { model: 'm', serviceTier: 't', reasoningEffort: 'high', cwd: '/w' }
    assert.throws(() => codex.buildCodexExecArgv({ ...base, mode: 'bogus' }))
    assert.throws(() => codex.buildCodexExecArgv({ ...base, mode: 'review' }), /R3-05/)
    const db = codex.buildCodexExecArgv({ ...base, mode: 'research', daybreak: true })
    assert.equal(db[db.indexOf('daybreak=true') - 1], '-c')
  })

  it('overrides a global daybreak setting for every resolved model', () => {
    for (const [alias, enabled] of [
      ['sol', false],
      ['sol-fast', false],
      ['sol-61', false],
      ['astra', false],
      ['sol-6', true],
    ] as const) {
      const argv = codex.buildCodexExecArgv({
        ...codex.resolveCodexModel(alias),
        mode: 'research',
        cwd: '/w',
      })
      assert.equal(argv[argv.indexOf(`daybreak=${enabled}`) - 1], '-c', alias)
      assert.equal(argv.filter((arg: string) => arg.startsWith('daybreak=')).length, 1, alias)
    }
  })
})

describe('parseCodexJsonlOutput', () => {
  it('extracts the final agent_message, summed usage, thread id and warning items', () => {
    const r = codex.parseCodexJsonlOutput(`${JSONL_OK}\nnot-json noise\n`)
    assert.equal(r.text, 'FINAL ANSWER')
    assert.deepEqual(r.usage, { input_tokens: 120, cached_input_tokens: 40, output_tokens: 9 })
    assert.equal(r.threadId, 'th-1')
    assert.deepEqual(r.warnings, ['tier note'])
    assert.equal(r.error, null)
    assert.equal(r.turnCompleted, true)
  })

  it('folds identically when the stream arrives in arbitrary chunks', () => {
    const c = codex.createCodexEventCollector()
    for (let i = 0; i < JSONL_OK.length; i += 7) c.push(JSONL_OK.slice(i, i + 7))
    assert.equal(c.finish().text, 'FINAL ANSWER')
  })

  it('surfaces turn.failed as the terminal error with no text', () => {
    const r = codex.parseCodexJsonlOutput(
      [
        { type: 'thread.started', thread_id: 't' },
        { type: 'error', message: 'Reconnecting... 1/5' },
        { type: 'turn.failed', error: { message: 'unexpected status 401\nmore' } },
      ]
        .map(e => JSON.stringify(e))
        .join('\n'),
    )
    assert.equal(r.text, null)
    assert.equal(r.error, 'unexpected status 401')
    assert.equal(r.turnCompleted, false)
  })
})

describe('runCodexWorker (fake codex binary)', () => {
  it('research: pipes the prompt on stdin only and returns the agent_message + usage', async () => {
    const dir = tmp()
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir),
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
    }
    const res = await codex.runCodexWorker({
      mode: 'research',
      model: 'sol',
      worktree: dir,
      prompt: 'q MARKER-7c1',
      env,
    })
    assert.equal(res.exitCode, 0)
    assert.equal(res.text, 'stdin-marker=true argv-marker=false')
    assert.deepEqual(res.usage, { input_tokens: 5, output_tokens: 2 })
    const argv = JSON.parse(readFileSync(join(dir, 'argv.json'), 'utf8'))
    assert.ok(argv.includes('service_tier="ultrafast"'))
    assert.match(
      codex.formatCodexDone(res, { mode: 'research' }),
      /status=clean .*model=gpt-6\.2-sol tier=ultrafast/,
    )
  })

  it('a turn.failed stream exits non-zero (fail closed, no text)', async () => {
    const dir = tmp()
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir, { fail: true }),
      KOVO_DISPATCH_LOG_DIR: dir,
    }
    const res = await codex.runCodexWorker({
      mode: 'research',
      model: 'astra',
      worktree: dir,
      prompt: 'x',
      env,
    })
    assert.equal(res.exitCode, 1)
    assert.equal(res.reason, 'codex-turn-failed')
    assert.equal(res.error, 'boom')
  })

  it('implement: the host commits the worktree diff after a clean exit', async () => {
    const { root, repo } = makeRepo()
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(root),
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    }
    const head = git(repo, 'rev-parse', 'HEAD')
    const res = await codex.runCodexWorker({
      mode: 'implement',
      model: 'sol',
      worktree: repo,
      prompt: 'x',
      env,
      stream: 's1',
    })
    assert.equal(res.exitCode, 0)
    assert.equal(res.committed, true)
    assert.equal(git(repo, 'rev-parse', 'HEAD~1'), head)
    assert.equal(git(repo, 'log', '-1', '--format=%s'), 'chore(s1): codex gpt-6.2-sol implement')
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('kovo-dispatch worker-exec relays the codex result through the RESULT marker', async () => {
    const dir = tmp()
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir),
      KOVO_TMPDIR: dir,
      TMPDIR: dir,
    }
    Object.assign(env, {
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      KOVO_POOL_REMOTE: '',
      KOVO_POOL_NODE: '',
    })
    let out = ''
    const stdout = { write: (s: string) => ((out += s), true) }
    const argv = [
      '--stream',
      'q',
      '--mode',
      'research',
      '--model',
      'astra',
      '--base',
      'a'.repeat(40),
    ]
    argv.push('--prompt-b64', Buffer.from('MARKER-7c1').toString('base64'))
    const code = await kd.runWorkerExec(argv, {
      env,
      stdout,
      stderr: { write: () => true },
      cwd: dir,
    })
    assert.equal(code, 0)
    const b64 = out
      .split('\n')
      .find(l => l.startsWith(kd.RESULT_MARKER))
      ?.slice(kd.RESULT_MARKER.length)
    assert.equal(
      Buffer.from(b64 ?? '', 'base64').toString('utf8'),
      'stdin-marker=true argv-marker=false',
    )
    assert.match(out, /\[dispatch-codex\] DONE status=clean .*model=gpt-6\.2-astra tier=priority/)
    assert.match(out, /model=gpt-6\.2-astra node=local/)
  })
})

describe('CLI dry-runs', () => {
  const planOf = (stdout: string) => JSON.parse(stdout).jobs as Record<string, any>[]

  it('kovo-dispatch --model sol / astra --mode research --dry-run: backend codex, exact model + tier, pinned local', () => {
    const { repo, brief } = makeRepo()
    for (const [model, id, tier] of [
      ['sol', 'gpt-6.2-sol', 'ultrafast'],
      ['astra', 'gpt-6.2-astra', 'priority'],
    ]) {
      const args = [
        '--stream',
        `q-${model}`,
        '--prompt-file',
        brief,
        '--model',
        model,
        '--mode',
        'research',
      ]
      const r = cli(KOVO_DISPATCH, [...args, '--out', 'o.md', '--dry-run'], repo)
      assert.equal(r.code, 0, r.stderr)
      const [j] = planOf(r.stdout)
      assert.equal(j.backend, 'codex')
      assert.equal(j.expectedModel, id)
      assert.equal(j.serviceTier, tier)
      assert.ok(j.codexArgv.includes(`service_tier="${tier}"`))
      assert.equal(j.codexArgv[j.codexArgv.indexOf('-s') + 1], 'read-only')
      assert.deepEqual(j.placement.candidates, ['local'])
      assert.equal(j.remote, null)
      assert.doesNotMatch(JSON.stringify(j.codexArgv), /MARKER-7c1/)
    }
  })

  it('--batch mixes Claude and codex seats; serviceTier override; --pool remote rejects a codex job', () => {
    const { root, repo } = makeRepo()
    const jobs = [
      { stream: 'c9-opus', promptFile: 'brief.md', mode: 'research', out: 'opus.md' },
      {
        stream: 'c9-astra',
        promptFile: 'brief.md',
        model: 'astra',
        mode: 'research',
        out: 'astra.md',
      },
      {
        stream: 'c9-s61',
        promptFile: 'brief.md',
        model: 'sol-61',
        serviceTier: 'flex',
        mode: 'research',
      },
    ]
    writeFileSync(join(root, 'jobs.json'), JSON.stringify(jobs))
    const r = cli(KOVO_DISPATCH, ['--batch', join(root, 'jobs.json'), '--dry-run'], repo)
    assert.equal(r.code, 0, r.stderr)
    const plan = planOf(r.stdout)
    assert.deepEqual(
      plan.map(j => [j.stream, j.backend ?? 'claude', j.expectedModel, j.serviceTier ?? null]),
      [
        ['c9-opus', 'claude', 'claude-opus-5-5', null],
        ['c9-astra', 'codex', 'gpt-6.2-astra', 'priority'],
        ['c9-s61', 'codex', 'gpt-6.1-sol', 'flex'],
      ],
    )
    assert.match(plan[2].runBatchJob.cmd, /'--service-tier' 'flex'/)
    const remote = cli(
      KOVO_DISPATCH,
      ['--batch', join(root, 'jobs.json'), '--pool', 'remote', '--dry-run'],
      repo,
    )
    assert.equal(remote.code, 2)
    assert.match(
      remote.stderr,
      /c9-astra: --pool remote impossible: codex gpt-6\.2-astra runs on the local node/,
    )
  })

  it('codex jobs bypass the Claude usage-quota lane gate', () => {
    const plan = {
      jobs: [{ stream: 'a', kind: 'coding-worker', lane: 'standard', backend: 'codex' }],
    }
    const opts = { jobs: [{ stream: 'a' }] }
    const deps = {
      env: {},
      say: () => {},
      planFor: () => null,
      readQuota: () => ({ tier: 'r305_only' }),
    }
    assert.deepEqual(kd.applyQuotaGate(plan, opts, deps).rows, [])
    const claude = { jobs: [{ ...plan.jobs[0], backend: undefined }] }
    assert.equal(kd.applyQuotaGate(claude, opts, deps).rows.length, 1)
  })

  it('dispatch-worker --model sol --dry-run prints the codex plan; sol-61 + ultrafast is a usage error', () => {
    const dir = tmp()
    const r = cli(
      DISPATCH_WORKER,
      ['--model', 'sol', '--mode', 'research', '--worktree', dir, '--prompt', 'x', '--dry-run'],
      dir,
    )
    assert.equal(r.code, 0, r.stderr)
    const plan = JSON.parse(r.stdout)
    assert.deepEqual(
      [plan.backend, plan.model, plan.serviceTier, plan.sandbox],
      ['codex', 'gpt-6.2-sol', 'ultrafast', 'read-only'],
    )
    assert.equal(plan.codexArgv.at(-1), '-')
    const bad = cli(
      DISPATCH_WORKER,
      ['--model', 'sol-61', '--service-tier', 'ultrafast', '--prompt', 'x', '--dry-run'],
      dir,
    )
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /gpt-6\.1-sol does not support service tier ultrafast/)
  })

  it('dispatch-worker --model astra --out writes the final agent_message (fake codex)', () => {
    const dir = tmp()
    const env = {
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir),
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
    }
    const args = [
      '--model',
      'astra',
      '--mode',
      'research',
      '--worktree',
      dir,
      '--prompt',
      'MARKER-7c1',
    ]
    const r = cli(DISPATCH_WORKER, [...args, '--out', join(dir, 'out.md')], dir, env)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(readFileSync(join(dir, 'out.md'), 'utf8'), 'stdin-marker=true argv-marker=false')
    assert.match(
      r.stdout,
      /^\[dispatch-codex\] DONE status=clean exit=0 backend=codex mode=research/,
    )
  })
})

/**
 * 5-tier routing ladder (.agents/skills/room-manager/dispatch-and-routing.md): real `node scripts/kovo-dispatch.mjs`
 * processes (worker-exec + run-batch + wt-new.sh), a stub `codex` on PATH (pinned through KOVO_DISPATCH_CODEX_BIN
 * because a host mise wrapper outranks PATH) that logs `{ cwd, argv }` and edits its `-C` dir under workspace-write.
 */
describe('5-tier ladder: real-process kovo-dispatch + stub codex on PATH', () => {
  function ladderRepo() {
    const root = tmp()
    const repo = join(root, 'repo')
    const bin = join(root, 'bin')
    mkdirSync(repo)
    mkdirSync(bin)
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'README.md'), 'x\n')
    symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'init')
    writeFileSync(join(root, 'brief.md'), 'Tidy the README. MARKER-7c1\n')
    const stub = join(bin, 'codex')
    writeFileSync(
      stub,
      `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
process.stdin.resume().on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  fs.appendFileSync(process.env.FAKE_CODEX_LOG, JSON.stringify({ cwd, argv }) + '\\n')
  if (argv[argv.indexOf('-s') + 1] === 'workspace-write') fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const evs = [{ type: 'item.completed', item: { type: 'agent_message', text: 'OK' } }, { type: 'turn.completed', usage: {} }]
  for (const e of evs) process.stdout.write(JSON.stringify(e) + '\\n')
})
`,
    )
    chmodSync(stub, 0o755)
    const state = join(root, 'state')
    const env = {
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_DISPATCH_CODEX_BIN: stub,
      FAKE_CODEX_LOG: join(root, 'codex.log'),
      KOVO_COMPUTE_POOL: 'local',
      KOVO_STATE_DIR: state,
      KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
      KOVO_WORKER_REGISTRY: '0',
      KOVO_WORKER_MEM_CAP: '0',
      KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
      KOVO_TSC_CACHE_FILE: '',
    }
    const calls = () =>
      readFileSync(env.FAKE_CODEX_LOG, 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as { cwd: string; argv: string[] })
    return { root, repo, env, brief: join(root, 'brief.md'), calls }
  }
  const cfg = (argv: string[]) =>
    argv.flatMap((a, i) => (argv[i - 1] === '-c' ? [a] : [])).filter(a => !a.startsWith('approval'))

  it('a/b/c: sol | sol-fast | sol-6 pass the exact model, high effort, daybreak and service tier', () => {
    const { repo, env, brief, calls } = ladderRepo()
    const cases: Array<[string, string, string[]]> = [
      [
        'sol',
        'gpt-6.2-sol',
        ['service_tier="ultrafast"', 'model_reasoning_effort="high"', 'daybreak=false'],
      ],
      [
        'sol-fast',
        'gpt-6.2-sol',
        ['service_tier="fast"', 'model_reasoning_effort="high"', 'daybreak=false'],
      ],
      [
        'sol-6',
        'gpt-6-sol',
        ['service_tier="fast"', 'model_reasoning_effort="high"', 'daybreak=true'],
      ],
    ]
    for (const [alias, id, config] of cases) {
      const out = join(repo, '..', `${alias}.md`)
      const args = [
        '--stream',
        `r-${alias}`,
        '--prompt-file',
        brief,
        '--model',
        alias,
        '--mode',
        'research',
      ]
      const r = cli(KOVO_DISPATCH, [...args, '--out', out, '--pool', 'local'], repo, env)
      assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
      const { argv } = calls().at(-1)!
      assert.equal(argv[argv.indexOf('-m') + 1], id)
      assert.deepEqual(cfg(argv), config)
      assert.equal(argv[argv.indexOf('-s') + 1], 'read-only')
      assert.equal(argv.at(-1), '-')
      assert.doesNotMatch(argv.join(' '), /MARKER-7c1/, 'brief rides stdin only')
      assert.equal(readFileSync(out, 'utf8').trim(), 'OK')
    }
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('d: --mode implement --model sol-fast reuses the preserved agents/<stream> worktree (Opus fallback) and exits 0', () => {
    const { root, repo, env, brief, calls } = ladderRepo()
    // An Opus exit-42 leaves a preserved WIP worktree on agents/<stream>; the codex fallback must continue there.
    const preserved = join(root, 'preserved', 'lad-d')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/lad-d', preserved, 'main')
    writeFileSync(join(preserved, 'opus-wip.txt'), 'wip\n')
    git(preserved, 'add', '-A')
    git(preserved, 'commit', '-q', '-m', 'wip(lad-d): opus checkpoint')
    const wip = git(repo, 'rev-parse', 'agents/lad-d')
    const args = [
      '--stream',
      'lad-d',
      '--prompt-file',
      brief,
      '--model',
      'sol-fast',
      '--pool',
      'local',
    ]
    const r = cli(KOVO_DISPATCH, args, repo, env)
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stdout, /lad-d \| implement \| sol-fast \| local \| 0 \| clean/)
    const [{ cwd, argv }] = calls()
    assert.equal(
      cwd,
      preserved,
      'codex runs inside the preserved stream worktree, never the repo root',
    )
    assert.equal(argv[argv.indexOf('-s') + 1], 'workspace-write')
    assert.deepEqual(cfg(argv), [
      'service_tier="fast"',
      'model_reasoning_effort="high"',
      'daybreak=false',
    ])
    assert.equal(
      git(repo, 'rev-parse', 'agents/lad-d~1'),
      wip,
      'codex commit lands on top of the Opus WIP',
    )
    assert.equal(
      git(repo, 'log', '-1', '--format=%s', 'agents/lad-d'),
      'chore(lad-d): codex gpt-6.2-sol implement',
    )
    assert.equal(git(repo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'main'), 'main untouched')
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('e: --mode review --model sol fails fast (R3-05 reviews stay pinned to fresh Claude Opus)', () => {
    const { root, repo, env, brief } = ladderRepo()
    const r = cli(
      KOVO_DISPATCH,
      ['--stream', 'lad-e', '--prompt-file', brief, '--model', 'sol', '--mode', 'review'],
      repo,
      env,
    )
    assert.equal(r.code, 2, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /codex models cannot run --mode review: R3-05 .*fresh Claude Opus/)
    assert.equal(existsSync(join(root, 'codex.log')), false, 'codex never spawned')
    const jobs = join(root, 'jobs.json')
    writeFileSync(
      jobs,
      JSON.stringify([{ stream: 'lad-e2', promptFile: brief, model: 'sol-6', mode: 'review' }]),
    )
    const batch = cli(KOVO_DISPATCH, ['--batch', jobs, '--dry-run'], repo, env)
    assert.equal(batch.code, 2)
    assert.match(batch.stderr, /lad-e2\): codex models cannot run --mode review/)
    const worker = cli(
      DISPATCH_WORKER,
      ['--model', 'sol', '--mode', 'review', '--prompt', 'x', '--dry-run'],
      repo,
      env,
    )
    assert.equal(worker.code, 2)
    assert.match(worker.stderr, /R3-05/)
  })
})
