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
// Hermetic state for the whole file (and every child inheriting process.env): never ~/.config/kovo/pool-events.jsonl.
process.env.KOVO_STATE_DIR = join(tmp(), 'state')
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
 * and with `--yolo` creates a file in its `-C` dir (exercises the host commit).
 */
function fakeCodex(
  dir: string,
  { fail = false, selfCommit = false, failMessage = 'boom', exit = 0 } = {},
) {
  const bin = join(dir, 'fake-codex.cjs')
  const events = fail
    ? `[{type:'thread.started',thread_id:'t'},{type:'turn.failed',error:{message:${JSON.stringify(failMessage)}}}]`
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
  if (argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  if (${selfCommit}) {
    const g = (...a) => require('node:child_process').execFileSync('git', ['-C', cwd, '-c', 'user.name=a', '-c', 'user.email=a@a', ...a])
    g('add', 'codex-edit.txt')
    g('commit', '-q', '-m', 'agent commit')
  }
  const text = 'stdin-marker=' + stdin.includes('MARKER-7c1') + ' argv-marker=' + argv.join(' ').includes('MARKER-7c1')
  for (const e of ${events}) process.stdout.write(JSON.stringify(e) + '\\n')
  process.exitCode = ${exit}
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
  it('passes model settings and mode-specific permissions, and reads the prompt from stdin', () => {
    const permissions = {
      research: ['-c', 'approval_policy="never"', '-s', 'read-only'],
      ops: ['--yolo'],
      implement: ['--yolo'],
    }
    for (const [mode, flags] of Object.entries(permissions)) {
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
      assert.ok(argv.includes('model_reasoning_effort="high"'))
      assert.equal(argv[argv.indexOf('daybreak=false') - 1], '-c')
      assert.equal(argv.includes('daybreak=true'), false)
      assert.deepEqual(argv.slice(argv.indexOf('daybreak=false') + 1, argv.indexOf('-C')), flags)
      assert.equal(argv[argv.indexOf('-C') + 1], '/w')
      assert.equal(argv.at(-1), '-', 'prompt is read from stdin, never argv')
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

  it('a hardware-key attestation turn failure is codex-turn-failed:hardware_key_gate, even on a non-zero exit', async () => {
    for (const failMessage of [
      'Hardware key attestation failed',
      'hardware-backed security key required',
    ]) {
      const dir = tmp()
      const bin = fakeCodex(dir, { fail: true, failMessage, exit: 1 })
      const env = { ...process.env, KOVO_DISPATCH_CODEX_BIN: bin, KOVO_DISPATCH_LOG_DIR: dir }
      const res = await codex.runCodexWorker({
        mode: 'research',
        model: 'sol',
        worktree: dir,
        prompt: 'x',
        env,
      })
      assert.deepEqual(
        [res.exitCode, res.reason],
        [1, codex.CODEX_HARDWARE_KEY_GATE_REASON],
        failMessage,
      )
      assert.equal(res.reason, 'codex-turn-failed:hardware_key_gate')
    }
  })

  it('local placement requires the codex capability: a missing CLI fails fast with requires_codex (no spawn)', () => {
    const dir = tmp()
    const env = {
      KOVO_DISPATCH_CODEX_BIN: join(dir, 'absent', 'codex'),
      KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
    }
    const args = ['--model', 'sol', '--mode', 'research', '--worktree', dir, '--prompt', 'x']
    const r = cli(DISPATCH_WORKER, args, dir, env)
    assert.equal(r.code, 1, r.stderr)
    assert.match(r.stdout, /^\[dispatch-codex\] DONE status=error exit=1 .* reason=requires_codex /)
    assert.equal(existsSync(join(dir, 'argv.json')), false)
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
      assert.equal(j.worker.sandbox, 'read-only')
      assert.deepEqual(j.placement.candidates, ['local'])
      assert.equal(j.placement.pinnedLocal, codex.CODEX_LOCAL_ONLY_REASON)
      assert.equal(j.remote, null)
      assert.doesNotMatch(JSON.stringify(j.codexArgv), /MARKER-7c1/)
    }
  })

  it('--dag mixes Claude and codex seats; serviceTier override; --pool remote keeps Opus remote, codex local', () => {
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
    const r = cli(KOVO_DISPATCH, ['--dag', join(root, 'jobs.json'), '--dry-run', '--json'], repo)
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
      ['--dag', join(root, 'jobs.json'), '--pool', 'remote', '--dry-run', '--json'],
      repo,
    )
    assert.equal(remote.code, 0, remote.stderr)
    assert.deepEqual(
      planOf(remote.stdout).map(j => [
        j.stream,
        j.placement.pool,
        j.placement.candidates,
        j.runBatchJob.remoteBundle,
      ]),
      [
        ['c9-opus', 'remote', ['remote'], true],
        ['c9-astra', 'local', ['local'], false],
        ['c9-s61', 'local', ['local'], false],
      ],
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

  it('dispatch-worker --dry-run reports the sandbox for each mode and rejects unsupported tiers', () => {
    const dir = tmp()
    for (const [mode, sandbox] of [
      ['research', 'read-only'],
      ['implement', 'yolo'],
      ['ops', 'yolo'],
    ]) {
      const r = cli(
        DISPATCH_WORKER,
        ['--model', 'sol', '--mode', mode, '--worktree', dir, '--prompt', 'x', '--dry-run'],
        dir,
      )
      assert.equal(r.code, 0, r.stderr)
      const plan = JSON.parse(r.stdout)
      assert.deepEqual(
        [plan.backend, plan.model, plan.serviceTier, plan.sandbox],
        ['codex', 'gpt-6.2-sol', 'ultrafast', sandbox],
      )
      assert.equal(plan.codexArgv.includes('--yolo'), mode !== 'research')
      assert.equal(plan.codexArgv.at(-1), '-')
    }
    const bad = cli(
      DISPATCH_WORKER,
      ['--model', 'sol-61', '--service-tier', 'ultrafast', '--prompt', 'x', '--dry-run'],
      dir,
    )
    assert.equal(bad.code, 2)
    assert.match(bad.stderr, /gpt-6\.1-sol does not support service tier ultrafast/)
  })

  it('dispatch-worker research and ops pass mode-specific flags and write the final agent_message', () => {
    for (const mode of ['research', 'ops']) {
      const dir = tmp()
      const env = {
        KOVO_DISPATCH_CODEX_BIN: fakeCodex(dir),
        KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      }
      const args = ['--model', 'astra', '--mode', mode, '--worktree', dir, '--prompt', 'MARKER-7c1']
      const r = cli(DISPATCH_WORKER, [...args, '--out', join(dir, 'out.md')], dir, env)
      assert.equal(r.code, 0, r.stderr)
      assert.equal(readFileSync(join(dir, 'out.md'), 'utf8'), 'stdin-marker=true argv-marker=false')
      const argv: string[] = JSON.parse(readFileSync(join(dir, 'argv.json'), 'utf8'))
      const flags =
        mode === 'research' ? ['-c', 'approval_policy="never"', '-s', 'read-only'] : ['--yolo']
      assert.deepEqual(argv.slice(argv.indexOf('daybreak=false') + 1, argv.indexOf('-C')), flags)
      assert.equal(existsSync(join(dir, 'codex-edit.txt')), mode === 'ops')
      assert.ok(
        r.stdout.startsWith(`[dispatch-codex] DONE status=clean exit=0 backend=codex mode=${mode}`),
      )
    }
  })
})

/**
 * 5-tier routing ladder (.agents/skills/room-manager/rules/routing-ladder.md): real `node scripts/kovo-dispatch.mjs`
 * processes (worker-exec + run-batch + wt-new.sh), a stub `codex` on PATH (pinned through KOVO_DISPATCH_CODEX_BIN
 * because a host mise wrapper outranks PATH) that logs `{ cwd, argv }` and edits its `-C` dir with `--yolo`.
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
  if (argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const evs = [{ type: 'item.completed', item: { type: 'agent_message', text: 'OK' } }, { type: 'turn.completed', usage: {} }]
  for (const e of evs) process.stdout.write(JSON.stringify(e) + '\\n')
})
`,
    )
    chmodSync(stub, 0o755)
    // Pool admission places every dispatch job as `coding-worker` (requiresClaude): the local probe only checks that
    // `claude` resolves on PATH. CI runners have no Claude CLI, so pin the capability with a stub that fails loudly
    // if a codex job ever spawns it.
    const claudeStub = join(bin, 'claude')
    writeFileSync(
      claudeStub,
      '#!/usr/bin/env bash\necho "unexpected claude spawn in codex ladder" >&2\nexit 97\n',
    )
    chmodSync(claudeStub, 0o755)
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
    assert.ok(argv.includes('--yolo'))
    assert.ok(!argv.includes('-s'))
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
    const batch = cli(KOVO_DISPATCH, ['--dag', jobs, '--dry-run'], repo, env)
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
  it('f: --pool remote --model sol runs on the local machine end to end; the remote node is never contacted', () => {
    const { root, repo, env, brief, calls } = ladderRepo()
    const sshLog = join(root, 'ssh.log')
    const ssh = join(root, 'ssh-shim')
    writeFileSync(ssh, `#!/usr/bin/env bash\necho "$@" >>${JSON.stringify(sshLog)}\nexit 255\n`)
    chmodSync(ssh, 0o755)
    const remoteEnv = { ...env, KOVO_COMPUTE_POOL: 'local,kw-a', KOVO_SSH_BIN: ssh }
    const out = join(root, 'f.md')
    const args = [
      '--stream',
      'lad-f',
      '--prompt-file',
      brief,
      '--model',
      'sol',
      '--mode',
      'research',
    ]
    const r = cli(KOVO_DISPATCH, [...args, '--out', out, '--pool', 'remote'], repo, remoteEnv)
    assert.equal(r.code, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /CODEX_LOCAL_ONLY job=lad-f model=sol requested_pool=remote node=local/)
    assert.match(r.stdout, /lad-f \| research \| sol \| local \| 0/)
    assert.equal(calls().length, 1)
    assert.equal(readFileSync(out, 'utf8').trim(), 'OK')
    assert.equal(existsSync(sshLog), false, 'no ssh probe / remote-exec for a codex job')
  })
})

// ---------------------------------------------------------------------------------------------
// CODEX-LOCAL-ONLY: every codex job runs on the local machine (any --pool); only the `local` node can advertise the
// `codex` capability (remote probes never do), so `pick --require-cap codex` can only ever place on local.
// ---------------------------------------------------------------------------------------------
const POOL_SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const POOL_JOIN = join(REPO_ROOT, 'scripts', 'pool-join.sh')
const ps = (await import(pathToFileURL(POOL_SCHEDULER).href)) as Record<string, any>
const rb = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'run-batch.mjs')).href
)) as Record<string, any>
const leases = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href
)) as Record<string, any>

/** Remote probe line: `l1 l5 nproc memTotalKb memAvailKb claude docker kvm heavy dk dc dr ds psiCpu psiMem codex`. */
const probeLine = (load1: number, codexCap: 0 | 1) =>
  `${load1} ${load1} 16 67108864 60000000 1 1 0 0 104857600 0 0 0 0 0 ${codexCap}`

/** ssh shim on KOVO_SSH_BIN: answers the pool probe per host; records the shipped probe script. */
function poolLab(lines: Record<string, string>) {
  const root = tmp()
  const ssh = join(root, 'ssh')
  writeFileSync(
    ssh,
    [
      '#!/usr/bin/env bash',
      'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; printf %s "$2" >"$PROBE_LOG"',
      'case "$host" in',
      ...Object.entries(lines).map(([h, l]) => `  ${h}) echo "${l}" ;;`),
      '  *) exit 255 ;;',
      'esac',
    ].join('\n'),
  )
  chmodSync(ssh, 0o755)
  const env = {
    KOVO_SSH_BIN: ssh,
    PROBE_LOG: join(root, 'probe.sh'),
    KOVO_COMPUTE_POOL: Object.keys(lines).join(','),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
  }
  return { root, env }
}

describe('codex local-only placement (CODEX-LOCAL-ONLY) + codex capability probe', () => {
  const planOf = (stdout: string) => JSON.parse(stdout).jobs as Record<string, any>[]

  it('--dry-run --json places every codex alias strictly on local under --pool auto and --pool remote', () => {
    const { repo, brief } = makeRepo()
    for (const pool of ['auto', 'remote']) {
      for (const model of ['sol', 'sol-fast', 'sol-6', 'sol-61', 'astra']) {
        const stream = `lp-${pool}-${model}`
        const args = ['--stream', stream, '--prompt-file', brief, '--model', model]
        const r = cli(KOVO_DISPATCH, [...args, '--pool', pool, '--dry-run', '--json'], repo)
        assert.equal(r.code, 0, `${pool}/${model}: ${r.stderr}`)
        const plan = JSON.parse(r.stdout)
        assert.equal(plan.pool, pool, 'the requested pool is reported unchanged')
        const [j] = plan.jobs
        assert.equal(j.backend, 'codex')
        assert.equal(j.placement.pool, 'local', `${pool}/${model}`)
        assert.deepEqual(j.placement.candidates, ['local'])
        assert.equal(j.placement.pinnedLocal, codex.CODEX_LOCAL_ONLY_REASON)
        assert.equal(j.placement.requiredCap, undefined)
        assert.equal(j.runBatchJob.remoteBundle, false)
        assert.equal(j.runBatchJob.remoteBranch, undefined)
        assert.equal(j.remote, null)
        assert.equal(j.resume, null)
        // The run-batch options of an all-codex plan never ask for a remote-only batch.
        assert.equal(kd.buildRunBatchOptions(plan, {}).pool, pool === 'remote' ? 'local' : pool)
      }
    }
  })

  it('splitLocalOnlyPlan: a mixed --pool remote plan runs codex jobs as a sibling local batch', () => {
    const job = (stream: string, backend?: string) => ({
      stream,
      ...(backend ? { backend } : {}),
      placement: { pool: backend ? 'local' : 'remote' },
      runBatchJob: { name: stream },
    })
    const mixed = { pool: 'remote', jobs: [job('o1'), job('c1', 'codex'), job('o2')] }
    const [local, remote] = codex.splitLocalOnlyPlan(mixed)
    assert.equal(local.pool, 'local')
    assert.deepEqual(
      local.jobs.map((j: any) => j.stream),
      ['c1'],
    )
    assert.equal(remote.pool, 'remote')
    assert.deepEqual(
      remote.jobs.map((j: any) => j.stream),
      ['o1', 'o2'],
    )
    assert.equal(
      kd.buildRunBatchOptions(remote, {}).pool,
      'remote',
      'Opus jobs keep remote placement',
    )
    assert.equal(kd.buildRunBatchOptions(local, {}).pool, 'local')
    for (const p of [
      { ...mixed, pool: 'auto' },
      { pool: 'remote', jobs: [job('o1')] },
      { pool: 'remote', jobs: [job('c1', 'codex')] },
    ])
      assert.deepEqual(codex.splitLocalOnlyPlan(p), [p])
  })

  it('--mode ops stays local under --pool remote and --mode review stays rejected for codex models', () => {
    const { repo, brief } = makeRepo()
    const base = ['--stream', 'rp-ops', '--prompt-file', brief, '--model', 'sol-fast', '--dry-run']
    for (const pool of ['auto', 'remote']) {
      const ops = cli(KOVO_DISPATCH, [...base, '--mode', 'ops', '--pool', pool], repo)
      assert.equal(ops.code, 0, ops.stderr)
      const [j] = planOf(ops.stdout)
      assert.equal(j.worker.sandbox, 'yolo')
      assert.ok(j.codexArgv.includes('--yolo'))
      assert.deepEqual(j.placement.candidates, ['local'])
      assert.equal(j.runBatchJob.requiredCap, undefined)
    }
    const review = cli(KOVO_DISPATCH, [...base, '--mode', 'review', '--pool', 'remote'], repo)
    assert.equal(review.code, 2)
    assert.match(review.stderr, /R3-05/)
  })

  it('selectNode + the run-batch ledger seam: remote nodes never advertise codex, only local can take it', () => {
    const remote = [
      { name: 'kw-a', ...ps.parseRemoteProbe(probeLine(0, 0)) },
      { name: 'kw-b', ...ps.parseRemoteProbe(probeLine(4, 1)) },
    ].map(n => ({ ...n, online: true, interactive: false }))
    assert.deepEqual(
      remote.map(n => n.hasCodex === true),
      [false, false],
      'a remote probe reporting codex=1 is ignored (CODEX-LOCAL-ONLY)',
    )
    const local = { ...remote[1], name: 'local', local: true, hasCodex: true }
    const nodes = [remote[0], local]
    assert.equal(
      ps.selectNode(nodes, 'coding-worker').node,
      'kw-a',
      'headless idler wins without a cap',
    )
    const d = ps.selectNode(nodes, 'coding-worker', {}, { requiredCap: 'codex' })
    assert.equal(d.node, 'local')
    assert.deepEqual(d.rejected, [{ node: 'kw-a', reason: 'requires_codex' }])
    const none = ps.selectNode(remote, 'coding-worker', {}, { requiredCap: 'codex' })
    assert.equal(none.action, 'wait')
    assert.equal(none.reason, 'no_eligible_node')
    assert.throws(
      () => ps.selectNode(nodes, 'coding-worker', {}, { requiredCap: 'gpu' }),
      /unknown node capability/,
    )
    // run-batch's lease transaction forwards the job's requiredCap (kovo-dispatch runBatchJob field).
    const ledger = rb.createInflightLedger({ store: leases.createMemoryLeaseStore() })
    const job = { name: 'rp-x', kind: 'coding-worker', requiredCap: 'codex' }
    assert.equal(ledger.place(job, { nodes }).decision.node, 'local')
    ledger.remove(job)
    const claudeJob = { name: 'rp-y', kind: 'coding-worker' }
    assert.equal(ledger.place(claudeJob, { nodes }).decision.node, 'kw-a')
    ledger.remove(claudeJob)
  })

  it('pool-scheduler pick --require-cap codex / status CAPS over a real ssh probe (shim): remote never codex', () => {
    const lab = poolLab({ 'kw-a': probeLine(0, 0), 'kw-b': probeLine(4, 1) })
    const pick = (...extra: string[]) => {
      const r = cli(
        POOL_SCHEDULER,
        ['pick', '--job', 'coding-worker', '--dry-run', '--json', ...extra],
        lab.root,
        lab.env,
      )
      return { ...r, d: r.stdout.trim() ? JSON.parse(r.stdout) : null }
    }
    const plain = pick()
    assert.equal(plain.code, 0, plain.stderr)
    assert.equal(plain.d.node, 'kw-a')
    const capped = pick('--require-cap', 'codex')
    assert.equal(capped.code, 3, capped.stderr)
    assert.equal(capped.d.reason, 'no_eligible_node')
    assert.deepEqual(capped.d.rejected, [
      { node: 'kw-a', reason: 'requires_codex' },
      { node: 'kw-b', reason: 'requires_codex' },
    ])
    assert.doesNotMatch(readFileSync(lab.env.PROBE_LOG, 'utf8'), /command -v codex/)
    const bad = pick('--require-cap', 'gpu')
    assert.equal(bad.code, 2)
    const status = cli(POOL_SCHEDULER, ['status'], lab.root, lab.env)
    assert.equal(status.code, 0, status.stderr)
    const caps = (node: string) =>
      status.stdout
        .split('\n')
        .find(l => l.startsWith(node))
        ?.trim()
        .split(/\s+/)
        .at(-1)
    assert.equal(caps('kw-a'), 'claude,docker')
    assert.equal(caps('kw-b'), 'claude,docker', 'CODEX-LOCAL-ONLY: no remote codex cap')
  })

  it('local probe: codex via the mise shim under $HOME counts; resolveCodexBin spawns the same binary', async () => {
    const caps = (await import(
      pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-capabilities.mts')).href
    )) as Record<string, any>
    const home = tmp()
    const env = { PATH: join(home, 'empty-bin') }
    assert.equal(caps.localCodexAvailable(env, { home }), false)
    const shim = join(home, '.local', 'share', 'mise', 'shims', 'codex')
    mkdirSync(dirname(shim), { recursive: true })
    writeFileSync(shim, '#!/bin/sh\n')
    chmodSync(shim, 0o755)
    assert.equal(caps.localCodexAvailable(env, { home }), true)
    assert.equal(codex.resolveCodexBin(env, { home }), shim)
    const local = await ps.probeLocal(
      { name: 'local', local: true, interactive: true },
      { codexAvailable: () => true, ps: async () => null },
    )
    assert.equal(local.hasCodex, true)
  })

  it('implement host commit: ignored node_modules symlink + .kovo* run state never fail the add', async () => {
    const { root, repo } = makeRepo()
    writeFileSync(join(repo, '.gitignore'), 'node_modules\n/.kovo/\n')
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', 'ignore')
    symlinkSync(root, join(repo, 'node_modules'))
    mkdirSync(join(repo, '.kovo'))
    writeFileSync(join(repo, '.kovo', 'tsc.tsbuildinfo'), '{}')
    writeFileSync(join(repo, '.kovo-handoff.json'), '{}')
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(root),
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    }
    const head = git(repo, 'rev-parse', 'HEAD')
    const res = await codex.runCodexWorker({
      mode: 'implement',
      model: 'sol-fast',
      worktree: repo,
      prompt: 'x',
      env,
      stream: 'hc1',
    })
    assert.equal(res.reason, null)
    assert.equal(res.exitCode, 0)
    assert.equal(res.committed, true)
    assert.equal(git(repo, 'rev-parse', 'HEAD~1'), head)
    assert.equal(git(repo, 'show', '--name-only', '--format=', 'HEAD'), 'codex-edit.txt')
  })

  it('implement host commit: an agent that already committed cleanly exits 0 (committed=1, no empty commit)', async () => {
    const { root, repo } = makeRepo()
    const env = {
      ...process.env,
      KOVO_DISPATCH_CODEX_BIN: fakeCodex(root, { selfCommit: true }),
      KOVO_DISPATCH_LOG_DIR: join(root, 'logs'),
    }
    const head = git(repo, 'rev-parse', 'HEAD')
    const res = await codex.runCodexWorker({
      mode: 'implement',
      model: 'sol-6',
      worktree: repo,
      prompt: 'x',
      env,
      stream: 'hc2',
    })
    assert.equal(res.exitCode, 0, res.reason)
    assert.equal(res.committed, true)
    assert.equal(git(repo, 'rev-parse', 'HEAD~1'), head)
    assert.equal(git(repo, 'log', '-1', '--format=%s'), 'agent commit')
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('pool-join preflight never probes codex on a remote node (local-only) and resolves CLIs via the mise shims', () => {
    const { root, repo } = makeRepo()
    const bin = join(root, 'bin')
    mkdirSync(bin)
    const exe = (p: string, body: string) => {
      writeFileSync(p, `#!/usr/bin/env bash\n${body}\n`)
      chmodSync(p, 0o755)
    }
    exe(join(bin, 'docker'), 'exit 1') // docker down: preflight stops right after the PREFLIGHT line
    exe(
      join(bin, 'ssh'),
      'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; shift\n' +
        'HOME="$FAKE_HOME" PATH="$FAKE_BIN:/usr/bin:/bin" exec bash -c "$1"',
    )
    const run = (home: string) =>
      spawnSync(
        'bash',
        [
          POOL_JOIN,
          'kw-c',
          '--repo-dir',
          repo,
          '--foundry-dir',
          repo,
          '--pool-config',
          join(root, 'pool.json'),
        ],
        {
          cwd: REPO_ROOT,
          encoding: 'utf8',
          timeout: 15_000,
          env: {
            ...process.env,
            KOVO_SSH_BIN: join(bin, 'ssh'),
            FAKE_HOME: home,
            FAKE_BIN: bin,
            KOVO_TMPDIR: join(root, 'scratch'),
          },
        },
      )
    const bare = tmp()
    const missing = run(bare)
    assert.equal(missing.status, 1, missing.stderr)
    assert.match(missing.stdout, /PREFLIGHT node=kw-c .* claude=missing/)
    assert.doesNotMatch(missing.stdout + missing.stderr, /codex=|codex CLI/)
    const withShim = tmp()
    const shim = join(withShim, '.local', 'share', 'mise', 'shims')
    mkdirSync(shim, { recursive: true })
    exe(join(shim, 'claude'), 'exit 0')
    const ok = run(withShim)
    assert.match(ok.stdout, /PREFLIGHT node=kw-c .* claude=ok/)
    assert.doesNotMatch(ok.stdout + ok.stderr, /codex=|codex CLI/)
    assert.match(ok.stdout, /FAILED node=kw-c step=preflight reason=.*docker-unreachable/)
    assert.match(ok.stdout, /^ssh -t kw-c 'sudo .*usermod -aG docker/m)
  })
})
