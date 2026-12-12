/**
 * 5-tier implement auto-escalation (scripts/lib/kovo-dispatch-escalation.mts) — Rung 1, zero live LLM calls.
 *
 * Real-process: `node scripts/kovo-dispatch.mjs` (worker-exec + run-batch + wt-new.sh + dispatch-worker run for real)
 * in a temp repo whose `scripts` links to this checkout, against PATH-free stubs: a mock `claude`
 * (KOVO_DISPATCH_CLAUDE_BIN; safety stop | login prompt | clean-no-commit), a stub `codex` (turn failure | hardware-key
 * gate | clean edit) and a stub `agy` (clean edit). In-process: the walker's same-tier AUTH_MISSING sibling retry,
 * batch cooldown and ladder end against a scripted executor (a healthy remote sibling needs a real ssh node).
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
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { formatAuthMissingAlert } from '../scripts/lib/dispatch-claude-auth.mts'
import * as agy from '../scripts/lib/dispatch-agy.mts'
import * as esc from '../scripts/lib/kovo-dispatch-escalation.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const MODEL = 'claude-opus-5-5'

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function stub(path: string, body: string) {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
}

/** Mock `claude` (stream-json frames after stdin closes): FAKE_CLAUDE = safety | login | clean. */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs')
const M = ${JSON.stringify(MODEL)}
const LOGIN = 'Not logged in · Please run /login'
const mode = process.env.FAKE_CLAUDE
fs.appendFileSync(process.env.FAKE_CLAUDE_LOG, JSON.stringify({ cwd: process.cwd(), mode }) + '\\n')
const init = { type: 'system', subtype: 'init', model: M, session_id: 's' }
const said = { type: 'assistant', message: { model: M, content: [{ type: 'text', text: 'ok' }] } }
const result = (x) => ({ type: 'result', subtype: 'success', is_error: false, result: 'done',
  usage: { input_tokens: 1, output_tokens: 1 }, modelUsage: { [M]: {} }, ...x })
const frames = {
  safety: [init, { ...said, safety_stops: 1 }],
  login: [init, { type: 'assistant', message: { model: '<synthetic>', content: [{ type: 'text', text: LOGIN }] } },
    result({ is_error: true, result: LOGIN, modelUsage: {} })],
  clean: [init, said, result()],
}[mode]
process.stdin.resume().on('end', () => {
  for (const f of frames) process.stdout.write(JSON.stringify(f) + '\\n')
  if (mode === 'safety') setTimeout(() => {}, 15000) // the worker kills on the stop
  if (mode === 'login') process.exitCode = 1
})
`

/** Stub `codex --json` (FAKE_CODEX = turn-failed | hw-key | ok); logs `{ cwd, model }`. */
const CODEX_STUB = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
process.stdin.resume().on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  const mode = process.env.FAKE_CODEX
  fs.appendFileSync(process.env.FAKE_CODEX_LOG, JSON.stringify({ cwd, model: argv[argv.indexOf('-m') + 1] }) + '\\n')
  const fail = (message) => [{ type: 'thread.started', thread_id: 't' }, { type: 'turn.failed', error: { message } }]
  const evs = mode === 'turn-failed' ? fail('usage limit reached for this plan')
    : mode === 'hw-key' ? fail('You are not authenticated with one of your authorized hardware keys')
    : [{ type: 'item.completed', item: { type: 'agent_message', text: 'OK' } }, { type: 'turn.completed', usage: {} }]
  if (mode === 'ok' && argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  for (const e of evs) process.stdout.write(JSON.stringify(e) + '\\n')
})
`

/** Stub `agy -p` (print mode takes the prompt); edits its cwd on an IMPLEMENT brief, logs `{ cwd }`. */
const AGY_STUB = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
const p = argv.find((a) => a.startsWith('--print='))
const prompt = p ? p.slice('--print='.length) : argv[argv.indexOf('-p') + 1]
fs.appendFileSync(process.env.FAKE_AGY_LOG, JSON.stringify({ cwd: process.cwd() }) + '\\n')
if (/(^|\\n)IMPLEMENT TASK/.test(prompt)) fs.writeFileSync(path.join(process.cwd(), 'agy-edit.txt'), 'edit\\n')
process.stdout.write(JSON.stringify({ type: 'result', is_error: false, result: 'GEMINI OK', usage: {} }))
`

function makeRepo(behavior: { claude: string; codex: string }) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-auto-escalate-')))
  tmpRoots.push(root)
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  mkdirSync(repo)
  mkdirSync(bin)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Tidy the README wording.\n')
  stub(join(bin, 'claude'), CLAUDE_STUB)
  stub(join(bin, 'codex'), CODEX_STUB)
  stub(join(bin, 'agy'), AGY_STUB)
  const state = join(root, 'state')
  mkdirSync(state)
  const env: Record<string, string> = {
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_VERBOSE: '1', // asserts mid-run markers past the 2 KB compact-output cap
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
    KOVO_DISPATCH_CODEX_BIN: join(bin, 'codex'),
    KOVO_DISPATCH_AGY_BIN: join(bin, 'agy'),
    FAKE_CLAUDE: behavior.claude,
    FAKE_CODEX: behavior.codex,
    FAKE_CLAUDE_LOG: join(root, 'claude.log'),
    FAKE_CODEX_LOG: join(root, 'codex.log'),
    FAKE_AGY_LOG: join(root, 'agy.log'),
    KOVO_COMPUTE_POOL: 'local',
    // Hermetic Tier 1.5: an operator-provisioned ~/.config/kovo/anthropic-cyber.env must not add the opus-cyber hop.
    KOVO_CYBER_ENV_FILE: join(root, 'no-cyber.env'),
    // --test-isolation=none sets no NODE_TEST_CONTEXT: never share the operator's pool-leases ledger (a saturated
    // host's live leases + each hop's own POOL_COOLDOWN lease would stall every escalation hop at POOL_FLOOR).
    KOVO_POOL_LEASES_OFF: '1',
    KOVO_STATE_DIR: state,
    KOVO_DISPATCH_LOG_DIR: join(state, 'logs'),
    KOVO_DISPATCH_TRANSIENT_RETRY_MS: '0',
    KOVO_DISPATCH_AUTO_FALLBACK: 'none',
    KOVO_WORKER_REGISTRY: '0',
    KOVO_WORKER_MEM_CAP: '0',
    KOVO_TSC_CACHE_DIR: join(root, 'no-tsc-cache'),
    KOVO_TSC_CACHE_FILE: '',
  }
  const calls = (name: 'claude' | 'codex' | 'agy') => {
    const log = join(root, `${name}.log`)
    if (!existsSync(log)) return []
    const lines = readFileSync(log, 'utf8').trim().split('\n')
    return lines.map(l => JSON.parse(l) as { cwd: string; model?: string })
  }
  return { root, repo, env, state, brief: join(root, 'brief.md'), calls }
}

function cli(args: string[], cwd: string, env: Record<string, string>) {
  const r = spawnSync(process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    encoding: 'utf8',
    env: { ...process.env, KOVO_POOL_OFF: '', CI: '', ...env },
    timeout: 60_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, all: `${r.stdout}\n${r.stderr}` }
}

/** Assert `patterns` match `text` in this order. */
function assertInOrder(text: string, patterns: RegExp[]) {
  let at = 0
  for (const re of patterns) {
    const m = re.exec(text.slice(at))
    assert.ok(m, `missing (after offset ${at}): ${re}\n${text}`)
    at += m.index + m[0].length
  }
}

function writeDag(root: string, nodes: unknown[]) {
  const path = join(root, 'dag.json')
  writeFileSync(path, JSON.stringify(nodes))
  return path
}

describe('real-process kovo-dispatch auto-escalation', () => {
  it('a: an Opus exit-42 safety stop walks opus -> sol-fast -> sol-6 -> neon and unblocks the dependent DAG job', () => {
    const { root, repo, env, brief, calls } = makeRepo({ claude: 'safety', codex: 'turn-failed' })
    const marker = join(root, 'dependent-ran')
    const dag = writeDag(root, [
      { stream: 'esc-a', promptFile: brief, model: 'opus' },
      { id: 'after-a', dependsOn: ['esc-a'], cmd: `touch ${JSON.stringify(marker)}` },
    ])
    const r = cli(['--dag', dag, '--pool', 'local', '--hold'], repo, env)
    assert.equal(r.code, 0, r.all)
    assertInOrder(r.stderr, [
      /AUTO_ESCALATE job=esc-a from=opus to=sol-fast reason=genuine-safety-stop/,
      /CODEX_ATTEMPT_RECORDED job=esc-a model=sol-fast exit=1 reason=provider-turn-failed:codex-turn-failed/,
      /AUTO_ESCALATE job=esc-a from=sol-fast to=sol-6 reason=provider-turn-failed:codex-turn-failed/,
      /CODEX_ATTEMPT_RECORDED job=esc-a model=sol-6 exit=1 reason=provider-turn-failed:codex-turn-failed/,
      /AUTO_ESCALATE job=esc-a from=sol-6 to=neon reason=provider-turn-failed:codex-turn-failed/,
      /DAG_DONE id=esc-a exit=0/,
      /DAG_START id=after-a after=esc-a/,
    ])
    assert.ok(existsSync(marker), 'the dependent ran once a tier succeeded')
    assert.match(r.stdout, /esc-a \| implement \| neon \| local \| 0 \| clean/)
    const worktree = calls('claude')[0].cwd
    assert.deepEqual(
      calls('codex').map(c => [c.model, c.cwd]),
      [
        ['gpt-6.2-sol', worktree],
        ['gpt-6-sol', worktree],
      ],
      'every tier reuses the preserved agents/esc-a worktree',
    )
    assert.deepEqual(
      calls('agy').map(c => c.cwd),
      [worktree],
    )
    const handoff = JSON.parse(readFileSync(join(worktree, '.kovo-handoff.json'), 'utf8'))
    assert.equal(handoff.stopKind, 'safety_stop', 'the Opus exit-42 record is kept')
    assert.deepEqual(
      handoff.codexAttempts.map((a: { model: string; exit: number }) => [a.model, a.exit]),
      [
        ['sol-fast', 1],
        ['sol-6', 1],
      ],
      'Tier 2 + Tier 3 failures recorded as the Gemini ladder proof',
    )
    assert.equal(git(repo, 'show', '--format=', '--name-only', 'agents/esc-a'), 'agy-edit.txt')
    assert.equal(git(repo, 'rev-parse', 'HEAD'), git(repo, 'rev-parse', 'main'), 'main untouched')
  })

  it('b: AUTH_MISSING alerts, cools the node, tries the same tier on siblings, then falls forward', () => {
    const { root, repo, env, brief, calls } = makeRepo({ claude: 'login', codex: 'ok' })
    // kw-a: a configured headless sibling whose ssh probe fails (and a temp repo never ships HEAD to it).
    const ssh = join(root, 'ssh-shim')
    stub(ssh, '#!/usr/bin/env bash\nexit 255\n')
    const remoteEnv = { ...env, KOVO_COMPUTE_POOL: 'local,kw-a', KOVO_SSH_BIN: ssh }
    const args = ['--stream', 'esc-b', '--prompt-file', brief, '--model', 'opus', '--pool', 'auto']
    const r = cli([...args, '--hold'], repo, remoteEnv)
    assert.equal(r.code, 0, r.all)
    assertInOrder(r.stderr, [
      new RegExp(
        formatAuthMissingAlert({ node: 'local', model: 'opus' }).replace(/[[\]]/g, '\\$&'),
      ),
      /AUTH_MISSING_SIBLING_RETRY job=esc-b model=opus pool=remote nodes=kw-a/,
      /AUTH_MISSING_SIBLING_SKIPPED job=esc-b pool=remote reason=/,
      /AUTH_MISSING_NO_SIBLING job=esc-b model=opus cooled=local/,
      /AUTO_ESCALATE job=esc-b from=opus to=sol-fast reason=auth-missing/,
    ])
    assert.equal(
      calls('claude').length,
      1,
      'the cooled local node never re-runs the logged-out tier',
    )
    assert.match(r.stdout, /esc-b \| implement \| sol-fast \| local \| 0 \| clean/)
    assert.equal(git(repo, 'show', '--format=', '--name-only', 'agents/esc-b'), 'codex-edit.txt')
  })

  it('c: a codex hardware-key gate alerts CODEX_HW_KEY_ALERT; without an Opus exit-42 handoff neon is refused', () => {
    const { repo, env, brief, calls } = makeRepo({ claude: 'clean', codex: 'hw-key' })
    const args = ['--stream', 'esc-c', '--prompt-file', brief, '--model', 'sol-fast']
    const r = cli([...args, '--pool', 'local', '--hold'], repo, env)
    assert.notEqual(r.code, 0, r.all)
    assertInOrder(r.stderr, [
      /CODEX_ATTEMPT_UNRECORDED job=esc-c model=sol-fast exit=1 reason=hardware-key-gate why=handoff-missing/,
      /CODEX_HW_KEY_ALERT node=local model=sol-fast action=reauth_local/,
      /AUTO_ESCALATE job=esc-c from=sol-fast to=sol-6 reason=hardware-key-gate/,
      /CODEX_HW_KEY_ALERT node=local model=sol-6 action=reauth_local/,
      /AUTO_ESCALATE job=esc-c from=sol-6 to=neon reason=hardware-key-gate/,
      /AUTO_ESCALATE_STOP job=esc-c model=neon reason=plan-failed \(GEMINI_LADDER_SKIP_REFUSED: esc-c: /,
    ])
    assert.equal(calls('claude').length, 0, 'a sol-fast job starts at its own rung, never Opus')
    assert.equal(calls('agy').length, 0, 'Gemini never ran without the exit-42 + Codex proof')
  })

  it('d: an ordinary worker failure (exit 1 no-commits) never escalates and still skips its dependents', () => {
    const { root, repo, env, brief, calls } = makeRepo({ claude: 'clean', codex: 'ok' })
    const marker = join(root, 'dependent-ran')
    const dag = writeDag(root, [
      { stream: 'esc-d', promptFile: brief, model: 'opus' },
      { id: 'after-d', dependsOn: ['esc-d'], cmd: `touch ${JSON.stringify(marker)}` },
    ])
    const r = cli(['--dag', dag, '--pool', 'local', '--hold'], repo, env)
    assert.equal(r.code, 1, r.all)
    assert.match(r.stdout, /esc-d \| implement \| opus \| local \| 1 \| no-commits/)
    assert.match(r.stderr, /DAG_SKIP id=after-d reason=upstream-failed upstream=esc-d/)
    assert.doesNotMatch(r.all, /AUTO_ESCALATE/)
    assert.equal(calls('codex').length + calls('agy').length, 0)
    assert.equal(existsSync(marker), false)
  })

  it('e: a quota-gated (exit 3) Opus job falls forward to sol-fast; --no-auto-escalate keeps exit 3', () => {
    const { repo, env, state, brief, calls } = makeRepo({ claude: 'clean', codex: 'ok' })
    writeFileSync(join(state, 'usage-quota.json'), 'not json') // unreadable snapshot fails closed: r305 lane only
    const args = ['--stream', 'esc-e', '--prompt-file', brief, '--model', 'opus', '--pool', 'local']
    const off = cli([...args, '--hold', '--no-auto-escalate'], repo, env)
    assert.equal(off.code, 3, off.all)
    assert.doesNotMatch(off.all, /AUTO_ESCALATE/)
    const on = cli([...args, '--hold'], repo, env)
    assert.equal(on.code, 0, on.all)
    assertInOrder(on.stderr, [
      /QUOTA_GATED job=esc-e/,
      /AUTO_ESCALATE job=esc-e from=opus to=sol-fast reason=quota-gated/,
    ])
    assert.equal(calls('claude').length, 0, 'a quota-gated job never spawns claude')
    assert.match(on.stdout, /esc-e \| implement \| sol-fast \| local \| 0 \| clean/)
  })
})

type Row = {
  stream: string
  model?: string
  node?: string | null
  exit: number
  detail?: string | null
}

/** Scripted executor: each call returns the next row for the job's model + node set. */
function scripted(
  outcomes: Array<(job: { model: string }, nodes: string[] | null) => Partial<Row>>,
) {
  const seen: Array<{ model: string; pool: string; nodes: string[] | null }> = []
  const lines: string[] = []
  const registry = [{ name: 'local', local: true }, { name: 'kw-a' }, { name: 'kw-b' }]
  const run = esc.createAutoEscalation({
    execute: async (_plan, opts, deps) => {
      const job = opts.jobs[0]
      const nodes = deps.poolNodes ? deps.poolNodes.map(n => n.name) : null
      seen.push({ model: job.model, pool: opts.pool, nodes })
      const next = outcomes.shift()
      assert.ok(next, `unexpected extra dispatch of ${job.model}`)
      const row = {
        stream: job.stream,
        model: job.model,
        node: 'local',
        exit: 0,
        ...next(job, nodes),
      }
      return { exitCode: row.exit, rows: [row] }
    },
    planFor: opts => ({
      jobs: opts.jobs.map(j => ({ stream: j.stream, placement: { pinnedLocal: null } })),
    }),
    registry: () => registry,
    handoffPath: () => null,
    cyberReady: () => false,
    say: l => lines.push(l),
  })
  const job = (model: string, extra = {}) => ({
    stream: 's',
    model,
    mode: 'implement',
    promptFile: '/dev/null',
    ...extra,
  })
  const dispatch = (model: string, extra = {}) => {
    const opts = { jobs: [job(model, extra)], pool: 'auto' }
    return run({ jobs: [] }, opts, {})
  }
  return { dispatch, seen, lines }
}

describe('escalation walker (in-process, scripted executor)', () => {
  it('AUTH_MISSING retries the same tier on a healthy sibling first; the cooled node stays out for the run', async () => {
    const authMissing = { exit: 77, node: 'kw-a' }
    const s = scripted([() => authMissing, () => ({ node: 'kw-b' }), () => ({})])
    const first = await s.dispatch('opus')
    assert.equal(first.exitCode, 0)
    assert.equal(first.rows[0].model, 'opus', 'no tier change when a sibling is healthy')
    assert.deepEqual(s.seen.slice(0, 2), [
      { model: 'opus', pool: 'auto', nodes: null },
      { model: 'opus', pool: 'remote', nodes: ['kw-b'] },
    ])
    assert.ok(s.lines.includes(formatAuthMissingAlert({ node: 'kw-a', model: 'opus' })))
    assert.ok(!s.lines.some(l => l.includes('AUTO_ESCALATE')))
    await s.dispatch('opus') // a later DAG node of the same run
    assert.deepEqual(s.seen[2].nodes, ['local', 'kw-b'], 'kw-a stays cooled for the batch')
  })

  it('every sibling logged out too: each is cooled, then the job falls forward one tier', async () => {
    const s = scripted([
      () => ({ exit: 77, node: 'kw-a' }),
      () => ({ exit: 77, node: 'kw-b' }),
      () => ({ exit: 77, node: 'local' }),
      () => ({}),
    ])
    const res = await s.dispatch('opus')
    assert.equal(res.exitCode, 0)
    assert.deepEqual(
      s.seen.map(x => [x.model, x.pool]),
      [
        ['opus', 'auto'],
        ['opus', 'remote'],
        ['opus', 'local'],
        ['sol-fast', 'auto'],
      ],
    )
    assert.ok(
      s.lines.some(l => /AUTH_MISSING_NO_SIBLING job=s model=opus cooled=kw-a,kw-b,local/.test(l)),
    )
    assert.ok(
      s.lines.includes(
        '[kovo-dispatch] AUTO_ESCALATE job=s from=opus to=sol-fast reason=auth-missing',
      ),
    )
  })

  it('opt-outs and non-implement modes never escalate; the ladder ends at opencode (local)', async () => {
    const handoff = { exit: 42 }
    for (const extra of [{ autoEscalate: false }, { mode: 'review' }, { mode: 'research' }]) {
      const s = scripted([() => handoff])
      assert.equal((await s.dispatch('opus', extra)).exitCode, 42)
      assert.equal(s.seen.length, 1)
    }
    const end = scripted([() => handoff, () => handoff])
    const res = await end.dispatch('neon')
    assert.equal(res.exitCode, 42)
    assert.deepEqual(end.seen.at(-1), { model: 'opencode', pool: 'local', nodes: null })
    assert.ok(
      end.lines.some(l => /AUTO_ESCALATE_STOP job=s model=opencode .*ladder-exhausted/.test(l)),
    )
    const off = scripted([() => handoff])
    assert.equal((await off.dispatch('fable')).exitCode, 42)
    assert.ok(
      off.lines.some(l => /AUTO_ESCALATE_STOP job=s model=fable .*off-ladder-model/.test(l)),
    )
  })

  it('classifies only structured provider-side codes; gate / code failures stay ordinary', () => {
    const classify = (row: Row, log = '', verdict = 'genuine-safety-stop') =>
      esc.classifyEscalationTrigger(row, { handoffVerdict: () => verdict, logText: () => log })
    const done = (reason: string, status = 'error') =>
      `[dispatch-codex] DONE status=${status} exit=1 backend=codex mode=implement reason=${reason} log=-`
    assert.deepEqual(classify({ stream: 's', exit: 42 }, '', 'fallback-credit'), {
      kind: 'fall-forward',
      reason: 'provider-capacity',
    })
    assert.equal(
      classify({ stream: 's', exit: 3, detail: 'quota-gated:r305_only' }).kind,
      'fall-forward',
    )
    assert.equal(classify({ stream: 's', exit: 3, detail: 'pool-wait' }).kind, 'none')
    assert.equal(classify({ stream: 's', exit: 77 }).kind, 'auth-missing')
    assert.equal(
      classify({ stream: 's', exit: 1 }, done('codex-turn-failed:hardware_key_gate')).kind,
      'hardware-key-gate',
    )
    assert.equal(classify({ stream: 's', exit: 1 }, done('requires_codex')).kind, 'fall-forward')
    for (const ordinary of ['codex-commit:git-add-failed', 'codex-stdin:EPIPE', 'aborted']) {
      assert.equal(classify({ stream: 's', exit: 1 }, done(ordinary)).kind, 'none', ordinary)
    }
    assert.equal(classify({ stream: 's', exit: 1, detail: 'merge-failed' }).kind, 'none')
    assert.equal(classify({ stream: 's', exit: 0 }, done('codex-turn-failed')).kind, 'none')
    assert.equal(esc.nextLadderModel('sol-fast'), 'sol-6')
    assert.equal(esc.nextLadderModel('opencode'), null)
    assert.equal(
      esc.escalatedJob({ stream: 's', model: 'sol-6', mode: 'implement' }, 'neon')
        .allowGeminiImplement,
      undefined,
      'escalation never grants the Gemini opt-in: the recorded Codex proof admits neon',
    )
    assert.deepEqual(esc.AUTO_ESCALATE_LADDER, ['opus', 'sol-fast', 'sol-6', 'neon', 'opencode'])
  })

  it('the opus -> sol-fast -> sol-6 -> neon walk appends each failed Codex rung to the exit-42 handoff', async () => {
    const wt = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-esc-proof-')))
    tmpRoots.push(wt)
    const path = join(wt, '.kovo-handoff.json')
    const stop = { schemaVersion: 2, stopKind: 'safety_stop', safetyStops: 1, modelMismatch: 0 }
    writeFileSync(path, JSON.stringify(stop))
    const lines: string[] = []
    const seen: string[] = []
    const failed =
      '[dispatch-codex] DONE status=error exit=1 backend=codex reason=codex-turn-failed'
    const run = esc.createAutoEscalation({
      execute: async (_plan, opts) => {
        const job = opts.jobs[0]
        seen.push(job.model)
        if (job.model === 'neon') {
          const refusal = agy.geminiDispatchRefusal(job, wt, null)
          assert.equal(refusal, null, 'neon admitted by the recorded proof')
        }
        const exit = job.model === 'opus' ? 42 : job.model === 'neon' ? 0 : 1
        const log = join(wt, `${job.model}.log`)
        writeFileSync(log, exit === 1 ? failed : '')
        return { exitCode: exit, rows: [{ stream: job.stream, model: job.model, exit, log }] }
      },
      planFor: opts => ({ jobs: opts.jobs.map(j => ({ stream: j.stream })) }),
      registry: () => [{ name: 'local', local: true }],
      handoffPath: () => path,
      cyberReady: () => false,
      say: l => lines.push(l),
    })
    const neon = { stream: 's', mode: 'implement', model: 'neon' }
    assert.match(String(agy.geminiDispatchRefusal(neon, wt, null)), /codex-attempts-missing/)
    const job = { stream: 's', model: 'opus', mode: 'implement', promptFile: '/dev/null' }
    const res = await run({ jobs: [] }, { jobs: [job], pool: 'local' }, {})
    assert.equal(res.exitCode, 0)
    assert.deepEqual(seen, ['opus', 'sol-fast', 'sol-6', 'neon'])
    const record = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(record.stopKind, 'safety_stop')
    assert.deepEqual(
      record.codexAttempts.map((a: Record<string, unknown>) => [a.model, a.exit, a.reason]),
      [
        ['sol-fast', 1, 'provider-turn-failed:codex-turn-failed'],
        ['sol-6', 1, 'provider-turn-failed:codex-turn-failed'],
      ],
    )
    assert.ok(record.codexAttempts.every((a: { ts: string }) => !Number.isNaN(Date.parse(a.ts))))
    assert.equal(lines.filter(l => l.includes('CODEX_ATTEMPT_RECORDED')).length, 2)
  })
})
