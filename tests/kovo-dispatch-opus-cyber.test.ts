/**
 * Tier-1.5 cyber-verified Claude proxy (`--model opus-cyber|fable-cyber`) — Rung 1, zero live LLM calls.
 *
 * Real-process: `node scripts/kovo-dispatch.mjs` (worker-exec + run-batch + wt-new.sh + dispatch-worker run for real)
 * in a temp repo whose `scripts` links to this checkout, against a mock `claude` (KOVO_DISPATCH_CLAUDE_BIN) that logs
 * the `--model` it got and which ANTHROPIC_* custody vars reached it, a stub `codex` (sol-fast edits), and a temp
 * KOVO_CYBER_ENV_FILE. The pool-sync custody script runs for real under `sh` with a temp remote HOME.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type CyberState = { digest: string | null; mode: string | null; error: string | null }
type PoolSyncCyber = {
  buildCyberEnvScript(mode: 'check' | 'apply'): string
  parseCyberEnvState(stdout: string): CyberState
  readLocalCyberEnv(env: Record<string, string>): { b64: string; digest: string } | null
}
const poolSync = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')).href
)) as PoolSyncCyber
const { buildCyberEnvScript, parseCyberEnvState, readLocalCyberEnv } = poolSync
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const FAKE_URL = 'http://127.0.0.1:9/cyber-proxy'
const FAKE_KEY = 'sk-cyber-canary-0123456789'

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

/** Mock `claude`: FAKE_CLAUDE (no proxy env) / FAKE_CLAUDE_CYBER (proxy env) = clean | safety | edit | ratelimit. */
const CLAUDE_STUB = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
const alias = argv[argv.indexOf('--model') + 1]
const M = alias.startsWith('claude-') ? alias : alias === 'fable' ? 'claude-fable-5-2' : 'claude-opus-5-5'
const cyber = Boolean(process.env.ANTHROPIC_BASE_URL)
const mode = cyber ? process.env.FAKE_CLAUDE_CYBER : process.env.FAKE_CLAUDE
fs.appendFileSync(process.env.FAKE_CLAUDE_LOG, JSON.stringify({ cwd: process.cwd(), mode, alias,
  baseUrl: process.env.ANTHROPIC_BASE_URL ?? null, apiKey: process.env.ANTHROPIC_API_KEY ?? null,
  authToken: process.env.ANTHROPIC_AUTH_TOKEN ?? null }) + '\\n')
const init = { type: 'system', subtype: 'init', model: M, session_id: 's' }
const said = { type: 'assistant', message: { model: M, content: [{ type: 'text', text: 'ok' }] } }
const result = (x) => ({ type: 'result', subtype: 'success', is_error: false, result: 'done',
  usage: { input_tokens: 1, output_tokens: 1 }, modelUsage: { [M]: {} }, ...x })
const limited = 'API Error: 429 {"type":"error","error":{"type":"rate_limit_error"}}'
const frames = {
  clean: [init, said, result()],
  edit: [init, said, result()],
  safety: [init, { ...said, safety_stops: 1 }],
  ratelimit: [init, result({ subtype: 'error_during_execution', is_error: true, result: limited, modelUsage: {} })],
}[mode]
process.stdin.resume().on('end', () => {
  if (mode === 'edit') {
    fs.writeFileSync(path.join(process.cwd(), 'cyber-edit.txt'), 'edit\\n')
    const git = (...a) => require('node:child_process').execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    git('add', 'cyber-edit.txt')
    git('commit', '-q', '-m', 'cyber edit')
  }
  for (const f of frames) process.stdout.write(JSON.stringify(f) + '\\n')
  if (mode === 'safety') setTimeout(() => {}, 15000) // the worker kills on the stop
  if (mode === 'ratelimit') process.exitCode = 1
})
`

/** Stub `codex --json`: a clean sol-fast turn that edits its cwd; logs `{ cwd, model }`. */
const CODEX_STUB = `#!/usr/bin/env node
const fs = require('node:fs'); const path = require('node:path')
const argv = process.argv.slice(2)
process.stdin.resume().on('end', () => {
  const cwd = argv[argv.indexOf('-C') + 1]
  fs.appendFileSync(process.env.FAKE_CODEX_LOG, JSON.stringify({ cwd, model: argv[argv.indexOf('-m') + 1] }) + '\\n')
  if (argv.includes('--yolo')) fs.writeFileSync(path.join(cwd, 'codex-edit.txt'), 'edit\\n')
  const evs = [{ type: 'item.completed', item: { type: 'agent_message', text: 'OK' } }, { type: 'turn.completed', usage: {} }]
  for (const e of evs) process.stdout.write(JSON.stringify(e) + '\\n')
})
`

type ClaudeCall = {
  cwd: string
  mode: string
  alias: string
  baseUrl: string | null
  apiKey: string | null
  authToken: string | null
}

function makeRepo(behavior: { claude: string; cyber: string; cyberEnv: string | null }) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-cyproxy-')))
  tmpRoots.push(root)
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  mkdirSync(repo)
  mkdirSync(bin)
  makeFixtureRepo('empty-main', { repo })
  writeFileSync(join(repo, 'README.md'), 'x\n')
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(root, 'brief.md'), 'Tidy the README wording.\n')
  stub(join(bin, 'claude'), CLAUDE_STUB)
  stub(join(bin, 'codex'), CODEX_STUB)
  const cyberEnvFile = join(root, 'anthropic-cyber.env')
  if (behavior.cyberEnv !== null) writeFileSync(cyberEnvFile, behavior.cyberEnv, { mode: 0o600 })
  const state = join(root, 'state')
  mkdirSync(state)
  const env: Record<string, string> = {
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude'),
    KOVO_DISPATCH_CODEX_BIN: join(bin, 'codex'),
    KOVO_CYBER_ENV_FILE: cyberEnvFile,
    // A host login token must never shadow the proxy key in a cyber child (nor reach it at all).
    ANTHROPIC_AUTH_TOKEN: 'host-login-token',
    FAKE_CLAUDE: behavior.claude,
    FAKE_CLAUDE_CYBER: behavior.cyber,
    FAKE_CLAUDE_LOG: join(root, 'claude.log'),
    FAKE_CODEX_LOG: join(root, 'codex.log'),
    KOVO_COMPUTE_POOL: 'local',
    // Fixed `local` probe: run-batch placement never reads the gate host's live load / PSI (or reaps its orphans).
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: IDLE_PROBE }),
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
  const read = <T>(name: string): T[] => {
    const log = join(root, name)
    if (!existsSync(log)) return []
    return readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as T)
  }
  return {
    repo,
    env,
    state,
    brief: join(root, 'brief.md'),
    claude: () => read<ClaudeCall>('claude.log'),
    codex: () => read<{ cwd: string; model: string }>('codex.log'),
  }
}

/** Real dispatcher child (async, so the concurrent describes overlap independent cases). */
async function cli(t: TestContext, args: string[], cwd: string, env: Record<string, string>) {
  const base: Record<string, string | undefined> = { ...process.env, KOVO_POOL_OFF: '', CI: '' }
  for (const k of [
    'ANTHROPIC_BASE_URL',
    'ANTHROPIC_API_KEY',
    'KOVO_CYBER_OPUS_MODEL',
    'KOVO_CYBER_FABLE_MODEL',
  ])
    delete base[k]
  const r = await spawnAsync(t, process.execPath, [KOVO_DISPATCH, ...args], {
    cwd,
    env: { ...base, ...env },
    signal: t.signal, // the case budget is the only clock: a contended host slows the chain, never kills it early
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, all: `${r.stdout}\n${r.stderr}` }
}

const CYBER_ENV = `export ANTHROPIC_BASE_URL="${FAKE_URL}"\nexport ANTHROPIC_API_KEY='${FAKE_KEY}'\n`
const FAKE_TOKEN = 'cyber-bearer-canary-9876543210'
/** Bearer-token custody (the proxy's ANTHROPIC_AUTH_TOKEN form, no ANTHROPIC_API_KEY). */
const CYBER_TOKEN_ENV = `ANTHROPIC_BASE_URL=${FAKE_URL}\nexport ANTHROPIC_AUTH_TOKEN="${FAKE_TOKEN}"\n`
const review = (stream: string, brief: string, model: string) => [
  '--stream',
  stream,
  '--prompt-file',
  brief,
  '--mode',
  'review',
  '--model',
  model,
  '--pool',
  'local',
]
const implement = (stream: string, brief: string, model: string) => [
  ...['--stream', stream, '--prompt-file', brief, '--model', model, '--pool', 'local', '--hold'],
]

// Every dispatch owns its temp repo, env file, state, logs, and stream names; cli() never mutates process.env, so
// every case overlaps under one concurrent parent, and b / h overlap their default and pinned runs (Promise.all):
// a case's critical path is one dispatch chain, not two serial ones, under gate CPU contention.
describe('real-process kovo-dispatch cyber hops', { concurrency: true }, () => {
  describe('real-process kovo-dispatch --model opus-cyber', { concurrency: true }, () => {
    it('b: --model opus-cyber loads the file, pins KOVO_CYBER_OPUS_MODEL (default claude-opus-5-5), never logs the key', async t => {
      const pinned = 'claude-opus-5-5-cyber-canary'
      const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_ENV })
      const pinEnv = `${CYBER_ENV}KOVO_CYBER_OPUS_MODEL=${pinned}\n`
      const pin = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: pinEnv })
      const [r, again] = await Promise.all([
        cli(t, review('cy-b', fx.brief, 'opus-cyber'), fx.repo, fx.env),
        cli(t, review('cy-b2', pin.brief, 'opus-cyber'), pin.repo, pin.env),
      ])
      assert.equal(r.code, 0, r.all)
      assert.equal(again.code, 0, again.all)
      assert.deepEqual(
        [...fx.claude(), ...pin.claude()].map(c => [c.alias, c.baseUrl, c.apiKey, c.authToken]),
        [
          ['claude-opus-5-5', FAKE_URL, FAKE_KEY, null],
          [pinned, FAKE_URL, FAKE_KEY, null],
        ],
      )
      for (const out of [r.all, again.all])
        assert.ok(!out.includes(FAKE_KEY), 'the proxy key is never printed')
      const logs = spawnSync('grep', ['-rl', FAKE_KEY, fx.state, pin.state], { encoding: 'utf8' })
      assert.equal(logs.stdout.trim(), '', 'no worker log holds the proxy key')
    })

    it('d2: an empty cyber env file (cyber-env-missing) falls through to sol-fast', async t => {
      const missing = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: '' })
      const m = await cli(
        t,
        implement('cy-d2', missing.brief, 'opus-cyber'),
        missing.repo,
        missing.env,
      )
      assert.equal(m.code, 0, m.all)
      const logs = spawnSync('grep', ['-rh', 'reason=cyber-env-missing', missing.state], {
        encoding: 'utf8',
      })
      assert.match(
        logs.stdout,
        /\[kovo-dispatch\] DONE status=failed exit=1 .*reason=cyber-env-missing/,
      )
      assert.match(
        m.stderr,
        /AUTO_ESCALATE job=cy-d2 from=opus-cyber to=sol-fast reason=cyber-env-missing/,
      )
      assert.equal(missing.claude().length, 0, 'an empty cyber env file never spawns claude')
      assert.match(m.stdout, /cy-d2 \| implement \| sol-fast \| local \| 0 \| clean/)
    })
  })

  describe('real-process kovo-dispatch --model fable-cyber', { concurrency: true }, () => {
    it('h: --model fable-cyber takes ANTHROPIC_AUTH_TOKEN custody, pins KOVO_CYBER_FABLE_MODEL, never logs it', async t => {
      const pinned = 'claude-fable-5-2-cyber-canary'
      const pins = `KOVO_CYBER_OPUS_MODEL=claude-opus-5-5-wrong\nKOVO_CYBER_FABLE_MODEL=${pinned}\n`
      const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_TOKEN_ENV })
      const pin = makeRepo({
        claude: 'clean',
        cyber: 'clean',
        cyberEnv: `${CYBER_TOKEN_ENV}${pins}`,
      })
      const [r, again] = await Promise.all([
        cli(t, review('fc-h', fx.brief, 'fable-cyber'), fx.repo, fx.env),
        cli(t, review('fc-h2', pin.brief, 'fable-cyber'), pin.repo, pin.env),
      ])
      assert.equal(r.code, 0, r.all)
      assert.equal(again.code, 0, again.all)
      assert.deepEqual(
        [...fx.claude(), ...pin.claude()].map(c => [c.alias, c.baseUrl, c.apiKey, c.authToken]),
        [
          ['claude-fable-5-2', FAKE_URL, null, FAKE_TOKEN],
          [pinned, FAKE_URL, null, FAKE_TOKEN],
        ],
      )
      for (const out of [r.all, again.all])
        assert.ok(!out.includes(FAKE_TOKEN), 'the proxy token is never printed')
      const logs = spawnSync('grep', ['-rl', FAKE_TOKEN, fx.state, pin.state], { encoding: 'utf8' })
      assert.equal(logs.stdout.trim(), '', 'no worker log holds the proxy token')
    })
  })
})

describe('kovo-pool-sync opus-cyber env custody (real sh)', () => {
  it('digest probe is key-free; apply writes 0600 via stdin only; a re-probe converges', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-cyber-sync-')))
    tmpRoots.push(root)
    const src = join(root, 'local.env')
    writeFileSync(src, CYBER_ENV, { mode: 0o600 })
    assert.equal(readLocalCyberEnv({ KOVO_CYBER_ENV_FILE: join(root, 'nope.env') }), null)
    const local = readLocalCyberEnv({ KOVO_CYBER_ENV_FILE: src })
    assert.ok(local)
    assert.equal(local.digest, createHash('sha256').update(CYBER_ENV).digest('hex'))
    const remoteHome = join(root, 'remote-home')
    mkdirSync(remoteHome)
    const sh = (mode: 'check' | 'apply', input?: string) => {
      const script = buildCyberEnvScript(mode)
      assert.ok(!script.includes(FAKE_KEY) && !script.includes(local.b64), 'keys never ride argv')
      const r = spawnSync('sh', ['-c', script], {
        env: { PATH: process.env.PATH, HOME: remoteHome },
        input,
      })
      assert.equal(r.status, 0, String(r.stderr))
      assert.ok(!String(r.stdout).includes(FAKE_KEY))
      return parseCyberEnvState(String(r.stdout))
    }
    assert.deepEqual(sh('check'), { digest: null, mode: null, error: null })
    assert.deepEqual(sh('apply', local.b64), { digest: local.digest, mode: '600', error: null })
    const written = join(remoteHome, '.config', 'kovo', 'anthropic-cyber.env')
    assert.equal(readFileSync(written, 'utf8'), CYBER_ENV)
    assert.equal(statSync(written).mode & 0o777, 0o600)
    assert.deepEqual(sh('check'), { digest: local.digest, mode: '600', error: null })
  })
})
