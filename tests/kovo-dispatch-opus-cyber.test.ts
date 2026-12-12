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
  git(repo, 'init', '-q', '-b', 'main')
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
    timeout: 60_000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr, all: `${r.stdout}\n${r.stderr}` }
}

function assertInOrder(text: string, patterns: RegExp[]) {
  let at = 0
  for (const re of patterns) {
    const m = re.exec(text.slice(at))
    assert.ok(m, `missing (after offset ${at}): ${re}\n${text}`)
    at += m.index + m[0].length
  }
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

// Every case owns its temp repo, state, logs, and stream names; await cli(t, ) never mutates process.env.
describe('real-process kovo-dispatch --model opus-cyber', { concurrency: true }, () => {
  it('a: regular opus never loads the cyber env file nor its proxy credentials', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_ENV })
    const r = await cli(t, review('cy-a', fx.brief, 'opus'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    const [call] = fx.claude()
    assert.deepEqual([call.alias, call.baseUrl, call.apiKey], ['opus', null, null])
    assert.equal(call.authToken, 'host-login-token', 'plain opus keeps the host login untouched')
  })

  it('b: --model opus-cyber loads the file, pins KOVO_CYBER_OPUS_MODEL (default claude-opus-5-5), never logs the key', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_ENV })
    const r = await cli(t, review('cy-b', fx.brief, 'opus-cyber'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    const pinned = 'claude-opus-5-5-cyber-canary'
    writeFileSync(fx.env.KOVO_CYBER_ENV_FILE, `${CYBER_ENV}KOVO_CYBER_OPUS_MODEL=${pinned}\n`)
    const again = await cli(t, review('cy-b2', fx.brief, 'opus-cyber'), fx.repo, fx.env)
    assert.equal(again.code, 0, again.all)
    const calls = fx.claude()
    assert.deepEqual(
      calls.map(c => [c.alias, c.baseUrl, c.apiKey, c.authToken]),
      [
        ['claude-opus-5-5', FAKE_URL, FAKE_KEY, null],
        [pinned, FAKE_URL, FAKE_KEY, null],
      ],
    )
    for (const out of [r.all, again.all])
      assert.ok(!out.includes(FAKE_KEY), 'the proxy key is never printed')
    const logs = spawnSync('grep', ['-rl', FAKE_KEY, fx.state], { encoding: 'utf8' })
    assert.equal(logs.stdout.trim(), '', 'no worker log holds the proxy key')
  })

  it('c: an opus genuine safety stop hops to opus-cyber only when the cyber env exists', async t => {
    const fx = makeRepo({ claude: 'safety', cyber: 'edit', cyberEnv: CYBER_ENV })
    const r = await cli(t, implement('cy-c', fx.brief, 'opus'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    assert.match(
      r.stderr,
      /AUTO_ESCALATE job=cy-c from=opus to=opus-cyber reason=genuine-safety-stop/,
    )
    assert.doesNotMatch(r.all, /to=sol-fast/)
    assert.match(r.stdout, /cy-c \| implement \| opus-cyber \| local \| 0 \| clean/)
    assert.deepEqual(
      fx.claude().map(c => [c.alias, c.baseUrl]),
      [
        ['opus', null],
        ['claude-opus-5-5', FAKE_URL],
      ],
    )
    assert.equal(git(fx.repo, 'show', '--format=', '--name-only', 'agents/cy-c'), 'cyber-edit.txt')

    const absent = makeRepo({ claude: 'safety', cyber: 'edit', cyberEnv: null })
    const s = await cli(t, implement('cy-c2', absent.brief, 'opus'), absent.repo, absent.env)
    assert.equal(s.code, 0, s.all)
    assert.match(
      s.stderr,
      /AUTO_ESCALATE job=cy-c2 from=opus to=sol-fast reason=genuine-safety-stop/,
    )
    assert.doesNotMatch(s.all, /opus-cyber/)
    assert.equal(absent.claude().length, 1)
    assert.deepEqual(
      absent.codex().map(c => c.model),
      ['gpt-6.2-sol'],
    )
  })

  it('d: opus-cyber 429 and cyber-env-missing fall through to sol-fast', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'ratelimit', cyberEnv: CYBER_ENV })
    const r = await cli(t, implement('cy-d', fx.brief, 'opus-cyber'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    assert.match(r.stderr, /AUTO_ESCALATE job=cy-d from=opus-cyber to=sol-fast reason=/)
    assert.match(r.stdout, /cy-d \| implement \| sol-fast \| local \| 0 \| clean/)
    assert.ok(fx.claude().every(c => c.baseUrl === FAKE_URL))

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

  it('e: a quota-gated (exit 3) opus job skips opus-cyber straight to sol-fast', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'edit', cyberEnv: CYBER_ENV })
    writeFileSync(join(fx.state, 'usage-quota.json'), 'not json') // fails closed: r305 lane only
    const r = await cli(t, implement('cy-e', fx.brief, 'opus'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    assert.match(r.stderr, /AUTO_ESCALATE job=cy-e from=opus to=sol-fast reason=quota-gated/)
    assert.doesNotMatch(r.all, /opus-cyber/)
    assert.equal(fx.claude().length, 0)
  })

  it('f: an Opus review takes only the cyber hop; an opus-cyber review stop never reaches codex', async t => {
    const fx = makeRepo({ claude: 'safety', cyber: 'safety', cyberEnv: CYBER_ENV })
    const r = await cli(t, review('cy-f', fx.brief, 'opus'), fx.repo, fx.env)
    assert.equal(r.code, 42, r.all)
    assertInOrder(r.stderr, [
      /AUTO_ESCALATE job=cy-f from=opus to=opus-cyber reason=genuine-safety-stop/,
      /AUTO_ESCALATE_STOP job=cy-f model=opus-cyber reason=genuine-safety-stop \(review-opus-only\)/,
    ])
    assert.equal(fx.codex().length, 0, 'Codex never reviews')
  })
})

describe('real-process kovo-dispatch --model fable-cyber', { concurrency: true }, () => {
  it('g: regular fable never loads the cyber env file nor its proxy credentials', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_TOKEN_ENV })
    const r = await cli(t, review('fc-g', fx.brief, 'fable'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    const [call] = fx.claude()
    assert.deepEqual(
      [call.alias, call.baseUrl, call.apiKey, call.authToken],
      ['fable', null, null, 'host-login-token'],
    )
  })

  it('h: --model fable-cyber takes ANTHROPIC_AUTH_TOKEN custody, pins KOVO_CYBER_FABLE_MODEL, never logs it', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'clean', cyberEnv: CYBER_TOKEN_ENV })
    const r = await cli(t, review('fc-h', fx.brief, 'fable-cyber'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    const pinned = 'claude-fable-5-2-cyber-canary'
    const pins = `KOVO_CYBER_OPUS_MODEL=claude-opus-5-5-wrong\nKOVO_CYBER_FABLE_MODEL=${pinned}\n`
    writeFileSync(fx.env.KOVO_CYBER_ENV_FILE, `${CYBER_TOKEN_ENV}${pins}`)
    const again = await cli(t, review('fc-h2', fx.brief, 'fable-cyber'), fx.repo, fx.env)
    assert.equal(again.code, 0, again.all)
    assert.deepEqual(
      fx.claude().map(c => [c.alias, c.baseUrl, c.apiKey, c.authToken]),
      [
        ['claude-fable-5-2', FAKE_URL, null, FAKE_TOKEN],
        [pinned, FAKE_URL, null, FAKE_TOKEN],
      ],
    )
    for (const out of [r.all, again.all])
      assert.ok(!out.includes(FAKE_TOKEN), 'the proxy token is never printed')
    const logs = spawnSync('grep', ['-rl', FAKE_TOKEN, fx.state], { encoding: 'utf8' })
    assert.equal(logs.stdout.trim(), '', 'no worker log holds the proxy token')
  })

  it('i: a fable genuine safety stop hops to fable-cyber only when the cyber env exists', async t => {
    const fx = makeRepo({ claude: 'safety', cyber: 'edit', cyberEnv: CYBER_TOKEN_ENV })
    const r = await cli(t, implement('fc-i', fx.brief, 'fable'), fx.repo, fx.env)
    assert.equal(r.code, 0, r.all)
    assert.match(
      r.stderr,
      /AUTO_ESCALATE job=fc-i from=fable to=fable-cyber reason=genuine-safety-stop/,
    )
    assert.match(r.stdout, /fc-i \| implement \| fable-cyber \| local \| 0 \| clean/)
    assert.deepEqual(
      fx.claude().map(c => [c.alias, c.baseUrl]),
      [
        ['fable', null],
        ['claude-fable-5-2', FAKE_URL],
      ],
    )

    const absent = makeRepo({ claude: 'safety', cyber: 'edit', cyberEnv: null })
    const s = await cli(t, implement('fc-i2', absent.brief, 'fable'), absent.repo, absent.env)
    assert.notEqual(s.code, 0, s.all)
    assert.match(
      s.stderr,
      /AUTO_ESCALATE_STOP job=fc-i2 model=fable reason=genuine-safety-stop \(off-ladder-model\)/,
    )
    assert.doesNotMatch(s.all, /fable-cyber/)
    assert.equal(absent.claude().length, 1)
    assert.equal(absent.codex().length, 0)
  })

  it('j: fable-cyber 429 and cyber-env-missing stop cleanly (fable is off-ladder)', async t => {
    const fx = makeRepo({ claude: 'clean', cyber: 'ratelimit', cyberEnv: CYBER_TOKEN_ENV })
    const r = await cli(t, implement('fc-j', fx.brief, 'fable-cyber'), fx.repo, fx.env)
    assert.notEqual(r.code, 0, r.all)
    assert.match(
      r.stderr,
      /AUTO_ESCALATE_STOP job=fc-j model=fable-cyber reason=\S+ \(off-ladder-model\)/,
    )
    assert.equal(fx.codex().length, 0)
    assert.ok(fx.claude().every(c => c.baseUrl === FAKE_URL))

    const missing = makeRepo({
      claude: 'clean',
      cyber: 'clean',
      cyberEnv: `ANTHROPIC_BASE_URL=${FAKE_URL}\n`,
    })
    const m = await cli(
      t,
      implement('fc-j2', missing.brief, 'fable-cyber'),
      missing.repo,
      missing.env,
    )
    assert.notEqual(m.code, 0, m.all)
    assert.match(
      m.stderr,
      /AUTO_ESCALATE_STOP job=fc-j2 model=fable-cyber reason=cyber-env-missing \(off-ladder-model\)/,
    )
    assert.equal(missing.claude().length, 0, 'a key-less cyber env file never spawns claude')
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
