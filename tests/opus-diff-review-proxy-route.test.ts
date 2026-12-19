/**
 * scripts/opus-diff-review.mjs reviewer `proxy` route (scripts/lib/opus-diff-review-remote.mts): the pinned reviewer
 * runs locally with the dispatch workers' Claude proxy custody (scripts/lib/dispatch-cyber-env.mts `loadCyberEnv`).
 * Real process: the actual CLI against a temp git repo, a fake `claude` on PATH that records only whether the proxy
 * env keys are present (never their values), and a temp custody file. No pool node, no network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { planReviewRoutes, reviewRouteEnv } from '../scripts/lib/opus-diff-review-remote.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const BASE_URL = 'http://127.0.0.1:9/proxy-base-canary-7f3a'
const TOKEN = 'proxy-token-canary-c41e9b'
const LOCAL_OAUTH = 'local-oauth-canary-d20f'

/** Fake `claude`: logs key presence + argv + cwd; `FAKE_PROXY_LOGIN=1` plays the login prompt on the proxy. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const e = process.env
const entry = {
  hasBaseUrl: Boolean(e.ANTHROPIC_BASE_URL),
  hasAuthToken: Boolean(e.ANTHROPIC_AUTH_TOKEN),
  hasLocalOauth: Boolean(e.CLAUDE_CODE_OAUTH_TOKEN),
  argv: process.argv.slice(2),
  cwd: process.cwd(),
}
require('node:fs').appendFileSync(e.CLAUDE_LOG, JSON.stringify(entry) + '\\n')
console.log('ANTHROPIC_BASE_URL present: ' + entry.hasBaseUrl)
if (e.FAKE_PROXY_LOGIN === '1' && entry.hasBaseUrl) {
  const emit = (f) => console.log(JSON.stringify(f))
  emit({ type: 'assistant', message: { model: '<synthetic>', content: [{ type: 'text', text: 'Not logged in · Please run /login' }] } })
  emit({ type: 'result', subtype: 'success', is_error: true, result: 'Not logged in · Please run /login' })
  process.exit(1)
}
console.log(JSON.stringify({ verdict: 'PASS', findings: [] }))
`
const GIT_ENV = {
  GIT_AUTHOR_NAME: 'odr-proxy',
  GIT_AUTHOR_EMAIL: 'odr@test.local',
  GIT_COMMITTER_NAME: 'odr-proxy',
  GIT_COMMITTER_EMAIL: 'odr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

type ClaudeCall = {
  hasBaseUrl: boolean
  hasAuthToken: boolean
  hasLocalOauth: boolean
  argv: string[]
  cwd: string
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-odr-proxy-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  for (const d of [repo, bin, home]) mkdirSync(d)
  writeFileSync(join(bin, 'claude'), CLAUDE_SHIM, { mode: 0o755 })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, {
      cwd: repo,
      encoding: 'utf8',
      env: { ...process.env, ...GIT_ENV },
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'feature.ts'), 'export const feature = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feature')
  const head = git('rev-parse', 'HEAD')
  const custody = join(root, 'anthropic-cyber.env')
  const claudeLog = join(root, 'claude.jsonl')
  const queueFile = join(root, 'queue.json')
  /** Daemon-style env: no host login; the only pool node is this host (no remote route, no ssh). */
  const env = (extra: Record<string, string> = {}) => ({
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    ...GIT_ENV,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_EVENTS_OFF: '1',
    KOVO_OPUS_REVIEW_CACHE_DIR: join(root, 'cache'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', local: true }]),
    KOVO_SSH_BIN: join(bin, 'no-ssh'),
    KOVO_CYBER_ENV_FILE: custody,
    CLAUDE_LOG: claudeLog,
    ...extra,
  })
  const run = (envVars: Record<string, string>) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--base', base, '--cwd', repo, '--queue-file', queueFile, '--json'],
      { encoding: 'utf8', env: envVars, timeout: 20_000 },
    )
    return {
      code: r.status,
      out: JSON.parse(r.stdout.trim().split('\n').pop() || 'null'),
      raw: `${r.stdout}\n${r.stderr}`,
      stderr: r.stderr,
    }
  }
  const writeCustody = (text: string) => writeFileSync(custody, text, { mode: 0o600 })
  const calls = () =>
    existsSync(claudeLog)
      ? readFileSync(claudeLog, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l) as ClaudeCall)
      : []
  const queueText = () => (existsSync(queueFile) ? readFileSync(queueFile, 'utf8') : '')
  return { repo, base, head, env, run, writeCustody, calls, queueText }
}

const noSecrets = (text: string) => {
  for (const secret of [BASE_URL, TOKEN, LOCAL_OAUTH]) assert.equal(text.includes(secret), false)
}

describe('opus-diff-review proxy custody route (real process)', () => {
  test('proxy env present: the proxy route runs first, its child sees the base URL, model pin unchanged', t => {
    const s = setup(t)
    s.writeCustody(`export ANTHROPIC_BASE_URL="${BASE_URL}"\nANTHROPIC_AUTH_TOKEN=${TOKEN}\n`)
    const r = s.run(s.env({ CLAUDE_CODE_OAUTH_TOKEN: LOCAL_OAUTH }))
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'PASS')
    assert.match(r.stderr, /reviewer proxy\n/)
    assert.doesNotMatch(r.stderr, /reviewer local/)
    const [call, ...rest] = s.calls()
    assert.deepEqual(rest, [])
    assert.equal(call.hasBaseUrl, true)
    assert.equal(call.hasAuthToken, true)
    assert.equal(call.hasLocalOauth, false, 'inherited host login is dropped on the proxy route')
    assert.equal(call.cwd, s.repo)
    assert.equal(call.argv[call.argv.indexOf('--model') + 1], 'claude-opus-5-5')
    noSecrets(`${r.raw}\n${s.queueText()}\n${JSON.stringify(call)}`)
  })

  test('custody missing: falls through to the local route with reason cyber-env-missing', t => {
    const s = setup(t)
    const r = s.run(s.env({ CLAUDE_CODE_OAUTH_TOKEN: LOCAL_OAUTH }))
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stderr, /reviewer local\n/)
    assert.doesNotMatch(r.stderr, /reviewer proxy/)
    const [call] = s.calls()
    assert.equal(call.hasBaseUrl, false)
    assert.equal(call.hasLocalOauth, true)
    noSecrets(r.raw)
  })

  test('custody missing and no local login: fails closed auth_missing, the reason names cyber-env-missing', t => {
    const s = setup(t)
    const r = s.run(s.env())
    assert.equal(r.code, 77, r.stderr)
    assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
    assert.match(r.out.reason, /^auth_missing: .*proxy: cyber-env-missing \(unreadable:ENOENT\)/)
    assert.deepEqual(s.calls(), [])
  })

  test('proxy login failure fails over to local; incomplete custody is cyber-env-missing; no values leak', t => {
    const s = setup(t)
    s.writeCustody(`ANTHROPIC_BASE_URL=${BASE_URL}\nANTHROPIC_API_KEY=${TOKEN}\n`)
    const r = s.run(s.env({ CLAUDE_CODE_OAUTH_TOKEN: LOCAL_OAUTH, FAKE_PROXY_LOGIN: '1' }))
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stderr, /reviewer proxy unavailable \(auth_missing: Not logged in/)
    assert.deepEqual(
      s.calls().map(c => [c.hasBaseUrl, c.hasLocalOauth]),
      [
        [true, false],
        [false, true],
      ],
    )
    noSecrets(`${r.raw}\n${s.queueText()}`)

    s.writeCustody(`ANTHROPIC_AUTH_TOKEN=${TOKEN}\n`)
    const incomplete = s.run({
      ...s.env(),
      KOVO_OPUS_REVIEW_CACHE_DIR: join(dirname(s.repo), 'cache-incomplete'),
    })
    assert.equal(incomplete.code, 77, incomplete.stderr)
    assert.match(
      incomplete.out.reason,
      /proxy: cyber-env-missing \(incomplete:ANTHROPIC_BASE_URL\)/,
    )
    noSecrets(`${incomplete.raw}\n${s.queueText()}`)
  })
})

describe('planReviewRoutes proxy route (plan data)', () => {
  test('proxy is the first route, custody only reaches reviewRouteEnv, never the serialized plan', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-odr-proxy-plan-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const custody = join(dir, 'anthropic-cyber.env')
    writeFileSync(custody, `ANTHROPIC_BASE_URL=${BASE_URL}\nANTHROPIC_AUTH_TOKEN=${TOKEN}\n`, {
      mode: 0o600,
    })
    const plan = await planReviewRoutes(
      {
        env: { KOVO_CYBER_ENV_FILE: custody },
        claudeArgs: ['-p', '--model', 'claude-opus-5-5'],
        killSwitchEnv: {},
        reviewed: { repoDir: dir, base: 'a'.repeat(40), sha: 'b'.repeat(40) },
      },
      { loadPool: () => [], authWarning: () => null },
    )
    assert.deepEqual(
      plan.routes.map(r => [r.kind, r.id]),
      [
        ['proxy', 'proxy'],
        ['local', 'local'],
      ],
    )
    noSecrets(JSON.stringify(plan))
    const [proxy, local] = plan.routes
    const base = { PATH: '/bin', CLAUDE_CODE_OAUTH_TOKEN: LOCAL_OAUTH }
    assert.deepEqual(reviewRouteEnv(proxy, base), {
      PATH: '/bin',
      ANTHROPIC_BASE_URL: BASE_URL,
      ANTHROPIC_AUTH_TOKEN: TOKEN,
    })
    assert.deepEqual(reviewRouteEnv(local, base), base)
  })
})
