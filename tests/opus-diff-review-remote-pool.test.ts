/**
 * scripts/opus-diff-review.mjs reviewer routing onto remote headless pool nodes
 * (scripts/lib/opus-diff-review-remote.mjs). Real process: the actual CLI against a temp git repo, a
 * KOVO_COMPUTE_POOL registry, and a KOVO_SSH_BIN shim that answers the pool probe and plays the remote `claude`.
 * Zero network, zero credentials: HOME is a temp dir and the env carries no ANTHROPIC_* key.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const odr = await import(pathToFileURL(SCRIPT).href)
const remote = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'opus-diff-review-remote.mjs')).href
)

type Behavior = 'pass' | 'login' | 'down'
type ShimCall = { host: string; argv: string[]; probe: boolean; stdin: string }

/** ssh shim: `-- <host> <script>`; a pool probe gets SHIM_PROBES[host], a review plays SHIM_REVIEW[host]. */
const SSH_SHIM = `#!/usr/bin/env node
import { appendFileSync, readFileSync } from 'node:fs'
const argv = process.argv.slice(2)
const at = argv.indexOf('--')
const host = argv[at + 1]
const script = argv[at + 2] || ''
const probe = script.includes('KOVO_POOL_PROBE=1')
const stdin = probe ? '' : readFileSync(0, 'utf8')
appendFileSync(process.env.SHIM_LOG, JSON.stringify({ host, argv, probe, stdin }) + '\\n')
if (probe) {
  const line = JSON.parse(process.env.SHIM_PROBES)[host]
  if (!line) process.exit(255)
  console.log(line)
  process.exit(0)
}
const mode = JSON.parse(process.env.SHIM_REVIEW)[host]
const emit = (f) => console.log(JSON.stringify(f))
if (mode === 'down') { console.error('ssh: connect to host ' + host + ' port 22: Connection refused'); process.exit(255) }
if (mode === 'login') {
  emit({ type: 'assistant', message: { model: '<synthetic>', content: [{ type: 'text', text: 'Not logged in · Please run /login' }] } })
  emit({ type: 'result', subtype: 'success', is_error: true, result: 'Not logged in · Please run /login' })
  process.exit(1)
}
const finding = { severity: 'P1', ruleId: 'R8', file: 'src/feature.ts', line: 1, proof: 'reviewed on ' + host }
const verdict = { verdict: 'PASS', findings: [finding] }
emit({ type: 'system', subtype: 'init', model: 'claude-opus-5-5' })
emit({ type: 'assistant', message: { model: 'claude-opus-5-5', content: [{ type: 'text', text: 'ok' }] } })
emit({ type: 'result', subtype: 'success', is_error: false, result: JSON.stringify(verdict), modelUsage: { 'claude-opus-5-5': {} } })
`

/** Local `claude` shim for `--local`: records its argv and answers a plain PASS verdict. */
const CLAUDE_SHIM = `#!/usr/bin/env node
require('node:fs').appendFileSync(process.env.CLAUDE_LOG, JSON.stringify(process.argv.slice(2)) + '\\n')
console.log(JSON.stringify({ verdict: 'PASS', findings: [] }))
`

const IDLE = '0.10 0.10 16 33554432 30000000 1 0'
const BUSY = '9.00 9.00 16 33554432 30000000 1 0'
const GIT_ENV = {
  GIT_AUTHOR_NAME: 'odr-remote',
  GIT_AUTHOR_EMAIL: 'odr@test.local',
  GIT_COMMITTER_NAME: 'odr-remote',
  GIT_COMMITTER_EMAIL: 'odr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-odr-remote-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  for (const d of [repo, bin, home]) mkdirSync(d)
  writeFileSync(join(bin, 'ssh-shim.mjs'), SSH_SHIM, { mode: 0o755 })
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
  const sshLog = join(root, 'ssh.jsonl')
  const claudeLog = join(root, 'claude.jsonl')
  const queueFile = join(root, 'queue.json')
  const lines = (p: string) =>
    existsSync(p)
      ? readFileSync(p, 'utf8')
          .trim()
          .split('\n')
          .map(l => JSON.parse(l))
      : []
  /** `env -i`-style daemon env: PATH + HOME (no credentials file) + pool/shim wiring, no ANTHROPIC_* keys. */
  const env = (review: Record<string, Behavior>, probes: Record<string, string>) => ({
    PATH: `${bin}:${process.env.PATH}`,
    HOME: home,
    ...GIT_ENV,
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_POOL_EVENTS_OFF: '1',
    KOVO_OPUS_REVIEW_CACHE_DIR: join(root, 'cache'),
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'local', local: true },
      { name: 'node-a' },
      { name: 'node-b' },
    ]),
    KOVO_SSH_BIN: join(bin, 'ssh-shim.mjs'),
    SHIM_LOG: sshLog,
    SHIM_PROBES: JSON.stringify(probes),
    SHIM_REVIEW: JSON.stringify(review),
    CLAUDE_LOG: claudeLog,
  })
  const run = (envVars: Record<string, string>, extra: string[] = []) => {
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--base', base, '--cwd', repo, '--queue-file', queueFile, '--json', ...extra],
      {
        encoding: 'utf8',
        env: envVars,
        timeout: 20_000,
      },
    )
    return {
      code: r.status,
      out: JSON.parse(r.stdout.trim().split('\n').pop() || 'null'),
      stderr: r.stderr,
    }
  }
  const reviews = () => (lines(sshLog) as ShimCall[]).filter(c => !c.probe)
  const queue = () =>
    existsSync(queueFile) ? JSON.parse(readFileSync(queueFile, 'utf8')).entries : []
  return { env, run, reviews, claudeCalls: () => lines(claudeLog) as string[][], queue }
}

describe('opus-diff-review remote headless pool routing (real process)', () => {
  test('clean daemon env routes to the top-headroom remote claude node over BatchMode ssh', t => {
    const s = setup(t)
    const r = s.run(
      s.env({ 'node-a': 'pass', 'node-b': 'pass' }, { 'node-a': BUSY, 'node-b': IDLE }),
    )
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'PASS')
    assert.deepEqual(
      r.out.findings.map((f: { proof: string; file: string }) => [f.file, f.proof]),
      [['src/feature.ts', 'reviewed on node-b']],
    )
    const calls = s.reviews()
    assert.deepEqual(
      calls.map(c => c.host),
      ['node-b'],
    )
    const { argv, stdin } = calls[0]
    assert.deepEqual(argv.slice(0, 4), ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10'])
    const script = argv.at(-1) ?? ''
    assert.match(script, /PATH="\$HOME\/\.local\/bin:\$HOME\/\.local\/share\/mise\/shims:\$PATH"/)
    assert.match(
      script,
      /exec env CLAUDE_CODE_NO_MODEL_FALLBACK='1' .* claude '-p' '--safe-mode' '--tools' 'Read,Grep,Glob'/,
    )
    assert.match(script, /'--model' 'claude-opus-5-5'/)
    assert.doesNotMatch(argv.join(' '), /ANTHROPIC|credentials/)
    assert.match(
      stdin,
      /diff --git a\/src\/feature\.ts/,
      'prompt + diff are built locally and piped over stdin',
    )
    assert.deepEqual(s.claudeCalls(), [], 'no local claude')
  })

  test('a node answering "Not logged in" fails over to the next remote node', t => {
    const s = setup(t)
    const r = s.run(
      s.env({ 'node-a': 'login', 'node-b': 'pass' }, { 'node-a': IDLE, 'node-b': BUSY }),
    )
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.findings[0].proof, 'reviewed on node-b')
    assert.deepEqual(
      s.reviews().map(c => c.host),
      ['node-a', 'node-b'],
    )
    assert.match(r.stderr, /reviewer remote:node-a unavailable \(auth_missing: Not logged in/)
  })

  test('every remote down + no local credentials fails closed with exit 77 and auth_missing', t => {
    const s = setup(t)
    const r = s.run(
      s.env({ 'node-a': 'down', 'node-b': 'login' }, { 'node-a': IDLE, 'node-b': IDLE }),
    )
    assert.equal(r.code, 77, r.stderr)
    assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
    assert.equal(r.out.authMissing, true)
    assert.match(r.out.reason, /^auth_missing: no reachable authenticated claude reviewer/)
    assert.match(r.out.reason, /remote:node-a: reviewer exit 255/)
    assert.match(r.out.reason, /remote:node-b: auth_missing: Not logged in/)
    assert.match(r.out.reason, /local: no claude credentials/)
    assert.deepEqual(r.out.findings, [])
    assert.deepEqual(s.claudeCalls(), [], 'unauthenticated local claude is never tried')
    assert.deepEqual(
      s.queue().map((e: { type: string }) => e.type),
      ['DEGRADED_ASYNC'],
    )
  })

  test('--local and KOVO_OPUS_REVIEW_LOCAL=1 force the local claude without probing the pool', t => {
    const s = setup(t)
    const envVars = s.env(
      { 'node-a': 'pass', 'node-b': 'pass' },
      { 'node-a': IDLE, 'node-b': IDLE },
    )
    const viaFlag = s.run(envVars, ['--local'])
    assert.equal(viaFlag.code, 0, viaFlag.stderr)
    assert.equal(viaFlag.out.verdict, 'PASS')
    const viaEnv = s.run({
      ...envVars,
      KOVO_OPUS_REVIEW_CACHE_DIR: `${envVars.KOVO_OPUS_REVIEW_CACHE_DIR}-env`,
      KOVO_OPUS_REVIEW_LOCAL: '1',
    })
    assert.equal(viaEnv.code, 0, viaEnv.stderr)
    assert.equal(s.claudeCalls().length, 2)
    assert.ok(s.claudeCalls()[0].includes('--safe-mode'))
    assert.equal(existsSync(envVars.SHIM_LOG), false, 'no ssh probe or review')
  })
})

describe('planReviewRoutes (injected pool)', () => {
  const opts = (env: Record<string, string> = {}) => ({
    env,
    claudeArgs: ['-p'],
    killSwitchEnv: { K: '1' },
  })
  const node = (name: string, extra: Record<string, unknown> = {}) => ({
    name,
    local: false,
    interactive: false,
    ...extra,
  })
  const probeAs = (states: Record<string, unknown>[]) => async () => ({
    probedAt: 0,
    nodes: states,
  })
  const placeFirst = (ns: { name: string }[]) => ({ action: 'place', node: ns[0].name })

  test('ranks online claude nodes first, skips offline/claude-less ones, and appends an authenticated local', async () => {
    const plan = await remote.planReviewRoutes(opts(), {
      loadPool: () => [
        { name: 'local', local: true, interactive: true },
        node('a'),
        node('b'),
        node('c'),
        node('d', { interactive: true }),
      ],
      probe: probeAs([
        node('a', { online: false, offlineReason: 'timeout' }),
        node('b', { online: true, hasClaude: true }),
        node('c', { online: true, hasClaude: false }),
      ]),
      select: placeFirst,
      authWarning: () => null,
    })
    assert.deepEqual(
      plan.routes.map((r: { id: string }) => r.id),
      ['remote:b', 'local'],
    )
    assert.deepEqual(plan.notes, ['remote:a offline (timeout)', 'remote:c has no claude'])
  })

  test('nodes refused by admission still follow the admitted ones; no local without credentials', async () => {
    const plan = await remote.planReviewRoutes(opts(), {
      loadPool: () => [node('a'), node('b')],
      probe: probeAs([
        node('a', { online: true, hasClaude: true }),
        node('b', { online: true, hasClaude: true }),
      ]),
      select: (ns: { name: string }[]) =>
        ns.some(n => n.name === 'b') ? { action: 'place', node: 'b' } : { action: 'wait' },
      authWarning: () => 'no credentials',
    })
    assert.deepEqual(
      plan.routes.map((r: { id: string }) => r.id),
      ['remote:b', 'remote:a'],
    )
    assert.match(plan.notes.join(), /local: no claude credentials \(auth_missing\)/)
  })

  test('a failed route is skipped by later shards of the same run', async t => {
    const s = setup(t)
    const envVars = s.env({ 'node-a': 'down', 'node-b': 'pass' }, {})
    const router = remote.createReviewRouter(
      { env: envVars, claudeArgs: odr.claudeReviewArgs(), killSwitchEnv: {} },
      {
        loadPool: () => [node('node-a'), node('node-b')],
        probe: probeAs([
          node('node-a', { online: true, hasClaude: true }),
          node('node-b', { online: true, hasClaude: true }),
        ]),
        select: placeFirst,
        authWarning: () => 'none',
      },
    )
    const review = (shard: string) =>
      odr.runReviewer({
        cwd: tmpdir(),
        prompt: 'p',
        promptFile: '',
        base: 'b',
        head: 'h',
        env: envVars,
        shard,
        router,
      })
    const first = await review('1/2')
    const second = await review('2/2')
    assert.equal(first.ok, true)
    assert.equal(second.ok, true)
    assert.deepEqual(
      s.reviews().map(c => c.host),
      ['node-a', 'node-b', 'node-b'],
    )
  })
})
