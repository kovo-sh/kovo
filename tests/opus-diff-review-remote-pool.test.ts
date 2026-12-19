/**
 * scripts/opus-diff-review.mjs reviewer routing onto remote headless pool nodes
 * (scripts/lib/opus-diff-review-remote.mts). Real process: the actual CLI against a temp git repo, a
 * KOVO_COMPUTE_POOL registry, fixed pool probes (KOVO_POOL_PROBE_FIXTURE), and a KOVO_SSH_BIN shim that plays the
 * remote `claude`.
 * Zero network, zero credentials: HOME is a temp dir and the env carries no ANTHROPIC_* key.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const odr = await import(pathToFileURL(SCRIPT).href)
const remote = await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'opus-diff-review-remote.mts')).href
)

type Behavior = 'pass' | 'login' | 'down'
type ShimCall = { host: string; argv: string[] }
type RemoteClaude = {
  host: string
  cwd: string
  head: string
  hasFeature: boolean
  argv: string[]
  stdin: string
}

/**
 * ssh shim: `-- <host> <script>` (pool probes never reach it). A `down` host refuses the connection; every
 * other script really runs under `sh` as the node would: HOME = SHIM_NODES/<host> (its repo checkout at
 * ~/guardian-lab/repo + its own ~/.local/bin/claude), stdin passed through (bundle or prompt).
 */
const SSH_SHIM = `#!/usr/bin/env node
import { appendFileSync } from 'node:fs'
import { spawnSync } from 'node:child_process'
import { join } from 'node:path'
const argv = process.argv.slice(2)
const at = argv.indexOf('--')
const host = argv[at + 1]
const script = argv[at + 2] || ''
appendFileSync(process.env.SHIM_LOG, JSON.stringify({ host, argv }) + '\\n')
const mode = JSON.parse(process.env.SHIM_REVIEW)[host]
if (mode === 'down') { console.error('ssh: connect to host ' + host + ' port 22: Connection refused'); process.exit(255) }
const env = {
  PATH: process.env.PATH,
  HOME: join(process.env.SHIM_NODES, host),
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  SHIM_HOST: host,
  SHIM_MODE: mode || 'pass',
  REMOTE_CLAUDE_LOG: process.env.REMOTE_CLAUDE_LOG,
}
const r = spawnSync('sh', ['-c', script], { stdio: 'inherit', env })
process.exit(r.status ?? 255)
`

/** A node's own `claude` (~/.local/bin): records cwd + the checked-out HEAD, then plays SHIM_MODE. */
const REMOTE_CLAUDE_SHIM = `#!/usr/bin/env node
const { appendFileSync, existsSync, readFileSync } = require('node:fs')
const { spawnSync } = require('node:child_process')
const stdin = readFileSync(0, 'utf8')
const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim()
const host = process.env.SHIM_HOST
const entry = { host, cwd: process.cwd(), head, hasFeature: existsSync('src/feature.ts'), argv: process.argv.slice(2), stdin }
appendFileSync(process.env.REMOTE_CLAUDE_LOG, JSON.stringify(entry) + '\\n')
const emit = (f) => console.log(JSON.stringify(f))
if (process.env.SHIM_MODE === 'login') {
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

/** Local `claude` shim for `--local`: records its argv + cwd and answers a plain PASS verdict. */
const CLAUDE_SHIM = `#!/usr/bin/env node
const entry = { argv: process.argv.slice(2), cwd: process.cwd() }
require('node:fs').appendFileSync(process.env.CLAUDE_LOG, JSON.stringify(entry) + '\\n')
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

type NodeRepo = 'base' | 'none'

/** Temp caller repo (base + feature commit) and per-node homes: `base` = a clone holding only the base commit. */
function setup(
  t: TestContext,
  nodeRepos: Record<string, NodeRepo> = { 'node-a': 'base', 'node-b': 'base' },
) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-odr-remote-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  const nodes = join(root, 'nodes')
  for (const d of [repo, bin, home, nodes]) mkdirSync(d)
  writeFileSync(join(bin, 'ssh-shim.mjs'), SSH_SHIM, { mode: 0o755 })
  writeFileSync(join(bin, 'claude'), CLAUDE_SHIM, { mode: 0o755 })
  const gitIn = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: { ...process.env, ...GIT_ENV } })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const git = (...args: string[]) => gitIn(repo, ...args)
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'base\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  const nodeRepo = (host: string) => join(nodes, host, 'guardian-lab', 'repo')
  for (const [host, kind] of Object.entries(nodeRepos)) {
    mkdirSync(join(nodes, host, '.local', 'bin'), { recursive: true })
    writeFileSync(join(nodes, host, '.local', 'bin', 'claude'), REMOTE_CLAUDE_SHIM, { mode: 0o755 })
    if (kind === 'base') gitIn(root, 'clone', '-q', '--no-local', repo, nodeRepo(host))
  }
  mkdirSync(join(repo, 'src'))
  writeFileSync(join(repo, 'src', 'feature.ts'), 'export const feature = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'feature')
  const head = git('rev-parse', 'HEAD')
  const sshLog = join(root, 'ssh.jsonl')
  const claudeLog = join(root, 'claude.jsonl')
  const remoteClaudeLog = join(root, 'remote-claude.jsonl')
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
    KOVO_POOL_PROBE_FIXTURE: probeFixture({
      'node-a': probes['node-a'] ?? null,
      'node-b': probes['node-b'] ?? null,
    }),
    SHIM_REVIEW: JSON.stringify(review),
    SHIM_NODES: nodes,
    CLAUDE_LOG: claudeLog,
    REMOTE_CLAUDE_LOG: remoteClaudeLog,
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
  const sshCalls = () => lines(sshLog) as ShimCall[]
  /** Review sessions (ssh scripts that launch claude); head probes / bundle ships are excluded. */
  const reviews = () => sshCalls().filter(c => /\bclaude '-p'/.test(c.argv.at(-1) ?? ''))
  const queue = () =>
    existsSync(queueFile) ? JSON.parse(readFileSync(queueFile, 'utf8')).entries : []
  return {
    repo,
    base,
    head,
    nodeRepo,
    gitIn,
    env,
    run,
    sshCalls,
    reviews,
    remoteClaude: () => lines(remoteClaudeLog) as RemoteClaude[],
    claudeCalls: () => lines(claudeLog) as { argv: string[]; cwd: string }[],
    queue,
  }
}

describe('opus-diff-review remote headless pool routing (real process)', () => {
  test('clean daemon env reviews the exact head in a throwaway worktree on the top-headroom node', t => {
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
    const calls = s.sshCalls()
    assert.deepEqual(
      calls.map(c => c.host),
      ['node-b', 'node-b', 'node-b'],
      'head probe, bundle ship, review',
    )
    assert.equal(s.reviews().length, 1)
    const { argv } = s.reviews()[0]
    assert.deepEqual(argv.slice(0, 4), ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=10'])
    const script = argv.at(-1) ?? ''
    assert.match(script, /PATH="\$HOME\/\.local\/bin:\$HOME\/\.local\/share\/mise\/shims:\$PATH"/)
    assert.ok(script.includes(`SHA='${s.head}'`), 'the reviewed head sha, not the node checkout')
    assert.match(script, /remote_worktree add --quiet --detach "\$WT" "\$SHA"/)
    assert.match(script, /flock -w 60 .*kovo-worktree\.lock/, 'shares the pool worktree lock')
    assert.match(
      script,
      /env CLAUDE_CODE_NO_MODEL_FALLBACK='1' .* claude '-p' '--safe-mode' '--tools' 'Read,Grep,Glob'/,
    )
    assert.match(script, /'--model' 'claude-opus-5-5'/)
    for (const c of calls) assert.doesNotMatch(c.argv.join(' '), /ANTHROPIC|credentials/)

    const [session] = s.remoteClaude()
    assert.equal(session.host, 'node-b')
    assert.equal(session.head, s.head, 'claude ran inside a checkout of the reviewed head')
    assert.equal(session.hasFeature, true, 'the changed file is readable in the reviewed tree')
    assert.ok(
      session.cwd.startsWith(join(dirname(dirname(s.nodeRepo('node-b'))), '.cache', 'kovo', 'tmp')),
    )
    assert.match(session.stdin, /diff --git a\/src\/feature\.ts/, 'prompt + diff piped over stdin')
    assert.equal(existsSync(session.cwd), false, 'throwaway worktree removed on exit')
    const nodeRepo = s.nodeRepo('node-b')
    assert.equal(
      s.gitIn(nodeRepo, 'worktree', 'list', '--porcelain').match(/^worktree /gm)?.length,
      1,
    )
    assert.equal(
      s.gitIn(nodeRepo, 'rev-parse', 'HEAD'),
      s.base,
      "node checkout's own HEAD untouched",
    )
    assert.doesNotMatch(s.gitIn(nodeRepo, 'show-ref'), /kovo-review/, 'no ref left on the node')
    assert.doesNotMatch(s.gitIn(s.repo, 'show-ref'), /kovo-review/, 'temporary bundle ref deleted')
    assert.deepEqual(s.claudeCalls(), [], 'no local claude')

    const envVars = s.env(
      { 'node-a': 'pass', 'node-b': 'pass' },
      { 'node-a': BUSY, 'node-b': IDLE },
    )
    const again = s.run({
      ...envVars,
      KOVO_OPUS_REVIEW_CACHE_DIR: `${envVars.KOVO_OPUS_REVIEW_CACHE_DIR}-2`,
    })
    assert.equal(again.code, 0, again.stderr)
    assert.equal(
      s.sshCalls().length,
      5,
      'a node already holding the head gets probe + review, no re-ship',
    )
    assert.equal(s.remoteClaude()[1].head, s.head)
  })

  test('a node that cannot materialise the head fails over to the next node, never reviewing its checkout', t => {
    const s = setup(t, { 'node-a': 'none', 'node-b': 'base' })
    const r = s.run(
      s.env({ 'node-a': 'pass', 'node-b': 'pass' }, { 'node-a': IDLE, 'node-b': BUSY }),
    )
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.findings[0].proof, 'reviewed on node-b')
    assert.match(
      r.stderr,
      /reviewer remote:node-a unavailable \(head materialise failed: probe exit 66/,
    )
    assert.deepEqual(
      s.reviews().map(c => c.host),
      ['node-b'],
      'node-a never runs a review session',
    )
    assert.deepEqual(
      s.remoteClaude().map(c => [c.host, c.head]),
      [['node-b', s.head]],
    )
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
    assert.match(
      r.out.reason,
      /remote:node-a: head materialise failed: probe exit 255 \(ssh: connect/,
    )
    assert.match(r.out.reason, /remote:node-b: auth_missing: Not logged in/)
    assert.match(r.out.reason, /local: no claude credentials/)
    assert.deepEqual(r.out.findings, [])
    assert.deepEqual(s.claudeCalls(), [], 'unauthenticated local claude is never tried')
    assert.deepEqual(
      s.queue().map((e: { type: string }) => e.type),
      ['DEGRADED_ASYNC'],
    )
  })

  test('--local and KOVO_OPUS_REVIEW_LOCAL=1 force the local claude in the --cwd checkout, no pool probe', t => {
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
    assert.ok(s.claudeCalls()[0].argv.includes('--safe-mode'))
    assert.deepEqual(
      s.claudeCalls().map(c => c.cwd),
      [s.repo, s.repo],
      'local route still runs in the reviewed checkout',
    )
    assert.equal(existsSync(envVars.SHIM_LOG), false, 'no ssh probe, materialise, or review')
  })
})

describe('planReviewRoutes (injected pool)', () => {
  const SHA_A = 'a'.repeat(40)
  const SHA_B = 'b'.repeat(40)
  /** Hermetic: a custody path that never exists, so a merge host's real proxy env never adds a route. */
  const NO_PROXY = { KOVO_CYBER_ENV_FILE: join(tmpdir(), `kovo-no-cyber-env-${process.pid}`) }
  const opts = (env: Record<string, string> = {}, sha = SHA_B) => ({
    env: { ...NO_PROXY, ...env },
    claudeArgs: ['-p'],
    killSwitchEnv: { K: '1' },
    reviewed: { repoDir: tmpdir(), base: SHA_A, sha },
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
    assert.deepEqual(plan.notes, [
      'proxy: cyber-env-missing (unreadable:ENOENT)',
      'remote:a offline (timeout)',
      'remote:c has no claude',
    ])
    assert.equal(await plan.routes[1].materialise(), null, 'local route has nothing to materialise')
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

  test('a reviewed head that is not a full commit sha gets no remote route', async () => {
    let probed = false
    const plan = await remote.planReviewRoutes(opts({}, 'HEAD'), {
      loadPool: () => [node('a')],
      probe: async () => {
        probed = true
        return { nodes: [node('a', { online: true, hasClaude: true })] }
      },
      select: placeFirst,
      authWarning: () => null,
    })
    assert.equal(probed, false)
    assert.deepEqual(
      plan.routes.map((r: { id: string }) => r.id),
      ['local'],
    )
    assert.match(plan.notes.join(), /not a full commit sha pair/)
  })

  test('a failed route is skipped by later shards of the same run; materialise runs once per node', async t => {
    const s = setup(t)
    const envVars = s.env({ 'node-a': 'down', 'node-b': 'pass' }, {})
    const router = remote.createReviewRouter(
      {
        env: envVars,
        claudeArgs: odr.claudeReviewArgs(),
        killSwitchEnv: {},
        reviewed: { repoDir: s.repo, base: s.base, sha: s.head },
      },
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
        cwd: s.repo,
        prompt: 'p',
        promptFile: '',
        base: s.base,
        head: s.head,
        env: envVars,
        shard,
        router,
      })
    const first = await review('1/2')
    const second = await review('2/2')
    assert.equal(first.ok, true)
    assert.equal(second.ok, true)
    assert.deepEqual(
      s.sshCalls().map(c => c.host),
      ['node-a', 'node-b', 'node-b', 'node-b', 'node-b'],
      'node-a head probe; node-b probe + ship + two reviews',
    )
    assert.deepEqual(
      s.remoteClaude().map(c => c.head),
      [s.head, s.head],
    )
  })
})
