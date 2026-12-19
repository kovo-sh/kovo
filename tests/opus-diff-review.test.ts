/**
 * scripts/opus-diff-review.mjs — 8-Rule Opus seam gate — and its post-merge wiring in scripts/merge-batch.mjs.
 * Hermetic: temp git repos, reviewer stubs, and PATH shims. Zero network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath, pathToFileURL } from 'node:url'

import { spawnDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { withReviewHostUnit } from './helpers/review-host-unit.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'opus-diff-review.mjs')
const MERGE_SCRIPT = join(REPO_ROOT, 'scripts', 'merge-batch.mjs')
const R7_RUNTIME_FILE = 'src/server/runtime/sandbox/worker-backend-mounts.ts'
const R7_DISCOVERY_FILE = 'src/server/discovery/providers/phase0/foo.ts'
const odr = await import(pathToFileURL(SCRIPT).href)
const { runReviewDriver } = await import('../scripts/lib/reviewer-spawn.mts')
const mb = await import(pathToFileURL(MERGE_SCRIPT).href)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'odr-test', GIT_AUTHOR_EMAIL: 'odr@test.local',
  GIT_COMMITTER_NAME: 'odr-test', GIT_COMMITTER_EMAIL: 'odr@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1',
}

/**
 * Reviewer stub. STUB_MODE: pass | p0 | p1 | r2 | crash | hang | garbage | blame (BLOCK only when the
 * reviewed range touches src/bad.ts) | shard (one finding per file in this shard's diff: P0 R1 for *p0* files,
 * else P1 R8, plus a P1 duplicated across every shard) | shardfail (shard mode, but shard 2 crashes).
 * Records every invocation (mode + KOVO_REVIEW_SHARD) in STUB_CALLS so tests can assert skips and fan-out.
 */
const STUB_SRC = `import { appendFileSync, existsSync, readFileSync } from 'node:fs'
import { execFileSync } from 'node:child_process'
const mode = process.env.STUB_MODE
if (process.env.STUB_CALLS) appendFileSync(process.env.STUB_CALLS, mode + ' ' + process.env.KOVO_REVIEW_SHARD + '\\n')
if (!existsSync(process.env.KOVO_REVIEW_PROMPT_FILE || '')) { console.log('{"verdict":"PASS","findings":[]} no prompt'); process.exit(0) }
const f = (severity, ruleId, file) => ({ severity, ruleId, file, line: 3, proof: 'stub proof' })
const out = (verdict, findings) => console.log(JSON.stringify({ verdict, findings }))
if (mode === 'pass') out('PASS', [])
else if (mode === 'p0') out('BLOCK', [f('P0', 'R1', 'src/feature.ts')])
else if (mode === 'p1') out('PASS', [f('P1', 'R8', 'src/feature.ts'), f('P0', 'r8', 'src/feature.ts')])
else if (mode === 'r2') console.log('\`\`\`json\\n' + JSON.stringify({ verdict: 'BLOCK', findings: [f('P0', 'R2', 'src/feature.ts')] }) + '\\n\`\`\`')
else if (mode === 'crash') process.exit(3)
else if (mode === 'hang') setTimeout(() => {}, 60_000)
else if (mode === 'garbage') console.log('I think this looks fine!')
else if (mode === 'r7') out('BLOCK', [f('P0', 'R7', process.env.STUB_R7_FILE)])
else if (mode === 'shard' || mode === 'shardfail') {
  if (mode === 'shardfail' && process.env.KOVO_REVIEW_SHARD.startsWith('2/')) process.exit(4)
  const prompt = readFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, 'utf8')
  const files = [...prompt.matchAll(/^diff --git a\\/(\\S+) /gm)].map((m) => m[1])
  const findings = files.map((file) => f(file.includes('p0') ? 'P0' : 'P1', file.includes('p0') ? 'R1' : 'R8', file))
  findings.push({ severity: 'P1', ruleId: 'R8', file: 'src/shared.ts', line: 1, proof: 'cross-shard duplicate' })
  out(findings.some((x) => x.severity === 'P0') ? 'BLOCK' : 'PASS', findings)
}
else if (mode === 'harness') {
  const prompt = readFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, 'utf8')
  const mockOnly = prompt.includes('mock-only script & harness tests') && prompt.includes('tests/runner-dry.test.ts')
  out(mockOnly ? 'BLOCK' : 'PASS', mockOnly ? [f('P0', 'R6', 'scripts/runner.mjs')] : [])
}
else if (mode === 'framework') {
  const prompt = readFileSync(process.env.KOVO_REVIEW_PROMPT_FILE, 'utf8')
  if (!prompt.includes('Bitter-Lesson Framework-Heuristic Guard')) process.exit(5)
  if (!prompt.includes('diff --git a/src/server/discovery/routes.ts')) process.exit(6)
  if (prompt.includes('Fixture shows a runtime wire ID unavailable through generic tools')) out('PASS', [])
  else out('BLOCK', [
    f('P0', 'R7', 'src/server/discovery/routes.ts'),
    f('P1', 'R7', 'src/server/app/bundles.ts'),
  ])
}
else if (mode === 'blame') {
  const files = execFileSync('git', ['diff', '--name-only', process.env.KOVO_REVIEW_BASE, process.env.KOVO_REVIEW_HEAD], { encoding: 'utf8' })
  if (files.split('\\n').includes('src/bad.ts')) out('BLOCK', [f('P0', 'R3', 'src/bad.ts')])
  else out('PASS', [])
}
`

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-odr-repo-'))
  const aux = mkdtempSync(join(tmpdir(), 'kovo-odr-aux-'))
  t.after(() => { rmSync(repo, { recursive: true, force: true }); rmSync(aux, { recursive: true, force: true }) })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) { mkdirSync(dirname(join(repo, f)), { recursive: true }); writeFileSync(join(repo, f), c) }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit({ 'README.md': 'base\n', 'src/keep.ts': 'export const keep = 1\n' }, 'base')
  const stub = join(aux, 'stub.mjs')
  writeFileSync(stub, STUB_SRC)
  const queueFile = join(aux, 'state', 'review-queue.json')
  const calls = join(aux, 'calls.txt')
  /** Real CLI child, async so a concurrent describe overlaps independent repos. */
  const run = async (mode: string, extra: string[] = [], extraEnv: Record<string, string> = {}) => {
    const argv = [SCRIPT, '--base', base, '--cwd', repo, '--queue-file', queueFile, '--json', ...extra]
    const r = await spawnAsync(t, process.execPath, argv, {
      cwd: repo, timeout: 60_000,
      env: { ...GIT_ENV, KOVO_OPUS_REVIEW_CMD: `node ${stub}`, STUB_MODE: mode, STUB_CALLS: calls, ...extraEnv },
    })
    return { code: r.status, out: JSON.parse(r.stdout.trim()), stderr: r.stderr }
  }
  const queue = () => (existsSync(queueFile) ? JSON.parse(readFileSync(queueFile, 'utf8')).entries : [])
  const stubCalls = () => (existsSync(calls) ? readFileSync(calls, 'utf8').split('\n').filter(Boolean) : [])
  return { repo, aux, base, git, commit, run, queue, queueFile, stub, stubCalls }
}

function installReviewerShims(env: ReturnType<typeof setup>) {
  const bin = join(env.aux, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'claude'), `#!/usr/bin/env node
import { appendFileSync as record } from 'node:fs'
record(process.env.CLAUDE_CALLS, JSON.stringify(process.argv.slice(2)) + '\\n')
${STUB_SRC}`, { mode: 0o755 })
  writeFileSync(join(bin, 'codex'), `#!/usr/bin/env node
require('node:fs').writeFileSync(process.env.CODEX_CALL, 'unexpected Codex invocation')
process.exit(42)
`, { mode: 0o755 })
  const claude = join(env.aux, 'claude-calls.jsonl')
  const codex = join(env.aux, 'codex-call')
  return {
    env: { PATH: `${bin}:${process.env.PATH}`, CLAUDE_CALLS: claude, CODEX_CALL: codex, KOVO_RUSH_MODE: '1',
      KOVO_OPUS_REVIEW_CMD: '', KOVO_OPUS_REVIEW_LOCAL: '1', KOVO_OPUS_REVIEW_CACHE_DIR: join(env.aux, 'cache'),
      // Presence-only auth signal for the post-merge pre-spawn probe (claudeAuthWarning); the shim never reads it.
      CLAUDE_CODE_OAUTH_TOKEN: 'shim-presence-only' },
    claudeCalls: (): string[][] => existsSync(claude) ? readFileSync(claude, 'utf8').trim().split('\n').map(line => JSON.parse(line)) : [],
    usedCodex: () => existsSync(codex),
  }
}

function assertPinnedClaude(args: string[]) {
  assert.deepEqual(args.slice(args.indexOf('--model'), args.indexOf('--model') + 2), ['--model', 'claude-opus-5-5'])
  assert.deepEqual(args.slice(args.indexOf('--tools'), args.indexOf('--tools') + 2), ['--tools', 'Read,Grep,Glob'])
  assert.ok(args.includes('--safe-mode'))
  assert.ok(args.includes('--no-session-persistence'))
}

// Every case owns its mkdtemp repo, aux dir, queue file and stub-call log, and passes an explicit child env.
describe('opus-diff-review CLI', { concurrency: true }, () => {
  test('rush non-kernel review invokes pinned Claude Opus without trying Codex', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const reviewer = installReviewerShims(env)
    const r = await env.run('pass', [], reviewer.env)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.reviewerModel, 'opus')
    const calls = reviewer.claudeCalls()
    assert.equal(calls.length, 1)
    assertPinnedClaude(calls[0])
    assert.equal(reviewer.usedCodex(), false)
  })

  test('rush review passes on a runtime R7 finding and blocks on a discovery R7 finding', async (t) => {
    const env = setup(t)
    env.commit({ [R7_RUNTIME_FILE]: 'export const mounts = []\n', [R7_DISCOVERY_FILE]: 'export const routes = []\n' }, 'seam fixtures')
    const reviewerEnv = { KOVO_RUSH_MODE: '1', KOVO_OPUS_REVIEW_CACHE_DIR: '' }
    const runtime = await env.run('r7', [], { ...reviewerEnv, STUB_R7_FILE: R7_RUNTIME_FILE })
    assert.equal(runtime.code, 0, runtime.stderr)
    assert.equal(runtime.out.reviewerVerdict, 'BLOCK')
    assert.equal(runtime.out.verdict, 'PASS')
    assert.deepEqual(runtime.out.findings, [])
    assert.deepEqual(runtime.out.blocking, [])
    assert.deepEqual(env.queue(), [])

    const discovery = await env.run('r7', [], { ...reviewerEnv, STUB_R7_FILE: R7_DISCOVERY_FILE })
    assert.equal(discovery.code, 1, discovery.stderr)
    assert.equal(discovery.out.verdict, 'BLOCK')
    assert.deepEqual(discovery.out.blocking, [
      { severity: 'P0', ruleId: 'R7', file: R7_DISCOVERY_FILE, line: 3, proof: 'stub proof', overridden: false },
    ])
  })

  test('kernel-manifest diffs use a fresh pinned Claude session with rush mode on or off', async (t) => {
    const env = setup(t)
    env.commit({ 'src/server/composite-receipt.ts': 'export const receipt = 1\n' }, 'kernel')
    const reviewer = installReviewerShims(env)
    for (const rush of ['1', '0']) {
      const r = await env.run('pass', [], { ...reviewer.env, KOVO_RUSH_MODE: rush })
      assert.equal(r.code, 0, r.stderr)
      assert.equal(r.out.verdict, 'PASS')
      assert.equal(r.out.cachedShards, 0)
    }
    const calls = reviewer.claudeCalls()
    assert.equal(calls.length, 2)
    for (const args of calls) assertPinnedClaude(args)
    assert.equal(reviewer.usedCodex(), false)
  })

  test('rush Claude failure degrades without invoking Codex', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const reviewer = installReviewerShims(env)
    const r = await env.run('crash', [], reviewer.env)
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
    assert.equal(r.out.reason, 'reviewer exit 3')
    assert.equal(r.out.reviewerModel, 'opus')
    assert.equal(reviewer.claudeCalls().length, 1)
    assert.equal(reviewer.usedCodex(), false)
  })

  test('--model is not a flag: the reviewer model is pinned', () => {
    assert.throws(() => odr.parseArgs(['--base', 'sha', '--model', 'opus']), /unknown argument: --model/)
  })
  test('un-overridden P0 finding blocks with exit 1', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const r = await env.run('p0')
    assert.equal(r.code, 1)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.deepEqual(r.out.files, ['src/feature.ts'])
    assert.equal(r.out.blocking.length, 1)
    assert.equal(r.out.blocking[0].ruleId, 'R1')
    assert.equal(r.out.blocking[0].overridden, false)
  })

  test('P1 findings pass and append to the queue; R8 is always advisory', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
    const r = await env.run('p1')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.deepEqual(r.out.findings.map((f: { severity: string }) => f.severity), ['P1', 'P1'])
    const q = env.queue()
    assert.equal(q.length, 2)
    for (const e of q) { assert.equal(e.type, 'P1_FINDING'); assert.equal(e.ruleId, 'R8'); assert.equal(e.base, env.base) }
  })

  test('mock-only scripts/** harness tests block as an R6 P0 through the real CLI', async (t) => {
    const env = setup(t)
    const files = { 'scripts/runner.mjs': 'export function main() { return 0 }\n', 'tests/runner-dry.test.ts': '// --dry-run only\n' }
    env.commit(files, 'runner')
    const r = await env.run('harness')
    assert.equal(r.code, 1)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.deepEqual(r.out.files, ['scripts/runner.mjs'])
    assert.deepEqual(r.out.blocking.map((b: { ruleId: string; file: string }) => [b.ruleId, b.file]), [['R6', 'scripts/runner.mjs']])
  })

  test('R7 blocks P0, queues P1, and re-reviews when commit evidence changes', async (t) => {
    const env = setup(t)
    writeFileSync(join(env.aux, 'claude'), `#!/usr/bin/env node\n${STUB_SRC}`, { mode: 0o755 })
    const reviewerEnv = {
      PATH: `${env.aux}:${process.env.PATH}`,
      KOVO_OPUS_REVIEW_CMD: '',
      KOVO_OPUS_REVIEW_LOCAL: '1',
      KOVO_RUSH_MODE: '0',
      KOVO_OPUS_REVIEW_CACHE_DIR: join(env.aux, 'cache'),
    }
    const discovery = 'src/server/discovery/routes.ts'
    const app = 'src/server/app/bundles.ts'
    env.commit({ [discovery]: 'export const routes = []\n', [app]: 'export const bundles = []\n' }, 'discovery change')
    const initial = await env.run('framework', [], reviewerEnv)
    assert.equal(initial.code, 1)
    assert.equal(initial.out.verdict, 'BLOCK')
    assert.deepEqual(initial.out.blocking, [
      { severity: 'P0', ruleId: 'R7', file: discovery, line: 3, proof: 'stub proof', overridden: false },
    ])
    assert.deepEqual(env.queue().map(({ type, severity, ruleId, file }: Record<string, string>) =>
      [type, severity, ruleId, file]), [['P1_FINDING', 'P1', 'R7', app]])

    env.commit({ 'docs/fixture.md': 'Commit evidence fixture\n' }, 'Fixture shows a runtime wire ID unavailable through generic tools')
    const withEvidence = await env.run('framework', [], reviewerEnv)
    assert.equal(withEvidence.code, 0)
    assert.equal(withEvidence.out.verdict, 'PASS')
    assert.deepEqual(withEvidence.out.findings, [])
    assert.equal(withEvidence.out.deltaFrom, undefined)
    assert.deepEqual(env.stubCalls(), ['framework 1/1', 'framework 1/1'])
  })

  test('Review-override trailer downgrades the matching rule and records an audit entry', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature\n\nReview-override: r2 protocol framing parser')
    const r = await env.run('r2')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.findings[0].overridden, true)
    assert.equal(r.out.findings[0].overrideReason, 'protocol framing parser')
    assert.deepEqual(r.out.overrides.map((o: { ruleId: string }) => o.ruleId), ['R2'])
    const q = env.queue()
    assert.equal(q.length, 1)
    assert.equal(q[0].type, 'OVERRIDE')
    assert.equal(q[0].ruleId, 'R2')
  })

  test('a Review-override covers only files its own commit changed (one branch never overrides another)', async (t) => {
    const env = setup(t)
    const a = env.commit({ 'src/a.ts': 'export const a = 1\n' }, 'branch a\n\nReview-override: R2 protocol framing parser')
    env.commit({ 'src/b.ts': 'export const b = 1\n' }, 'branch b')
    const { overrides } = odr.parseOverrides(env.repo, env.base)
    assert.deepEqual(overrides, [{ ruleId: 'R2', reason: 'protocol framing parser', commit: a, files: ['src/a.ts'] }])
    const p0 = (file: string) => ({ severity: 'P0', ruleId: 'R2', file, line: 1, proof: 'p' })
    const applied = odr.applyOverrides([p0('./src/a.ts'), p0('src/b.ts')], overrides)
    const covered = applied.findings.map((f: { file: string; overridden: boolean }) => [f.file, f.overridden])
    assert.deepEqual(covered, [['./src/a.ts', true], ['src/b.ts', false]])
    assert.equal(applied.findings[0].overrideCommit, a)
    assert.equal(applied.verdict, 'BLOCK')
  })

  test('placeholder or too-short override reasons fail closed', async (t) => {
    const env = setup(t)
    env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature\n\nReview-override: R2 tbd\nReview-override: R2 <reason>\nReview-override: R1 protocol framing parser')
    const r = await env.run('r2')
    assert.equal(r.code, 1)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.deepEqual(r.out.overrides, [])
    assert.match(r.stderr, /ignoring Review-override R2/)
  })

  for (const [mode, reason] of [['hang', /timeout/], ['crash', /exit 3/], ['garbage', /malformed reviewer output/]] as const) {
    test(`${mode} reviewer degrades to DEGRADED_ASYNC (exit 0) and queues it`, async (t) => {
      const env = setup(t)
      env.commit({ 'src/feature.ts': 'export const f = 1\n' }, 'feature')
      const t0 = Date.now()
      const r = await env.run(mode, ['--timeout-sec', '0.5'])
      checkPerfBudget({
        file: import.meta.filename,
        name: 'degraded-reviewer',
        ms: Date.now() - t0,
        budgetMs: 5000,
      })
      assert.equal(r.code, 0)
      assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
      assert.match(r.out.reason, reason)
      const q = env.queue()
      assert.equal(q.length, 1)
      assert.equal(q[0].type, 'DEGRADED_ASYNC')
      assert.match(q[0].reason, reason)
      assert.ok(q[0].head && q[0].base && q[0].ts)
    })
  }

  test('usage errors exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--json'], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--base <sha> is required/)
  })
})

// The child self-reports its skip latency (< 100ms), so this case runs alone, outside the concurrent CLI describe.
describe('opus-diff-review CLI fast-skip latency', () => {
  test('pure test/docs diff fast-skips without invoking the reviewer', async (t) => {
    const env = setup(t)
    const docs = { 'docs/a.md': 'doc\n', 'scripts/README.md': 'doc\n', 'scripts/baseline.json': '{}\n' }
    env.commit({ 'tests/x.test.ts': 'test\n', ...docs }, 'tests + docs')
    const r = await env.run('crash')
    assert.equal(r.code, 0)
    assert.equal(r.out.verdict, 'PASS')
    assert.equal(r.out.skipped, true)
    assert.equal(r.out.reason, 'no_prod_files')
    assert.deepEqual(r.out.findings, [])
    assert.deepEqual(r.out.overrides, [])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'no-prod-files-skip',
      ms: r.out.elapsedMs,
      budgetMs: 100,
    })
    assert.deepEqual(env.stubCalls(), [])
    assert.deepEqual(env.queue(), [])
  })
})

describe('opus-diff-review helpers', () => {
  test('runReviewDriver: an aborted signal kills the driver group and resolves with the abort reason', async () => {
    const o = { cwd: REPO_ROOT, env: process.env, backstopMs: 60_000, graceMs: 500 }
    const ac = new AbortController()
    const t0 = Date.now()
    const running = runReviewDriver(['-e', 'setInterval(() => {}, 1000)'], { ...o, signal: ac.signal })
    setTimeout(() => ac.abort('review child terminated by SIGTERM'), 100)
    assert.deepEqual(await running, { code: null, out: '', reason: 'review child terminated by SIGTERM' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'review-driver-abort',
      ms: Date.now() - t0,
      budgetMs: 3000,
    })
    const pre = new AbortController()
    pre.abort('already gone')
    assert.equal((await runReviewDriver(['-e', 'setInterval(() => {}, 1000)'], { ...o, signal: pre.signal })).reason, 'already gone')
  })

  test('isProdFile scopes to src/worker/scripts minus tests, docs and script JSON', () => {
    for (const f of ['src/server/a.ts', 'worker/x.mjs', 'scripts/merge-batch.mjs', 'src/data/table.json', 'worker/package-lock.json']) assert.equal(odr.isProdFile(f), true, f)
    for (const f of ['tests/a.test.ts', 'src/skills/a.md', 'scripts/baseline.json', 'docs/a.ts', 'README.md', 'benchmarks/x.ts']) assert.equal(odr.isProdFile(f), false, f)
  })

  test('parseReviewOutput unwraps the claude json envelope and rejects model downgrades', () => {
    const inner = JSON.stringify({ verdict: 'BLOCK', findings: [{ severity: 'p0', ruleId: 'r6', file: '/wt/src/a.ts', line: 9, proof: 'catch erases error' }] })
    const ok = odr.parseReviewOutput(JSON.stringify({ type: 'result', is_error: false, result: `\`\`\`json\n${inner}\n\`\`\``, modelUsage: { 'claude-opus-5-5': {} } }), { cwd: '/wt' })
    assert.deepEqual(ok.findings, [{ severity: 'P0', ruleId: 'R6', file: 'src/a.ts', line: 9, proof: 'catch erases error' }])
    assert.throws(() => odr.parseReviewOutput(JSON.stringify({ result: inner, modelUsage: { 'claude-sonnet-5-5': {} } })), /model-mismatch/)
    assert.throws(() => odr.parseReviewOutput(JSON.stringify({ result: inner, is_error: true })), /error envelope/)
    assert.throws(() => odr.parseReviewOutput('{"verdict":"PASS","findings":[{"severity":"P0","ruleId":"R9"}]}'), /invalid ruleId/)
    assert.throws(() => odr.parseReviewOutput('{"verdict":"MAYBE","findings":[]}'), /missing verdict/)
  })

  test('reviewer prompt carries the blocking real-process harness rule under the R6 contract ID', () => {
    const text: string = odr.HARNESS_REAL_PROCESS_RULE_TEXT
    assert.match(text, /scripts\/\*\*/)
    assert.match(text, /--dry-run/)
    assert.match(text, /real-process test/)
    assert.match(text, /< 5s/)
    assert.match(text, /P0, report as ruleId "R6"/)
    const prompt: string = odr.buildPrompt({ base: 'a'.repeat(40), head: 'b'.repeat(40), files: ['scripts/x.mjs'], diff: '' })
    assert.equal(prompt.split(text).length, 2, 'harness rule rendered exactly once')
    assert.ok(prompt.indexOf(text) < prompt.indexOf('Reply with STRICT JSON ONLY'), 'rule precedes the verdict contract')
    const finding = { severity: 'P0', ruleId: 'R6', file: 'scripts/runner.mjs', line: 1, proof: 'tests only exercise --dry-run' }
    const parsed = odr.parseReviewOutput(JSON.stringify({ verdict: 'BLOCK', findings: [finding] }))
    assert.deepEqual(parsed.findings, [finding])
    assert.equal(odr.applyOverrides(parsed.findings, []).verdict, 'BLOCK')
  })

  test('merge-train / pre-enqueue / merge-batch helpers stay in R6 scope and get the adversarial train clause', async () => {
    const { TRAIN_ADVERSARIAL_RULE_TEXT: text } = await import('../scripts/check-merge-train-negative-tests.mts')
    assert.match(odr.HARNESS_REAL_PROCESS_RULE_TEXT, /EXCEPT scripts\/lib\/merge-train-\*, scripts\/lib\/pre-enqueue-\* and scripts\/lib\/merge-batch-\*/)
    for (const mode of [/wrongly-ejected/, /wrongly-refused/, /torn state/, /emergency lane/]) assert.match(text, mode)
    const promptFor = (files: string[]) => odr.buildPrompt({ base: 'a'.repeat(40), head: 'b'.repeat(40), files, diff: '' }) as string
    for (const file of ['scripts/lib/merge-train-land.mts', 'scripts/lib/pre-enqueue-check.mts', 'scripts/lib/merge-batch-blame.mts']) {
      const prompt = promptFor(['src/x.ts', file])
      assert.equal(prompt.split(text).length, 2, `${file}: train clause rendered exactly once`)
      assert.ok(prompt.indexOf(text) < prompt.indexOf('Reply with STRICT JSON ONLY'), 'clause precedes the verdict contract')
    }
    assert.doesNotMatch(promptFor(['scripts/lib/merge-infra-verdict.mts', 'src/x.ts']), /Merge-train adversarial scope/)
  })

  test('reviewer prompt carries the blocking shared-spine (engine-local classifier) rule under the R5 contract ID', () => {
    const text: string = odr.SHARED_SPINE_RULE_TEXT
    assert.match(text, /src\/server\/experiments\/coding-swarm-\*\/\*\*/)
    assert.match(text, /_next\/static/)
    assert.match(text, /next-action:/)
    assert.match(text, /core\/coverage\/obligation-priority\.ts/)
    assert.match(text, /hasStaticAssetExtension/)
    assert.match(text, /coordination\s+topology/)
    assert.match(text, /tests\/engine-surface-parity-contract\.test\.ts/)
    assert.match(text, /P0, report as ruleId "R5"/)
    const prompt: string = odr.buildPrompt({ base: 'a'.repeat(40), head: 'b'.repeat(40), files: ['src/x.ts'], diff: '' })
    assert.equal(prompt.split(text).length, 2, 'shared-spine rule rendered exactly once')
    assert.ok(prompt.indexOf(odr.HARNESS_REAL_PROCESS_RULE_TEXT) < prompt.indexOf(text), 'rendered after the R6 extension')
    assert.ok(prompt.indexOf(text) < prompt.indexOf('Reply with STRICT JSON ONLY'), 'rule precedes the verdict contract')
    const finding = {
      severity: 'P0', ruleId: 'R5', file: 'src/server/experiments/coding-swarm-accelerated/surface-priority.ts', line: 7,
      proof: 'hand-rolled next-action prefix check beside detectOperationProtocol',
    }
    const parsed = odr.parseReviewOutput(JSON.stringify({ verdict: 'BLOCK', findings: [finding] }))
    assert.deepEqual(parsed.findings, [finding])
    assert.equal(odr.applyOverrides(parsed.findings, []).verdict, 'BLOCK')
  })

  test('reviewer prompt scopes R7 and documents the framework evidence and severity requirements', () => {
    const prompt: string = odr.buildPrompt({
      base: 'a'.repeat(40), head: 'b'.repeat(40), files: ['src/server/discovery/routes.ts'], diff: '',
    })
    assert.match(prompt, /R7 \(P0\) State \/ cache \/ budget leaks/)
    const rule = prompt.slice(
      prompt.indexOf('R7 scope extension:'), prompt.indexOf('Reply with STRICT JSON ONLY'),
    )
    assert.match(rule, /Bitter-Lesson Framework-Heuristic Guard \(report as ruleId "R7"\)/)
    assert.match(rule, /R7 applies ONLY to files under src\/server\/discovery\/\*\* or src\/server\/app\/\*\*/)
    assert.ok(rule.replace(/\s+/g, ' ').includes('NEVER raise R7 on src/server/runtime/**, src/server/boundary/**, ' +
      'src/server/verify/**, src/server/engine/**, scripts/**, or tests/**.'))
    assert.match(rule, /hydration, URL-shape, or chunk-scraping regexes or crawlers/)
    assert.match(rule, /depends on the heuristic\s+and that dependency causes a concrete correctness failure/)
    assert.match(rule, /concrete evidence in the diff or commit messages/)
    assert.match(rule, /generic kovo\.get and\s+kovo\.fetchPageBundles cannot resolve the route or wire ID at runtime/)
    const guidance = prompt.replace(/\s+/g, ' ')
    assert.ok(guidance.includes('Reserve P0 strictly for indisputable, concrete correctness or security bugs, ' +
      'broken production wiring, or broken fail-closed invariants.'))
    assert.ok(guidance.includes('test-helper preferences, and additive Wave-0 primitives with explicit unit or ' +
      'loopback tests do not justify P0.'))
    assert.match(guidance, /advisory suggestions as P1, never P0/)
  })

  test('R7 structured findings preserve P0 and P1 severity', () => {
    for (const [severity, verdict] of [['P0', 'BLOCK'], ['P1', 'PASS']]) {
      const finding = {
        severity, ruleId: 'R7', file: 'src/server/app/bundles.ts', line: 8, proof: 'framework-specific bundle harvesting',
      }
      const parsed = odr.parseReviewOutput(JSON.stringify({
        verdict, findings: [{ ...finding, ruleId: 'r7' }],
      }))
      assert.deepEqual(parsed.findings, [finding])
      assert.equal(odr.applyOverrides(parsed.findings, []).verdict, verdict)
    }
  })

  test('appendQueue keeps a bounded history', (t) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-odr-q-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const file = join(dir, 'nested', 'q.json')
    odr.appendQueue(file, Array.from({ length: 300 }, (_, i) => ({ type: 'P1_FINDING', i })))
    odr.appendQueue(file, Array.from({ length: 300 }, (_, i) => ({ type: 'P1_FINDING', i: 300 + i })))
    const entries = JSON.parse(readFileSync(file, 'utf8')).entries
    assert.equal(entries.length, odr.QUEUE_MAX_ENTRIES)
    assert.equal(entries.at(-1).i, 599)
    assert.equal(entries[0].i, 600 - odr.QUEUE_MAX_ENTRIES)
    assert.equal(spawnSync('flock', ['-n', `${file}.lock`, 'true']).status, 0, 'the flock is released')
  })
})

/** Parse a JSON artifact (queue file) written by the scripts under test. */
const readJson = (path: string) => JSON.parse(readFileSync(path, 'utf8'))

describe('opus-diff-review shared review queue', () => {
  const qdir = (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-odr-sq-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    return dir
  }

  test('normalizeReviewQueue canonicalizes legacy and partial shapes and rejects non-queues', () => {
    assert.deepEqual(odr.normalizeReviewQueue([{ a: 1 }]), { version: 1, entries: [{ a: 1 }], waves: [] })
    assert.deepEqual(odr.normalizeReviewQueue({ entries: [{ a: 1 }] }), { version: 1, entries: [{ a: 1 }], waves: [] })
    assert.deepEqual(odr.normalizeReviewQueue({ version: 1, waves: [{ w: 1 }] }), { version: 1, entries: [], waves: [{ w: 1 }] })
    assert.deepEqual(odr.normalizeReviewQueue({}), { version: 1, entries: [], waves: [] })
    for (const bad of [null, 'x', 3, true, { entries: {} }, { waves: 'w' }]) assert.throws(() => odr.normalizeReviewQueue(bad), odr.ReviewQueueFormatError)
  })

  test('appendQueue preserves waves, upgrades a legacy bare array, and bounds waves', (t) => {
    const dir = qdir(t)
    const file = join(dir, 'q.json')
    writeFileSync(file, JSON.stringify({ version: 1, waves: Array.from({ length: odr.QUEUE_MAX_WAVES + 5 }, (_, i) => ({ wave: `w${i}` })) }))
    odr.appendQueue(file, [{ type: 'P1_FINDING', i: 1 }])
    let q = JSON.parse(readFileSync(file, 'utf8'))
    assert.deepEqual(Object.keys(q).sort(), ['entries', 'version', 'waves'])
    assert.deepEqual(q.entries, [{ type: 'P1_FINDING', i: 1 }])
    assert.equal(q.waves.length, odr.QUEUE_MAX_WAVES)
    assert.equal(q.waves.at(-1).wave, `w${odr.QUEUE_MAX_WAVES + 4}`)
    writeFileSync(file, JSON.stringify([{ type: 'DEGRADED_ASYNC', legacy: true }]))
    odr.appendQueue(file, [{ type: 'OVERRIDE' }])
    q = JSON.parse(readFileSync(file, 'utf8'))
    assert.deepEqual(q, { version: 1, entries: [{ type: 'DEGRADED_ASYNC', legacy: true }, { type: 'OVERRIDE' }], waves: [] })
  })

  test('appendQueue refuses a corrupt queue without throwing or clobbering it', (t) => {
    const dir = qdir(t)
    for (const raw of ['not json', '"a string"', '{"entries":{}}']) {
      const file = join(dir, 'q.json')
      writeFileSync(file, raw)
      const r = spawnSync(process.execPath, ['--input-type=module', '-e', `import(${JSON.stringify(pathToFileURL(SCRIPT).href)}).then((m) => { m.appendQueue(${JSON.stringify(file)}, [{ type: 'P1_FINDING' }]) })`], { encoding: 'utf8' })
      assert.equal(r.status, 0, r.stderr)
      assert.match(r.stderr, /not a valid queue file .*refusing to overwrite, 1 audit entry not recorded/)
      assert.equal(readFileSync(file, 'utf8'), raw)
      assert.equal(spawnSync('flock', ['-n', `${file}.lock`, 'true']).status, 0, 'the flock is released')
    }
  })

  test('appendQueue waits on a held (even mtime-stale) flock: never steals it, never writes unlocked', async (t) => {
    const file = join(qdir(t), 'q.json')
    const lock = `${file}.lock`
    let fd = openSync(lock, 'a')
    t.after(() => { if (fd >= 0) closeSync(fd) })
    assert.equal(spawnSync('flock', ['-n', '3'], { stdio: ['ignore', 'ignore', 'ignore', fd] }).status, 0)
    utimesSync(lock, 0, 0)
    const append = `m.appendQueue(${JSON.stringify(file)}, [{ type: 'P1_FINDING' }])`
    const src = `import(${JSON.stringify(pathToFileURL(SCRIPT).href)}).then((m) => { console.log('ready'); ${append} })`
    const { child } = spawnDisposable(t, process.execPath, ['--input-type=module', '-e', src], { stdio: ['ignore', 'pipe', 'pipe'] })
    let stderr = ''
    child.stderr!.on('data', (c) => { stderr += c })
    const exited = new Promise<number | null>((done) => child.on('close', done))
    await new Promise((ready) => child.stdout!.once('data', ready))
    await delay(500)
    assert.equal(existsSync(file), false, 'no write while another process holds the lock')
    assert.equal(existsSync(lock), true, 'a stale-looking held lock is never removed')
    closeSync(fd)
    fd = -1
    assert.equal(await exited, 0, stderr)
    assert.deepEqual(readJson(file).entries, [{ type: 'P1_FINDING' }])
    assert.equal(stderr, '')
  })

})

describe('opus-diff-review prompt budget', { concurrency: true }, () => {
  test('reviewer runs with no turn cap under a per-shard stall watchdog + runaway ceiling', () => {
    assert.equal(odr.DEFAULT_TIMEOUT_SEC, 1800)
    assert.equal(odr.DEFAULT_STALL_SEC, 300)
    assert.deepEqual(odr.parseArgs(['--base', 'x']), { ...odr.parseArgs(['--base', 'x']), timeoutSec: 1800, stallSec: 300 })
    assert.equal(odr.parseArgs(['--base', 'x', '--stall-sec', '7']).stallSec, 7)
    assert.throws(() => odr.parseArgs(['--base', 'x', '--stall-sec', '0']), /--stall-sec must be a positive number/)
    const args: string[] = odr.claudeReviewArgs()
    assert.equal(args.includes('--max-turns'), false)
    assert.equal(odr.REVIEWER_MAX_TURNS, undefined)
    assert.equal(args[args.indexOf('--output-format') + 1], 'stream-json')
    assert.ok(args.includes('-p') && args.includes('--safe-mode') && args.includes('--verbose'))
  })

  /** `n` lines of exported constants: ~`n * 30` bytes of `-U2` diff. */
  const bigFile = (tag: string, n: number) => Array.from({ length: n }, (_, i) => `export const ${tag}${i} = ${i}`).join('\n') + '\n'

  test('diffs <= the shard ceiling review as ONE holistic shard with no excerpt notice', async (t) => {
    const env = setup(t)
    const head = env.commit({ 'src/a-small.ts': 'export const s = 1\n', 'src/b-mid.ts': bigFile('m', 1200), 'src/c-after.ts': 'export const c = 1\n', 'tests/t.test.ts': 'x\n' }, 'wide')
    const files: string[] = odr.changedProdFiles(env.repo, env.base, head)
    assert.deepEqual(files, ['src/a-small.ts', 'src/b-mid.ts', 'src/c-after.ts'])
    assert.equal(odr.MAX_PROMPT_DIFF_BYTES, 280 * 1024)
    const shards = odr.collectDiffShards(env.repo, env.base, head, files)
    assert.equal(shards.length, 1)
    const [d] = shards
    assert.ok(d.diffBytes > 28 * 1024 && d.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES, `diff ${d.diffBytes}B`)
    assert.equal(d.totalDiffBytes, d.diffBytes)
    assert.deepEqual(d.files, files)
    assert.deepEqual(d.truncatedFiles, [])
    const prompt: string = odr.buildPrompt({ base: env.base, head, files, diffStat: odr.collectDiffStat(env.repo, env.base, head), ...d })
    assert.doesNotMatch(prompt, /DIFF EXCERPT|REVIEW SHARD/)
    assert.match(prompt, /tests\/t\.test\.ts/, 'diff stat covers the whole range')
    assert.doesNotMatch(prompt, /SPEED CONTRACT|turns?, then you are cut off|IMMEDIATELY/)
    assert.match(prompt, /VERIFICATION CONTRACT \(full depth, no turn budget\)/)
    assert.match(prompt, /EXHAUSTIVE CONTRACT/)
    assert.match(prompt, /Check EVERY applicable rule R1-R8 against each file/)
    assert.match(prompt, /Production diff \(-U2\)/)
    for (const f of files) assert.match(d.diff, new RegExp(`^diff --git a/${f} `, 'm'))
  })

  test('planDiffShards packs subsystem-coherent file-boundary shards and never drops a file', () => {
    const fd = (file: string, kb: number) => {
      const diff = `diff --git a/${file} b/${file}\n${'+x\n'.repeat(Math.floor((kb * 1024 - 40) / 3))}`
      return { file, diff, bytes: Buffer.byteLength(diff) }
    }
    const input = [
      fd('scripts/s.ts', 20),
      fd('src/server/a/x.ts', 150), fd('src/server/a/y.ts', 100),
      fd('src/server/b/w.ts', 100), fd('src/server/b/z.ts', 120),
    ]
    const shards = odr.planDiffShards(input)
    assert.deepEqual(shards.map((s: { files: string[] }) => s.files), [
      ['scripts/s.ts'],
      ['src/server/a/x.ts', 'src/server/a/y.ts'],
      ['src/server/b/w.ts', 'src/server/b/z.ts'],
    ])
    for (const s of shards) {
      assert.ok(s.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES, `${s.files} ${s.diffBytes}B`)
      assert.deepEqual(s.truncatedFiles, [])
      assert.equal(s.diff, input.filter((x) => s.files.includes(x.file)).map((x) => x.diff).join(''), 'whole files in path order')
    }
    assert.deepEqual(odr.planDiffShards([]), [{ files: [], diff: '', truncatedFiles: [], diffBytes: 0, totalDiffBytes: 0, fileDiffs: [] }])
  })

  test('only a single file whose own diff exceeds the shard ceiling becomes an excerpt in its own shard', async (t) => {
    const env = setup(t)
    const head = env.commit(
      { 'src/a-small.ts': 'export const s = 1\n', 'src/b-huge.ts': bigFile('v', 12000), 'src/c-after.ts': 'export const c = 1\n' },
      'huge',
    )
    const files: string[] = odr.changedProdFiles(env.repo, env.base, head)
    const shards = odr.collectDiffShards(env.repo, env.base, head, files)
    assert.equal(shards.length, 2)
    const huge = shards.find((s: { files: string[] }) => s.files.includes('src/b-huge.ts'))
    const rest = shards.find((s: { files: string[] }) => !s.files.includes('src/b-huge.ts'))
    assert.deepEqual(huge.files, ['src/b-huge.ts'])
    assert.deepEqual(huge.truncatedFiles, ['src/b-huge.ts'])
    assert.ok(huge.diffBytes <= odr.MAX_PROMPT_DIFF_BYTES && huge.totalDiffBytes > odr.MAX_PROMPT_DIFF_BYTES)
    assert.match(huge.diff, /\n\[\.\.\. src\/b-huge\.ts: diff excerpt, \d+ bytes exceed the 286720-byte per-file cap \.\.\.\]\n$/)
    assert.deepEqual(rest.files, ['src/a-small.ts', 'src/c-after.ts'], 'small files are never dropped behind a big one')
    assert.deepEqual(rest.truncatedFiles, [])
    const prompt: string = odr.buildPrompt({ base: env.base, head, allFiles: files, shardIndex: 2, shardCount: 2, ...huge })
    assert.match(prompt, /DIFF EXCERPT: showing \d+ of \d+ bytes/)
    assert.match(prompt, /REVIEW SHARD 2 of 2: this review covers ONLY the 1 file/)
    assert.match(prompt, /Changed production files \(3\)/)
  })

  test('a multi-subsystem diff over the ceiling fans out one shard per subsystem and merges every finding', async (t) => {
    const env = setup(t)
    env.commit(
      {
        'src/alpha/a-p0.ts': bigFile('a', 6000),
        'src/beta/b-ok.ts': bigFile('b', 6000),
        'src/gamma/c-p0.ts': bigFile('c', 6000),
        'src/delta/d-ok.ts': bigFile('d', 6000),
      },
      'wide',
    )
    const r = await env.run('shard')
    assert.equal(r.code, 1, r.stderr)
    assert.equal(r.out.verdict, 'BLOCK')
    assert.equal(r.out.reviewerVerdict, 'BLOCK')
    assert.equal(r.out.shards, 4, 'one ~165 KB subsystem per shard')
    assert.deepEqual(env.stubCalls().sort(), ['shard 1/4', 'shard 2/4', 'shard 3/4', 'shard 4/4'])
    const key = (f: { severity: string; ruleId: string; file: string }) => `${f.severity} ${f.ruleId} ${f.file}`
    assert.deepEqual(r.out.findings.map(key).sort(), [
      'P0 R1 src/alpha/a-p0.ts', 'P0 R1 src/gamma/c-p0.ts', 'P1 R8 src/beta/b-ok.ts', 'P1 R8 src/delta/d-ok.ts', 'P1 R8 src/shared.ts',
    ])
    assert.deepEqual(r.out.blocking.map(key).sort(), ['P0 R1 src/alpha/a-p0.ts', 'P0 R1 src/gamma/c-p0.ts'])
    assert.deepEqual(
      env
        .queue()
        .map((e: { type: string; file: string }) => `${e.type} ${e.file}`)
        .sort(),
      ['P1_FINDING src/beta/b-ok.ts', 'P1_FINDING src/delta/d-ok.ts', 'P1_FINDING src/shared.ts'],
    )
  })

  test('a failed shard degrades only its files; surviving shard findings are kept and P0 still blocks', async (t) => {
    const env = setup(t)
    env.commit({ 'src/a/a-ok.ts': bigFile('a', 6000), 'src/b/b-ok.ts': bigFile('b', 6000), 'src/c/c-ok.ts': bigFile('c', 6000) }, 'wide')
    const r = await env.run('shardfail')
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.out.shards, 3, '~165 KB subsystems: no two fit one shard')
    assert.equal(r.out.verdict, 'DEGRADED_ASYNC')
    assert.equal(r.out.reason, 'shard 2/3 (src/b/b-ok.ts): reviewer exit 4')
    assert.deepEqual(r.out.findings.map((f: { file: string }) => f.file).sort(), ['src/a/a-ok.ts', 'src/c/c-ok.ts', 'src/shared.ts'])
    const degraded = env.queue().filter((e: { type: string }) => e.type === 'DEGRADED_ASYNC')
    assert.deepEqual(degraded.map((e: { files: string[] }) => e.files), [['src/b/b-ok.ts']])
    const env2 = setup(t)
    env2.commit({ 'src/a/a-p0.ts': bigFile('a', 6000), 'src/b/b-ok.ts': bigFile('b', 6000), 'src/c/c-ok.ts': bigFile('c', 6000) }, 'wide')
    const r2 = await env2.run('shardfail')
    assert.equal(r2.code, 1, 'a confirmed P0 in a healthy shard blocks despite the failed shard')
    assert.equal(r2.out.verdict, 'BLOCK')
    assert.deepEqual(r2.out.blocking.map((f: { file: string }) => f.file), ['src/a/a-p0.ts'])
    assert.deepEqual(
      env2
        .queue()
        .filter((e: { type: string }) => e.type === 'DEGRADED_ASYNC')
        .map((e: { files: string[] }) => e.files),
      [['src/b/b-ok.ts']],
    )
  })

  test('mergeShardFindings dedupes across shards and keeps the stronger severity', () => {
    const f = (severity: string, ruleId: string, file: string, line: number | null, proof = 'p') => ({
      severity,
      ruleId,
      file,
      line,
      proof,
    })
    const merged = odr.mergeShardFindings([
      [f('P1', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan x')],
      [f('P0', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan y'), f('P0', 'R1', 'src/b.ts', null, 'orphan x')],
    ])
    assert.deepEqual(merged, [f('P0', 'R7', 'src/a.ts', 3), f('P0', 'R1', 'src/b.ts', null, 'orphan x'), f('P0', 'R1', 'src/b.ts', null, 'orphan y')])
  })
})

// The real-process CLI case passes an explicit child env, so it overlaps the in-process cases, which mutate
// process.env (withStub / withEnv) and therefore stay serial in their own nested describe.
describe('merge-batch post-merge Opus review (detached, ledgered; never blocks the landing)', { concurrency: true }, () => {
  const withStub = (t: TestContext, stub: string, mode: string, calls: string) => {
    // The detached review child inherits process.env: its reviewer PATH comes from the (shimmed) consumer unit.
    const { PATH } = withReviewHostUnit(t, { PATH: process.env.PATH })
    const env = withEnv({ KOVO_OPUS_REVIEW_CMD: `node ${stub}`, STUB_MODE: mode, STUB_CALLS: calls, KOVO_NO_OPUS_REVIEW: '0', PATH })
    t.after(() => env[Symbol.dispose]())
  }
  const branchRepo = (t: TestContext, branches: Record<string, Record<string, string>>) => {
    const env = setup(t)
    for (const [name, files] of Object.entries(branches)) { env.git('checkout', '-q', '-b', name, 'main'); env.commit(files, `work on ${name}`) }
    env.git('checkout', '-q', 'main')
    return env
  }
  const stateOf = (env: ReturnType<typeof setup>) => join(env.aux, 'state')
  const run = (env: ReturnType<typeof setup>, branches: string[], deps: Record<string, unknown> = {}, extra: Record<string, unknown> = {}) =>
    mb.runMergeBatch({ repo: env.repo, branches, base: 'main', remoteGate: 'off', stateDir: stateOf(env), ...extra },
      { kernelReview: () => ({ ok: true }), skipSync: true, gate: async () => ({ ok: true, host: 'mock' }), ...deps })
  /**
   * Wait for the detached review child's terminal ledger record (review_done / review_error). The only clock is the
   * test's own signal (the harness per-case budget): a fixed poll count raced the detached child under gate load.
   */
  const settledLedger = async (t: TestContext, stateDir: string) => {
    const file = join(stateDir, 'post-merge-reviews.jsonl')
    const read = () => (existsSync(file) ? readFileSync(file, 'utf8').trim().split('\n').map((l) => JSON.parse(l)) : [])
    while (!read().some((r) => r.kind === 'review_done' || r.kind === 'review_error')) await delay(25, undefined, { signal: t.signal })
    return read()
  }

  test('rush merge-batch CLI lands first, then the detached review invokes pinned Claude Opus once', async (t) => {
    assert.throws(() => mb.parseArgs(['a', '--review-model', 'opus']), /unknown flag: --review-model/)
    const env = setup(t)
    env.commit({ 'scripts/kernel-manifest.json': readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8') }, 'manifest')
    env.git('branch', 'review-base')
    const tip = env.commit({ 'src/a.ts': 'export const a = 1\n' }, 'feature')
    env.git('branch', 'feature')
    const reviewer = installReviewerShims(env)
    const result = await spawnAsync(t, process.execPath,
      [MERGE_SCRIPT, 'feature', '--base', 'review-base', '--remote-gate', 'off', '--json'], {
        // The harness case budget is the only clock: a fixed 5s timeout SIGTERMed a still-progressing child under load.
        cwd: env.repo, signal: t.signal,
        env: withReviewHostUnit(t, { ...GIT_ENV, ...reviewer.env, STUB_MODE: 'pass', KOVO_TMPDIR: env.aux, KOVO_GATE_STATE_DIR: env.aux,
          KOVO_MERGE_BATCH_GATE_CMD: 'test -f src/a.ts', KOVO_NO_OPUS_REVIEW: '0', KOVO_REVIEW_QUEUE_FILE: env.queueFile,
          KOVO_GATE_CACHE_BYPASS: '1', KOVO_MERGE_AUTO_PUSH: '0', KOVO_MERGE_AUTO_SYNC_FARM: '0' }),
      })
    assert.equal(result.status, 0, result.stderr || result.signal || 'merge-batch exited without a diagnostic')
    const summary = JSON.parse(result.stdout)
    assert.deepEqual(summary.merged, ['feature'])
    assert.equal(env.git('rev-parse', 'review-base'), tip)
    assert.equal(summary.postMergeReview.started, true)
    const ledger = await settledLedger(t, env.aux)
    assert.ok(ledger.some((r) => r.kind === 'review_done' && r.verdict === 'PASS'), JSON.stringify(ledger))
    const calls = reviewer.claudeCalls()
    assert.equal(calls.length, 1)
    assertPinnedClaude(calls[0])
    assert.equal(reviewer.usedCodex(), false)
  })

  describe('in-process runMergeBatch (process.env stubs)', { concurrency: 1 }, () => {
  test('a P0 never ejects: both branches land and the ledger blames ONLY the offending branch', async (t) => {
    const env = branchRepo(t, { good: { 'src/good.ts': 'export const g = 1\n' }, bad: { 'src/bad.ts': 'export const b = 1\n' } })
    withStub(t, env.stub, 'blame', join(env.aux, 'calls.txt'))
    const s = await run(env, ['good', 'bad'])
    assert.deepEqual(s.merged, ['good', 'bad'])
    assert.equal('opusFindings' in s, false, 'no never-filled opusFindings field (pmr-631ce481fe59)')
    assert.equal(s.gateCalls, 1)
    assert.equal(s.postMergeReview.started, true)
    assert.match(mb.formatTable(s), /post-merge review started rv-/)
    const findings = (await settledLedger(t, stateOf(env))).filter((r) => r.kind === 'finding')
    assert.deepEqual(findings.map((f) => [f.severity, f.ruleId, f.file, f.branch, f.status]), [['P0', 'R3', 'src/bad.ts', 'bad', 'open']])
    assert.equal(findings[0].proof, 'stub proof')
  })

  test('failed gates start no review; a crashed reviewer after a landing is a review_error record', async (t) => {
    const env = branchRepo(t, { a: { 'src/a.ts': '1\n' }, b: { 'src/b.ts': '2\n' } })
    const postMergeReview = () => assert.fail('no landing, no review')
    const s = await run(env, ['a', 'b'], { gate: async () => ({ ok: false, host: 'mock' }), postMergeReview })
    assert.deepEqual(s.failed, ['a', 'b'])
    assert.equal(s.postMergeReview, undefined)
    const env2 = branchRepo(t, { c: { 'src/c.ts': '3\n' } })
    withStub(t, env2.stub, 'crash', join(env2.aux, 'calls.txt'))
    const s2 = await run(env2, ['c'])
    assert.deepEqual(s2.merged, ['c'])
    const errors = (await settledLedger(t, stateOf(env2))).filter((r) => r.kind === 'review_error')
    assert.equal(errors.length, 1)
    assert.match(errors[0].reason, /exit 3/)
  })

  test('--no-opus-review and KOVO_NO_OPUS_REVIEW=1 disable the review', async (t) => {
    assert.equal(mb.parseArgs(['x', '--no-opus-review']).opusReview, false)
    const env = branchRepo(t, { a: { 'src/a.ts': '1\n' } })
    const postMergeReview = () => { throw new Error('review must not run') }
    assert.deepEqual((await run(env, ['a'], { postMergeReview }, { opusReview: false })).merged, ['a'])
    const env2 = branchRepo(t, { b: { 'src/b.ts': '1\n' } })
    using _env = withEnv({ KOVO_NO_OPUS_REVIEW: '1' })
    assert.deepEqual((await run(env2, ['b'], { postMergeReview })).merged, ['b'])
  })

  test('test-only batch fast-skips in-process without spawning the reviewer', async (t) => {
    const env = branchRepo(t, { a: { 'tests/a.test.ts': '1\n' } })
    const calls = join(env.aux, 'calls.txt')
    withStub(t, env.stub, 'crash', calls)
    const s = await run(env, ['a'])
    assert.deepEqual(s.merged, ['a'])
    assert.equal(s.postMergeReview.skipped, 'no_prod_files')
    assert.equal(existsSync(calls), false)
    // pmr-c0083969e332: an intentional skip is still ledgered (review_skipped), never a silent gap.
    const { readLedger, ledgerPath } = await import('../scripts/lib/post-merge-review-ledger.mts')
    const { records, malformed } = readLedger(ledgerPath(stateOf(env)))
    assert.equal(malformed, 0)
    assert.deepEqual(
      records.map((r) => (r.kind === 'review_skipped' ? [r.kind, r.reason, r.landed] : [r.kind])),
      [['review_skipped', 'no_prod_files', ['a']]],
    )
  })
  })
})
