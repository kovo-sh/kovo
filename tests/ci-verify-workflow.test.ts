/**
 * Plan K CI speedup contract for `.github/workflows/verify.yml`:
 *  1. `fast-tests` and `e2e-ui` are 4-way matrices (fail-fast off) whose `--shard ${{ matrix.shard }}/N`
 *     denominator equals the matrix length, and run-fast-tests.sh partitions the UI tier exactly
 *     (0 dropped, 0 duplicated) for that N, so no suite is skipped by sharding.
 *  2. Shard-invariant extras (build-artifact contracts) run on exactly one e2e-ui shard.
 *  3. `npm run test:boundaries` runs in its own parallel `boundaries` job (never on the docker-smoke
 *     critical path); `docker-smoke` stays Docker-only and is the only GHA Buildx cache writer.
 *  4. NODE_COMPILE_CACHE + tsc `.tsbuildinfo` caches are restored per job/shard and only saved from
 *     `main` pushes; tsc still feeds check-tsc-budget.ts (enforced after the buildinfo save so a budget
 *     failure cannot latch the cache stale), and every `| tee` runs under pipefail.
 *  5. The `verify` aggregator needs EVERY other job and fails closed on any non-success result.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { test } from 'node:test'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const VERIFY_YML = join(REPO_ROOT, '.github/workflows/verify.yml')
const RUN_FAST_TESTS_SH = join(REPO_ROOT, 'scripts/run-fast-tests.sh')

type Step = { id?: string; name?: string; if?: string; run?: string; uses?: string; with?: Record<string, unknown>; env?: Record<string, unknown> }
const INSTALL_CHROMIUM = './.github/actions/install-chromium'
type Job = {
  needs?: string[] | string
  if?: string
  env?: Record<string, unknown>
  strategy?: { 'fail-fast'?: boolean; matrix?: { shard?: number[] } }
  steps?: Step[]
}

function loadYaml(path: string): { raw: string; doc: unknown } {
  const raw = readFileSync(path, 'utf8')
  const py = spawnSync('python3', ['-c', 'import json, sys, yaml; print(json.dumps(yaml.safe_load(sys.stdin.read())))'], {
    input: raw,
    encoding: 'utf8',
  })
  assert.equal(py.status, 0, `${path} is not valid YAML: ${py.stderr}`)
  return { raw, doc: JSON.parse(py.stdout) }
}

function loadWorkflow(): { raw: string; jobs: Record<string, Job> } {
  const { raw, doc } = loadYaml(VERIFY_YML)
  const { jobs } = doc as { jobs?: Record<string, Job> }
  assert.ok(jobs, 'verify.yml must define jobs')
  return { raw, jobs }
}

const steps = (job: Job | undefined): Step[] => job?.steps ?? []
const runText = (job: Job | undefined): string => steps(job).map(s => s.run ?? '').join('\n')
const stepText = (job: Job | undefined): string =>
  steps(job).map(s => [s.name, s.uses, s.run].filter(Boolean).join('\n')).join('\n')

function shardMatrix(job: Job | undefined, name: string, expected: number[]): number[] {
  assert.equal(job?.strategy?.['fail-fast'], false, `${name} strategy.fail-fast must be false`)
  const shards = job?.strategy?.matrix?.shard ?? []
  assert.deepEqual(shards, expected, `${name} must run shards [${expected.join(', ')}]`)
  return shards
}

test('fast-tests is 14-way and e2e-ui 4-way sharded with a matching --shard denominator', () => {
  const { jobs } = loadWorkflow()
  const parts = Array.from({ length: 14 }, (_, i) => i + 1)
  const fastN = shardMatrix(jobs['fast-tests'], 'fast-tests', parts).length
  assert.ok(
    runText(jobs['fast-tests']).includes(
      `bash scripts/run-fast-tests.sh --suites-only --quarantine tests/QUARANTINE.json --jobs 2 --shard \${{ matrix.shard }}/${fastN}`,
    ),
    `fast-tests must run --shard \${{ matrix.shard }}/${fastN}`,
  )
  const uiN = shardMatrix(jobs['e2e-ui'], 'e2e-ui', [1, 2, 3, 4]).length
  const uiRuns = steps(jobs['e2e-ui']).filter(s => s.run?.includes('--ui-only'))
  assert.equal(uiRuns.length, 1, 'e2e-ui must run the tests/ui tier exactly once per shard')
  assert.equal(
    uiRuns[0]!.run,
    `bash scripts/run-fast-tests.sh --suites-only --ui-only --quarantine tests/QUARANTINE.json --jobs 2 --shard \${{ matrix.shard }}/${uiN}`,
  )
  assert.equal(uiRuns[0]!.if, undefined, 'the UI tier step must run on every shard')
  // Every shard needs the SSR bundle + Chromium before the UI tier.
  const ui = steps(jobs['e2e-ui'])
  const build = ui.findIndex(s => s.run === 'npm run build')
  const install = ui.findIndex(s => s.uses === INSTALL_CHROMIUM)
  const uiTier = ui.indexOf(uiRuns[0]!)
  assert.ok(build >= 0 && install >= 0 && build < uiTier && install < uiTier, 'e2e-ui must build + install Chromium before the UI tier')
  const shardGated = ui.filter(s => s.if !== undefined && /matrix\.shard/.test(s.if)).map(s => s.name)
  assert.deepEqual(shardGated, ['Run build-artifact contracts (skip without build/; fast-tests no longer builds)'], 'only build-artifact contracts may be shard-gated')
})

test('run-fast-tests.sh --ui-only --shard k/N partitions the UI tier exactly for the workflow N', () => {
  const { jobs } = loadWorkflow()
  const n = shardMatrix(jobs['e2e-ui'], 'e2e-ui', [1, 2, 3, 4]).length
  const runCheck = (extra: string[]) => {
    const res = spawnSync(
      'bash',
      [RUN_FAST_TESTS_SH, '--suites-only', '--check-only', '--ui-only', '--json', '--jobs', '2', '--quarantine', 'tests/QUARANTINE.json', ...extra],
      { cwd: REPO_ROOT, encoding: 'utf8', timeout: 60_000 },
    )
    assert.equal(res.status, 0, `run-fast-tests --check-only ${extra.join(' ')} failed: ${res.stderr}`)
    return JSON.parse(res.stdout) as { ok: boolean; fast: number; orphans: string[]; shardFiles?: string[] }
  }
  const full = runCheck([])
  assert.equal(full.ok, true)
  assert.ok(full.fast >= 4, `expected >= 4 UI suites, got ${full.fast}`)
  const seen = new Map<string, number>()
  for (let k = 1; k <= n; k += 1) {
    const shard = runCheck(['--shard', `${k}/${n}`])
    assert.equal(shard.ok, true)
    assert.equal(shard.fast, full.fast, 'every shard must validate the same full UI inventory')
    assert.deepEqual(shard.orphans, [], 'sharding must not produce orphan false positives')
    const files = shard.shardFiles ?? []
    assert.ok(files.length > 0, `UI shard ${k}/${n} is empty`)
    for (const f of files) seen.set(f, (seen.get(f) ?? 0) + 1)
  }
  const dupes = [...seen].filter(([, c]) => c > 1).map(([f]) => f)
  assert.deepEqual(dupes, [], `UI suites duplicated across shards: ${dupes.join(', ')}`)
  assert.equal(seen.size, full.fast, `UI shards cover ${seen.size}/${full.fast} suites`)
})

test('build-artifact contracts run on exactly one e2e-ui shard', () => {
  const { jobs } = loadWorkflow()
  const shards = shardMatrix(jobs['e2e-ui'], 'e2e-ui', [1, 2, 3, 4])
  const contracts = steps(jobs['e2e-ui']).filter(s => s.run?.includes('--file tests/cli-mcp-build-hash.test.ts'))
  assert.equal(contracts.length, 1)
  const m = /^matrix\.shard == (\d+)$/.exec(contracts[0]!.if ?? '')
  assert.ok(m && shards.includes(Number(m[1])), `build-artifact contracts must be pinned to one existing shard, got if: ${contracts[0]!.if}`)
  for (const f of ['cli-mcp-build-hash', 'tw4-foundation', 'arch-u1u4-ui-scale', 't1-killswitch-nav']) {
    assert.ok(contracts[0]!.run!.includes(`--file tests/${f}.test.ts`), `build-artifact contracts dropped ${f}`)
  }
})

test('test:boundaries runs in its own parallel job; docker-smoke is Docker-only and the sole cache writer', () => {
  const { jobs } = loadWorkflow()
  const withBoundaries = Object.entries(jobs).filter(([, j]) => runText(j).includes('npm run test:boundaries')).map(([n]) => n)
  assert.deepEqual(withBoundaries, ['boundaries'], 'npm run test:boundaries must run exactly once, in the boundaries job')

  const boundaries = steps(jobs.boundaries)
  const workerBuild = boundaries.findIndex(s => s.uses?.startsWith('docker/build-push-action@') && s.with?.context === './worker')
  const run = boundaries.findIndex(s => s.run === 'npm run test:boundaries')
  const chromium = boundaries.findIndex(s => s.uses === INSTALL_CHROMIUM)
  assert.ok(workerBuild >= 0 && chromium >= 0 && workerBuild < run && chromium < run, 'boundaries needs kovo-worker:local + Chromium first')
  const bw = boundaries[workerBuild]!.with!
  assert.match(String(bw.tags), /kovo-worker:local/)
  assert.equal(bw['cache-from'], 'type=gha,scope=kovo-worker-amd64')
  assert.equal(bw['cache-to'], undefined, 'boundaries must read the worker cache read-only (docker-smoke owns writes)')
  assert.equal(boundaries[run]!.env?.KOVO_ALLOW_LOCAL_MODEL, '1')

  const docker = stepText(jobs['docker-smoke'])
  assert.doesNotMatch(docker, /playwright|install-chromium/i, 'docker-smoke must not install Playwright/Chromium')
  assert.match(docker, /bash scripts\/docker-smoke\.sh/)
  assert.match(docker, /bash scripts\/docker-prod-smoke\.sh/)
  for (const s of steps(jobs['docker-smoke']).filter(x => x.uses?.startsWith('docker/build-push-action@'))) {
    assert.match(String(s.with?.['cache-from']), /^type=gha,scope=kovo-(?:worker-amd64|server)$/)
    assert.match(String(s.with?.['cache-to']), /type=gha,mode=max,scope=kovo-(?:worker-amd64|server)/)
  }
})

test('compile cache + tsbuildinfo are restored per job/shard, saved only from main pushes, and tsc stays budgeted', () => {
  const { jobs } = loadWorkflow()
  for (const [name, sharded] of [['static-and-typecheck', false], ['fast-tests', true], ['e2e-ui', true]] as const) {
    const job = jobs[name]
    assert.equal(job?.env?.NODE_COMPILE_CACHE, '/tmp/node-compile-cache', `${name} must set NODE_COMPILE_CACHE`)
    const restore = steps(job).find(s => s.uses?.startsWith('actions/cache/restore@v4') && s.with?.path === '/tmp/node-compile-cache')
    assert.ok(restore?.id, `${name} must restore the Node compile cache with an id`)
    const key = String(restore.with?.key)
    assert.match(key, /\$\{\{ runner\.os \}\}/, `${name} compile cache key must include the OS`)
    assert.match(key, /hashFiles\('package-lock\.json'/, `${name} compile cache key must include the lockfile`)
    if (sharded) assert.match(key, /\$\{\{ matrix\.shard \}\}/, `${name} compile cache key must be per shard`)
    assert.ok(String(restore.with?.['restore-keys'] ?? '').trim().length > 0, `${name} must declare restore-keys`)
    const restoreIdx = steps(job).indexOf(restore)
    const npmCi = steps(job).findIndex(s => s.run === 'npm ci')
    assert.ok(restoreIdx < npmCi, `${name} must restore the compile cache before npm ci`)
    const save = steps(job).find(s => s.uses?.startsWith('actions/cache/save@v4') && s.with?.path === '/tmp/node-compile-cache')
    assert.ok(save, `${name} must save the Node compile cache`)
    assert.equal(save.with?.key, `\${{ steps.${restore.id}.outputs.cache-primary-key }}`)
    assert.match(String(save.if), /github\.event_name == 'push'/, `${name} must only save caches from main pushes`)
    assert.match(String(save.if), /github\.ref == 'refs\/heads\/main'/, `${name} must not save caches from release/v* pushes`)
  }
  for (const name of ['fast-tests', 'e2e-ui']) {
    assert.equal(jobs[name]?.env?.KOVO_FAST_TEST_COMPILE_CACHE, '/tmp/node-compile-cache', `${name} must hand the cache to run-fast-tests.sh`)
  }

  const st = steps(jobs['static-and-typecheck'])
  const tsbuild = st.find(s => s.uses?.startsWith('actions/cache/restore@v4') && s.with?.path === '.kovo/tsc.tsbuildinfo')
  assert.ok(tsbuild?.id, 'static-and-typecheck must restore .kovo/tsc.tsbuildinfo')
  const tsc = st.find(s => s.run?.includes('npm run check --'))
  assert.ok(tsc, 'static-and-typecheck must run npm run check')
  assert.match(tsc.run!, /--incremental --tsBuildInfoFile \.kovo\/tsc\.tsbuildinfo --extendedDiagnostics/)
  assert.match(tsc.run!, /\| tee \/tmp\/tsc-extended-diagnostics\.txt/)
  assert.equal(tsc.env?.NODE_OPTIONS, '--max-old-space-size=6144')
  const tsSave = st.find(s => s.uses?.startsWith('actions/cache/save@v4') && s.with?.path === '.kovo/tsc.tsbuildinfo')
  assert.match(String(tsSave?.if), /github\.event_name == 'push'/)
  assert.match(String(tsSave?.if), /github\.ref == 'refs\/heads\/main'/)
  assert.doesNotMatch(String(tsSave?.if), /always\(\)|failure\(\)|!cancelled\(\)/, 'buildinfo is saved only after a clean typecheck')
  // The budget is enforced unconditionally on the same diagnostics, but only AFTER the buildinfo save: a budget
  // failure that also skipped the save latched main red (every later push re-checked from one stale cache).
  const budget = st.find(s => /node scripts\/check-tsc-budget\.ts --from-file \/tmp\/tsc-extended-diagnostics\.txt/.test(s.run ?? ''))
  assert.ok(budget, 'static-and-typecheck must enforce check-tsc-budget.ts on the tsc diagnostics')
  assert.equal(budget.if, undefined, 'the tsc budget step must run unconditionally')
  assert.equal((budget as { 'continue-on-error'?: unknown })['continue-on-error'], undefined, 'the tsc budget must fail the job')
  // Native tsc memory scales with --checkers: the budget must judge the run at the exact count tsc ran with.
  const tscCheckers = /--checkers (\d+)\b/.exec(tsc.run!)?.[1]
  assert.ok(tscCheckers, 'the CI typecheck must pin its native --checkers count')
  assert.equal(/--checkers (\d+)\b/.exec(budget.run!)?.[1], tscCheckers, 'the tsc budget must judge the same checker count')
  assert.ok(st.indexOf(tsbuild) < st.indexOf(tsc) && st.indexOf(tsc) < st.indexOf(tsSave!) && st.indexOf(tsSave!) < st.indexOf(budget))

  // The default `bash -e` step shell has no pipefail, so any `| tee` would mask the producer's exit code.
  for (const [name, job] of Object.entries(jobs)) {
    for (const s of steps(job)) {
      if (s.run && /\|\s*tee\b/.test(s.run)) {
        assert.match(s.run, /set -[a-z]*o pipefail|set -o pipefail/, `${name}: '${s.name}' pipes into tee without pipefail`)
      }
    }
  }
})

test('fast-tests installs ripgrep before the suites, mirroring the worker image runtime', () => {
  const { jobs } = loadWorkflow()
  const fast = steps(jobs['fast-tests'])
  const install = fast.findIndex(s => /apt-get install[^\n]*\bripgrep\b/.test(s.run ?? ''))
  const suites = fast.findIndex(s => (s.run ?? '').includes('bash scripts/run-fast-tests.sh --suites-only'))
  assert.ok(install >= 0, 'fast-tests must apt-get install ripgrep (workspace rg / Patch Author rg tool suites)')
  assert.ok(install < suites, 'ripgrep must be installed before the fast suites run')
  const dockerfile = readFileSync(join(REPO_ROOT, 'worker/Dockerfile'), 'utf8')
  assert.match(dockerfile, /apt-get install[^\n]*\bripgrep\b/, 'worker image is the runtime ripgrep contract CI mirrors')
})

test('fast-tests and e2e-ui get Chromium from the one shared action, and a skip for want of it fails them', () => {
  const { raw, jobs } = loadWorkflow()
  for (const name of ['fast-tests', 'e2e-ui']) {
    const all = steps(jobs[name])
    const install = all.findIndex(s => s.uses === INSTALL_CHROMIUM)
    const suites = all.findIndex(s => (s.run ?? '').includes('bash scripts/run-fast-tests.sh'))
    assert.ok(install > all.findIndex(s => s.run === 'npm ci') && install < suites, `${name} must install Chromium before the suites`)
    assert.equal(all[install]!.if, undefined, `${name} must install it in every part`)
    assert.equal(jobs[name]?.env?.KOVO_REQUIRE_BROWSER_TESTS, '1', `${name} must say that the browser is there`)
  }
  assert.doesNotMatch(raw, /playwright install/, 'no job may have its own copy of the steps')

  type Action = { runs: { using: string; steps: (Step & { shell?: string })[] } }
  const action = loadYaml(join(REPO_ROOT, INSTALL_CHROMIUM, 'action.yml')).doc as Action
  assert.equal(action.runs.using, 'composite')
  const own = action.runs.steps
  for (const s of own) assert.ok(s.uses ? /@[0-9a-f]{40}$/.test(s.uses) : s.shell === 'bash', `step '${s.name}'`)
  const at = (re: RegExp) => own.findIndex(s => re.test(s.run ?? ''))
  const cache = own.findIndex(s => s.uses?.startsWith('actions/cache@'))
  const order = [cache, at(/playwright install-deps chromium/), at(/playwright install chromium/), at(/unprivileged_userns=0/), at(/launchPlaywrightChromium/)]
  assert.ok(order.every((n, i) => n >= 0 && (i === 0 || n > order[i - 1]!)), `steps missing or out of order: ${order.join(', ')}`)
  assert.equal(own[order[2]!]!.if, `steps.${own[cache]!.id}.outputs.cache-hit != 'true'`)
})

test('plain-docker-suites lifts the userns restriction before the suites, as the preflight of `kovo up` demands', () => {
  const plain = steps(loadWorkflow().jobs['plain-docker-suites'])
  const lift = plain.findIndex(s => /sysctl -w kernel\.apparmor_restrict_unprivileged_userns=0/.test(s.run ?? ''))
  const suites = plain.findIndex(s => /mac-docker-suites\.mts/.test(s.run ?? ''))
  assert.ok(lift >= 0 && suites >= 0 && lift < suites, 'the restriction must be lifted before the suites run')
  assert.equal(plain[lift]!.if, undefined, 'the restriction must be lifted on every run')
})

test('verify aggregator needs every job and fails closed on any non-success result', () => {
  const { jobs } = loadWorkflow()
  const verify = jobs.verify
  assert.ok(verify, 'verify job must exist')
  const needs = Array.isArray(verify.needs) ? verify.needs : [verify.needs]
  const others = Object.keys(jobs).filter(n => n !== 'verify').sort()
  assert.deepEqual([...needs].sort(), others, 'verify must need every other job')
  for (const required of ['static-and-typecheck', 'fast-tests', 'e2e-ui', 'boundaries', 'docker-smoke', 'plain-docker-suites']) {
    assert.ok(needs.includes(required), `verify must need ${required}`)
  }
  assert.equal(verify.if, 'always()', 'verify must run even when a needed job failed or was cancelled')
  const gate = steps(verify)
  assert.equal(gate.length, 1)
  const step = gate[0]!
  assert.equal(step.env?.NEEDS_JSON, '${{ toJSON(needs) }}')
  assert.deepEqual(String(step.env?.REQUIRED_JOBS).split(/\s+/).sort(), others, 'REQUIRED_JOBS must list every needed job')
  assert.match(step.run!, /set -euo pipefail/)
  assert.match(step.run!, /\.result \/\/ "missing"/, 'a required job absent from needs must count as missing')
  assert.match(step.run!, /if \[ "\$res" != "success" \]/, 'anything but success (failure/cancelled/skipped) must fail')
  assert.match(step.run!, /is not in REQUIRED_JOBS/, 'unlisted needs entries must fail closed')
  assert.match(step.run!, /exit "\$failed"/)
})

test('verify gate script fails closed on failure, cancelled, skipped, and missing results', (t) => {
  const { jobs } = loadWorkflow()
  const step = steps(jobs.verify)[0]!
  const required = String(step.env?.REQUIRED_JOBS)
  const names = required.split(/\s+/)
  const runGate = (needs: Record<string, { result: string }>) =>
    spawnSync('bash', ['-c', step.run!], {
      encoding: 'utf8',
      env: { PATH: process.env.PATH ?? '/usr/bin:/bin', NEEDS_JSON: JSON.stringify(needs), REQUIRED_JOBS: required },
    })
  const all = (result: string) => Object.fromEntries(names.map(n => [n, { result }]))
  if (spawnSync('jq', ['--version']).status !== 0) {
    t.skip('jq not installed (it ships on every GitHub ubuntu runner)')
    return
  }
  assert.equal(runGate(all('success')).status, 0, 'all-success must pass')
  for (const bad of ['failure', 'cancelled', 'skipped']) {
    const needs = all('success')
    needs[names[1]!] = { result: bad }
    assert.notEqual(runGate(needs).status, 0, `${bad} must fail the gate`)
  }
  const missing = all('success')
  delete missing[names[0]!]
  assert.notEqual(runGate(missing).status, 0, 'a missing required job must fail the gate')
  assert.notEqual(runGate({ ...all('success'), extra: { result: 'success' } }).status, 0, 'unlisted needs must fail the gate')
})

test('a re-run of either main workflow queues under its own sha, so a later push never cancels it', () => {
  for (const file of ['verify.yml', 'candidate-smoke.yml']) {
    const text = readFileSync(join(REPO_ROOT, '.github/workflows', file), 'utf8')
    const group = /^concurrency:\n {2}group: (.+)$/m.exec(text)?.[1] ?? ''
    assert.match(group, /\(github\.run_attempt > 1 && github\.sha\) \|\| github\.ref \}\}$/, file)
  }
})

test('every full-history job creates a local main on release/v* pushes, right after checkout', () => {
  const { jobs } = loadWorkflow()
  const fullHistory = Object.entries(jobs).filter(([, job]) =>
    steps(job).some(s => s.uses?.startsWith('actions/checkout@') && s.with?.['fetch-depth'] === 0),
  )
  assert.deepEqual(fullHistory.map(([name]) => name).sort(), ['e2e-ui', 'fast-tests', 'plain-docker-suites', 'static-and-typecheck'])
  const scripts = new Set<string>()
  for (const [name, job] of fullHistory) {
    const all = steps(job)
    const checkout = all.findIndex(s => s.uses?.startsWith('actions/checkout@'))
    const local = all.filter(s => s.name === 'Create local main for release-branch checks')
    assert.equal(local.length, 1, `${name} must create a local main exactly once`)
    // Next to checkout, so it precedes setup-node, the static-check base and every check or suite.
    assert.equal(all.indexOf(local[0]!), checkout + 1, `${name} must create it right after checkout`)
    assert.equal(local[0]!.if, "startsWith(github.ref, 'refs/heads/release/v')", name)
    scripts.add(local[0]!.run!)
  }
  assert.equal(scripts.size, 1, 'the jobs must run the same script')
  const st = steps(jobs['static-and-typecheck'])
  const base = st.findIndex(s => s.run?.includes('--resolve-ci-base'))
  assert.ok(base > st.findIndex(s => s.run === [...scripts][0]), 'the static-check base stays a separate, later step')
})
