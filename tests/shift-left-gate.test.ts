/**
 * shift-left-gate.mts: `$0` diff-gate + fingerprint ledger for the recurring shift-left audit sweep.
 * Real-process only: every case spawns the actual script against its own temp git repo, temp ledger,
 * temp red-lock and temp KOVO_STATE_DIR (worker registry); nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'shift-left-gate.mts',
)

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'shift-left-gate-'))
  tmpRoots.push(dir)
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
  Object.assign(env, {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Gate Test',
    GIT_AUTHOR_EMAIL: 'gate@test.invalid',
    GIT_COMMITTER_NAME: 'Gate Test',
    GIT_COMMITTER_EMAIL: 'gate@test.invalid',
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  let n = 0
  const commit = (files: Record<string, number>) => {
    n += 1
    for (const [file, lines] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, file)), { recursive: true })
      const body = Array.from({ length: lines }, (_, i) => `line ${i} rev ${n}`).join('\n')
      writeFileSync(join(repo, file), `${body}\n`)
    }
    git('add', '-A')
    git('commit', '-q', '-m', `change ${n}`)
    return git('rev-parse', 'HEAD')
  }
  // Defaults come from KOVO_STATE_DIR / KOVO_GATE_STATE_DIR, so no --ledger / --red-lock flags here.
  const ledger = join(state, 'shift-left-ledger.json')
  const redLock = join(state, 'main-red.lock')
  const run = (...args: string[]) => {
    const r = spawnSync(process.execPath, [SCRIPT, '--json', '--repo', repo, ...args], {
      encoding: 'utf8',
      env,
    })
    return { status: r.status, stderr: r.stderr, json: r.stdout ? JSON.parse(r.stdout) : null }
  }
  const gate = (...args: string[]) => {
    const r = run(...args)
    assert.equal(r.status, 0, r.stderr)
    return r.json
  }
  const poolJson = (
    weeklyPct: number,
    ratios: Array<[boolean, number]>,
    quota: { tier?: string; source?: string } = {},
  ) => {
    const p = join(dir, `pool-${weeklyPct}-${ratios.length}-${quota.source ?? 'none'}.json`)
    const nodes = ratios.map(([interactive, effectiveFreeRatio], i) => ({
      name: `node-${i}`,
      online: true,
      interactive,
      headroom: { effectiveFreeRatio },
    }))
    writeFileSync(p, JSON.stringify({ usageQuota: { ...quota, weeklyPct }, nodes }))
    return p
  }
  return { dir, repo, state, git, commit, ledger, redLock, run, gate, poolJson }
}

describe('shift-left diff gate (real process)', { concurrency: true }, () => {
  it('runs an initial sweep with the 12 lenses, then yields on a small delta after --mark-audited', () => {
    const s = sandbox()
    const head = s.commit({ 'src/a.ts': 3 })
    const first = s.gate('--no-pool-check')
    assert.equal(first.action, 'RUN_SWEEP')
    assert.equal(first.initialRun, true)
    assert.equal(first.headSha, head)
    assert.equal(first.lastAuditedSha, null)
    assert.deepEqual(first.thresholds.minCommits, 5)
    assert.deepEqual(first.thresholds.minLoc, 400)
    assert.equal(first.recommendedLenses.length, 12)
    for (const lens of first.recommendedLenses) {
      assert.equal(typeof lens.id, 'string')
      assert.ok(Array.isArray(lens.scopeGlobs) && lens.scopeGlobs.length > 0)
      assert.equal(typeof lens.focus, 'string')
    }
    assert.equal(new Set(first.recommendedLenses.map((l: { id: string }) => l.id)).size, 12)
    assert.deepEqual(first.activeLeaseFiles, [])
    assert.deepEqual(first.knownOpenFingerprints, [])
    assert.equal(existsSync(s.ledger), false, 'the gate itself never writes state')

    const marked = s.gate('--mark-audited', 'HEAD', '--summary', '{"lenses":12,"findings":0}')
    assert.equal(marked.action, 'MARKED_AUDITED')
    assert.equal(marked.lastAuditedSha, head)
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.deepEqual(ledger.runs[0].summary, { lenses: 12, findings: 0 })

    s.commit({ 'src/b.ts': 10, 'tests/big.test.ts': 900, 'src/c.test.ts': 900 })
    const small = s.gate('--no-pool-check')
    assert.equal(small.action, 'YIELD')
    assert.equal(small.reason, 'below_threshold')
    assert.equal(small.nonTestCommits, 1)
    assert.equal(small.nonTestChangedLoc, 10, 'tests/ and *.test.* never count')
    assert.equal(small.range, `${head}..HEAD`)
  })

  it('runs a sweep once non-test commits or LOC cross the threshold', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    s.gate('--mark-audited', 'HEAD')
    for (let i = 0; i < 5; i++) s.commit({ [`scripts/s${i}.mts`]: 2 })
    const byCommits = s.gate('--no-pool-check')
    assert.equal(byCommits.action, 'RUN_SWEEP')
    assert.equal(byCommits.nonTestCommits, 5)
    assert.equal(byCommits.initialRun, false)

    s.gate('--mark-audited', 'HEAD')
    s.commit({ 'worker/big.ts': 450 })
    const byLoc = s.gate('--no-pool-check')
    assert.equal(byLoc.action, 'RUN_SWEEP')
    assert.equal(byLoc.nonTestCommits, 1)
    assert.equal(byLoc.nonTestChangedLoc, 450)
    assert.equal(s.gate('--no-pool-check', '--min-loc', '451').reason, 'below_threshold')
  })

  it('treats an unreachable lastAuditedSha as a fresh sweep', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    writeFileSync(
      s.ledger,
      JSON.stringify({ lastAuditedSha: 'f'.repeat(40), runs: [], findings: {} }),
    )
    const out = s.gate('--no-pool-check')
    assert.equal(out.action, 'RUN_SWEEP')
    assert.equal(out.lastAuditedReachable, false)
    assert.equal(out.initialRun, false)
  })

  it('yields on main-red.lock before reading the ledger', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    writeFileSync(s.redLock, 'verify.yml red on abc123\n')
    writeFileSync(s.ledger, '{not json')
    const out = s.gate('--no-pool-check')
    assert.equal(out.action, 'YIELD')
    assert.equal(out.reason, 'main_red_lock')
    assert.equal(out.redLockReason, 'verify.yml red on abc123')
  })

  it('yields on low headless headroom, high weekly quota, running workers, or missing pool status', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    // Interactive node headroom never rescues low headless headroom.
    const low = s.gate(
      '--pool-json',
      s.poolJson(90, [
        [false, 0.2],
        [true, 0.9],
      ]),
    )
    assert.equal(low.action, 'YIELD')
    assert.equal(low.reason, 'low_cluster_headroom')
    assert.equal(low.poolHeadroomPct, 20)
    // weeklyPct is the REMAINING share: 5% left = 95% consumed.
    const quota = s.gate('--pool-json', s.poolJson(5, [[false, 0.9]]))
    assert.equal(quota.reason, 'claude_quota_guard')
    assert.equal(quota.weeklyConsumedPct, 95)
    const ok = s.gate('--pool-json', s.poolJson(50, [[false, 0.3]]))
    assert.equal(ok.action, 'RUN_SWEEP')
    assert.equal(ok.poolHeadroomPct, 30)
    assert.equal(ok.weeklyConsumedPct, 50)

    const bad = join(s.dir, 'missing-pool.json')
    assert.equal(s.gate('--pool-json', bad).reason, 'pool_status_unavailable')

    const registry = join(s.state, 'worker-registry.json')
    const worker = { status: 'running', mode: 'implement', stream: 'fix-x', pid: process.pid }
    writeFileSync(registry, JSON.stringify({ workers: { 'fix-x': worker } }))
    const wave = s.gate('--pool-json', s.poolJson(90, [[false, 0.9]]))
    assert.equal(wave.reason, 'active_p0_wave')
    writeFileSync(registry, '{broken')
    assert.equal(s.gate('--pool-json', bad).reason, 'worker_registry_unreadable')
    assert.equal(s.gate('--no-pool-check').action, 'RUN_SWEEP')
  })

  it('ignores non-CLI agy-usage quota readings (tier full) but still yields on genuine CLI exhaustion', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    // pool-scheduler classifies agy-usage snapshots as tier `full`: 9.36% remaining is NOT 90.64% consumed.
    const agy = s.gate(
      '--pool-json',
      s.poolJson(9.36, [[false, 0.9]], { tier: 'full', source: 'agy-usage-non-cli' }),
    )
    assert.equal(agy.action, 'RUN_SWEEP')
    assert.equal(agy.weeklyConsumedPct, null)
    const cli = s.gate(
      '--pool-json',
      s.poolJson(9.36, [[false, 0.9]], { tier: 'r305_only', source: 'file' }),
    )
    assert.equal(cli.action, 'YIELD')
    assert.equal(cli.reason, 'claude_quota_guard')
    assert.equal(cli.weeklyConsumedPct, 90.6)
  })

  it('upserts findings by fingerprint with status history and surfaces them in the gate', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const base = { file: 'src/a.ts', symbol: 'parse', class: 'silent-catch', severity: 'P1' }
    const first = s.gate('--record-finding', JSON.stringify(base))
    assert.equal(first.fingerprint, 'src/a.ts:parse:silent-catch')
    assert.equal(first.created, true)
    const dup = s.gate(
      '--record-finding',
      JSON.stringify({ ...base, summary: 'swallows parse error' }),
    )
    assert.equal(dup.created, false)
    assert.equal(dup.transitioned, false)
    assert.equal(dup.finding.history.length, 1)
    const flight = s.gate(
      '--record-finding',
      JSON.stringify({ ...base, status: 'in_flight', fixBranch: 'agents/fix-a' }),
    )
    assert.equal(flight.finding.summary, 'swallows parse error', 'unspecified fields are preserved')
    s.gate('--record-finding', JSON.stringify({ fingerprint: 'custom-fp', status: 'fixed' }))
    const fixed = s.gate('--record-finding', JSON.stringify({ ...base, status: 'fixed' }))
    assert.deepEqual(
      fixed.finding.history.map((h: { status: string }) => h.status),
      ['open', 'in_flight', 'fixed'],
    )
    assert.equal(fixed.finding.fixBranch, 'agents/fix-a')
    s.gate('--record-finding', JSON.stringify({ fingerprint: 'still-open' }))

    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.deepEqual(Object.keys(ledger.findings).sort(), [
      'custom-fp',
      'src/a.ts:parse:silent-catch',
      'still-open',
    ])
    const out = s.gate('--no-pool-check')
    assert.deepEqual(out.knownOpenFingerprints, ['still-open'])
    assert.deepEqual(out.knownFixedFingerprints, ['custom-fp', 'src/a.ts:parse:silent-catch'])

    const badStatus = s.run('--record-finding', JSON.stringify({ ...base, status: 'done' }))
    assert.equal(badStatus.status, 1)
    assert.equal(s.run('--record-finding', '{"file":"x"}').status, 1)
  })

  it('rejects the retired --red-lock / --min-commits flags (exit 1)', () => {
    const s = sandbox()
    for (const retired of ['--red-lock', '--min-commits']) {
      const r = s.run(retired, '5')
      assert.equal(r.status, 1, retired)
      assert.match(r.stderr, /Unknown option/)
    }
  })

  it('exits 2 on a corrupt ledger and never overwrites it', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    writeFileSync(s.ledger, '{corrupt')
    for (const args of [
      ['--no-pool-check'],
      ['--mark-audited', 'HEAD'],
      ['--record-finding', '{"fingerprint":"x"}'],
    ]) {
      const r = s.run(...args)
      assert.equal(r.status, 2, `${args[0]}: ${r.stderr}`)
      assert.match(r.stderr, /corrupt ledger/)
    }
    assert.equal(readFileSync(s.ledger, 'utf8'), '{corrupt')
  })

  it('retains only the last 50 audited runs', () => {
    const s = sandbox()
    s.commit({ 'src/a.ts': 3 })
    const runs = Array.from({ length: 50 }, (_, i) => ({ sha: `old${i}` }))
    writeFileSync(s.ledger, JSON.stringify({ lastAuditedSha: null, runs, findings: {} }))
    assert.equal(s.gate('--mark-audited', 'HEAD').runs, 50)
    const ledger = JSON.parse(readFileSync(s.ledger, 'utf8'))
    assert.equal(ledger.runs[0].sha, 'old1')
    assert.equal(s.run('--mark-audited', 'deadbeef').status, 1)
  })
})
