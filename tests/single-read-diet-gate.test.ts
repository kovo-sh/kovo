/**
 * single-read-diet-gate.mjs: `$0` hot-file single-read diet gate. Hermetic: every case builds its own temp git
 * repo, state dir, and pool-status JSON; nothing touches ~/.config or runs the live pool scheduler.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const SCRIPT = resolve(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  'scripts',
  'single-read-diet-gate.mjs',
)

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

const cleanEnv = (): NodeJS.ProcessEnv => {
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env)) {
    if (!k.startsWith('GIT_') && k !== 'KOVO_STATE_DIR' && k !== 'KOVO_GATE_STATE_DIR') env[k] = v
  }
  return {
    ...env,
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_AUTHOR_NAME: 'Diet Test',
    GIT_AUTHOR_EMAIL: 'diet@test.invalid',
    GIT_COMMITTER_NAME: 'Diet Test',
    GIT_COMMITTER_EMAIL: 'diet@test.invalid',
  }
}

function git(cwd: string, ...args: string[]) {
  const r = spawnSync('git', args, { cwd, env: cleanEnv(), encoding: 'utf8' })
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}

const linesFile = (n: number) =>
  Array.from({ length: n }, (_, i) => `export const v${i} = ${i}`).join('\n') + '\n'
const wideFile = () => `export const blob = '${'x'.repeat(47_000)}'\n`

function write(repo: string, rel: string, text: string) {
  mkdirSync(dirname(join(repo, rel)), { recursive: true })
  writeFileSync(join(repo, rel), text)
}

/** Temp repo: kernel manifest, over-limit files with differing churn, an under-limit file, and test files. */
function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'diet-gate-'))
  tmpRoots.push(dir)
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(state)
  git(repo, 'init', '-q', '-b', 'main')
  write(repo, 'scripts/kernel-manifest.json', JSON.stringify({ files: ['src/server/proof.ts'] }))
  write(repo, 'src/hot.ts', linesFile(801)) // > 800 lines
  write(repo, 'src/wide.ts', wideFile()) // 1 line, > 46,080 bytes
  write(repo, 'src/server/proof.ts', linesFile(900)) // manifest kernel member
  write(repo, 'src/server/kernel/oracles/big.ts', linesFile(850)) // kernel dir member
  write(repo, 'src/small.ts', linesFile(800)) // exactly at the boundary: not over
  write(
    repo,
    'src/table.ts',
    `export const rows = [\n${linesFile(0)}${Array.from({ length: 900 }, (_, i) => `  'r${i}',`).join('\n')}\n]\n`,
  )
  write(repo, 'tests/huge.test.ts', linesFile(2000))
  write(repo, 'src/huge.test.ts', linesFile(2000))
  write(repo, 'docs/huge.ts', linesFile(2000)) // outside scan roots
  git(repo, 'add', '-A')
  git(repo, 'commit', '-qm', 'init')
  // Churn: hot.ts +3, wide.ts +1, proof.ts +2.
  for (const [rel, n] of [
    ['src/hot.ts', 3],
    ['src/wide.ts', 1],
    ['src/server/proof.ts', 2],
  ] as const) {
    for (let i = 0; i < n; i++) {
      write(
        repo,
        rel,
        rel === 'src/wide.ts'
          ? wideFile() + `// ${i}\n`
          : linesFile(rel === 'src/hot.ts' ? 802 + i : 901 + i),
      )
      git(repo, 'commit', '-qam', `edit ${rel} ${i}`)
    }
  }
  const pool = (
    o: { weeklyPct?: number | null; nodes?: unknown[]; tier?: string; source?: string } = {},
  ) => {
    const p = join(dir, `pool-${Math.random().toString(36).slice(2)}.json`)
    const nodes = o.nodes ?? [
      { name: 'local', online: true, interactive: true, headroom: { effectiveFreeRatio: 0.2 } },
      { name: 'w1', online: true, interactive: false, headroom: { effectiveFreeRatio: 0.9 } },
    ]
    const usageQuota = { tier: o.tier, source: o.source, weeklyPct: o.weeklyPct ?? null }
    writeFileSync(p, JSON.stringify({ usageQuota, nodes }))
    return p
  }
  return { dir, repo, state, pool }
}

function run(repo: string, state: string, poolPath: string, ...extra: string[]) {
  const args = [
    SCRIPT,
    '--json',
    '--repo-dir',
    repo,
    '--state-dir',
    state,
    '--pool-json',
    poolPath,
    ...extra,
  ]
  const r = spawnSync(process.execPath, args, { env: cleanEnv(), encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

const now = () => new Date().toISOString()
const registry = (state: string, workers: Record<string, unknown>) =>
  writeFileSync(join(state, 'worker-registry.json'), JSON.stringify({ workers }))

describe('single-read-diet-gate YIELD conditions', () => {
  it('yields on main-red.lock before anything else', () => {
    const { repo, state, pool } = sandbox()
    writeFileSync(join(state, 'main-red.lock'), 'gate red at abc123\n')
    const out = run(repo, state, pool({ weeklyPct: 1 }))
    assert.equal(out.action, 'YIELD')
    assert.equal(out.reason, 'main_red_lock')
    assert.equal(out.redLockReason, 'gate red at abc123')
    assert.deepEqual(out.candidates, [])
  })

  it('yields on an active non-diet P0 wave; diet, research, and dead workers do not count', () => {
    const { repo, state, pool } = sandbox()
    const live = { status: 'running', pid: process.pid, startedAt: now(), updatedAt: now() }
    registry(state, {
      'diet-hot': { ...live, stream: 'diet-hot', branch: 'agents/diet-hot', mode: 'code' },
      'research:wt:1': { ...live, stream: 'research:wt:1', mode: 'research' },
      dead: {
        status: 'running',
        pid: 2 ** 22 + 7,
        stream: 'dead',
        mode: 'code',
        startedAt: now(),
        updatedAt: now(),
      },
    })
    assert.equal(run(repo, state, pool()).action, 'DISPATCH')
    registry(state, {
      cutover: { ...live, stream: 'cutover', branch: 'agents/cutover', mode: 'code' },
    })
    const out = run(repo, state, pool())
    assert.equal(out.action, 'YIELD')
    assert.equal(out.reason, 'active_p0_wave')
    assert.deepEqual(
      out.activeWorkers.map((w: { stream: string }) => w.stream),
      ['cutover'],
    )
    assert.equal(run(repo, state, pool(), '--ignore-active-workers').action, 'DISPATCH')
  })

  it('yields when weekly Claude quota is >= 90% consumed (weeklyPct is remaining %)', () => {
    const { repo, state, pool } = sandbox()
    const out = run(repo, state, pool({ weeklyPct: 10 }))
    assert.equal(out.reason, 'claude_quota_guard')
    assert.equal(out.weeklyConsumedPct, 90)
    assert.equal(run(repo, state, pool({ weeklyPct: 11 })).action, 'DISPATCH')
  })

  it('never yields claude_quota_guard on non-CLI agy-usage readings; genuine CLI exhaustion still yields', () => {
    const { repo, state, pool } = sandbox()
    // pool-scheduler reports agy-usage snapshots as tier `full`: 9.36% remaining is NOT 90.64% consumed.
    const agy = run(
      repo,
      state,
      pool({ weeklyPct: 9.36, tier: 'full', source: 'agy-usage-non-cli' }),
    )
    assert.equal(agy.action, 'DISPATCH')
    assert.equal(agy.weeklyConsumedPct, null)
    const cli = run(repo, state, pool({ weeklyPct: 9.36, tier: 'r305_only', source: 'file' }))
    assert.equal(cli.action, 'YIELD')
    assert.equal(cli.reason, 'claude_quota_guard')
    assert.equal(cli.weeklyConsumedPct, 90.6)
  })

  it('yields on low headless headroom, ignoring a roomier interactive node', () => {
    const { repo, state, pool } = sandbox()
    const nodes = [
      { name: 'local', online: true, interactive: true, headroom: { effectiveFreeRatio: 0.95 } },
      { name: 'w1', online: true, interactive: false, headroom: { effectiveFreeRatio: 0.39 } },
      { name: 'w2', online: false, interactive: false },
    ]
    const out = run(repo, state, pool({ nodes }))
    assert.equal(out.reason, 'low_cluster_headroom')
    assert.equal(out.poolHeadroomPct, 39)
    assert.equal(out.headroomScope, 'headless')
    assert.equal(run(repo, state, pool({ nodes: [] })).reason, 'low_cluster_headroom')
  })

  it('fails closed on unreadable pool status and registry', () => {
    const { dir, repo, state, pool } = sandbox()
    const bad = join(dir, 'bad-pool.json')
    writeFileSync(bad, '{not json')
    assert.equal(run(repo, state, bad).reason, 'pool_status_unavailable')
    writeFileSync(join(state, 'worker-registry.json'), '{not json')
    assert.equal(run(repo, state, pool()).reason, 'worker_registry_unreadable')
  })

  it('rejects the retired --gate-state-dir flag (exit 1): --state-dir owns the red-lock dir', () => {
    const { repo, state, pool } = sandbox()
    const args = [
      SCRIPT,
      '--json',
      '--repo-dir',
      repo,
      '--pool-json',
      pool(),
      '--gate-state-dir',
      state,
    ]
    const r = spawnSync(process.execPath, args, { env: cleanEnv(), encoding: 'utf8' })
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /Unknown option/)
  })

  it('--dry-run still lists candidates while yielding', () => {
    const { repo, state, pool } = sandbox()
    const out = run(repo, state, pool({ weeklyPct: 10 }), '--dry-run')
    assert.equal(out.action, 'YIELD')
    assert.equal(out.reason, 'claude_quota_guard')
    assert.ok(out.candidates.length > 0)
  })
})

describe('single-read-diet-gate DISPATCH ranking', () => {
  it('ranks by 30-day churn, tags kernel files, and applies both boundaries', () => {
    const { repo, state, pool } = sandbox()
    const out = run(repo, state, pool())
    assert.equal(out.action, 'DISPATCH')
    const files = out.candidates.map((c: { file: string }) => c.file)
    // churn: hot 4, proof 3, wide 2, then 1-edit ties by descending over-limit ratio (table 902L > big 850L).
    assert.deepEqual(files, [
      'src/hot.ts',
      'src/server/proof.ts',
      'src/wide.ts',
      'src/table.ts',
      'src/server/kernel/oracles/big.ts',
    ])
    assert.equal(out.totalOverLimit, 5)
    assert.equal(out.kernelOverLimit, 2)
    assert.equal(out.poolHeadroomPct, 90)
    const by = Object.fromEntries(out.candidates.map((c: { file: string }) => [c.file, c]))
    assert.deepEqual([by['src/hot.ts'].edits30d, by['src/hot.ts'].lines], [4, 804])
    assert.equal(by['src/wide.ts'].lines, 2)
    assert.ok(by['src/wide.ts'].bytes > 46_080)
    for (const f of ['src/server/proof.ts', 'src/server/kernel/oracles/big.ts']) {
      assert.equal(by[f].isKernel, true)
      assert.equal(by[f].recommendedDispatchFlags, '--kernel-review --auto-merge')
    }
    assert.equal(by['src/hot.ts'].isKernel, false)
    assert.equal(by['src/hot.ts'].recommendedDispatchFlags, '--auto-merge')
    assert.equal(by['src/table.ts'].kind, 'data-table')
    assert.equal(by['src/wide.ts'].kind, 'data-table')
    assert.equal(by['src/hot.ts'].kind, 'code-module')
  })

  it('excludes files dirty in a non-main worktree (active lease)', () => {
    const { dir, repo, state, pool } = sandbox()
    const wt = join(dir, 'wt-lease')
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/lease', wt)
    writeFileSync(join(wt, 'src/hot.ts'), linesFile(805))
    const out = run(repo, state, pool())
    assert.equal(out.activeLeaseFilesCount, 1)
    assert.equal(out.totalOverLimit, 5)
    assert.ok(!out.candidates.some((c: { file: string }) => c.file === 'src/hot.ts'))
    assert.equal(out.candidates[0].file, 'src/server/proof.ts')
  })
})
