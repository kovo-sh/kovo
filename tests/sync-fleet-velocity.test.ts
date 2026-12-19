/**
 * NEXT-OPPORTUNITIES: d — live fleet velocity & spend dashboard. Spawns the real `scripts/sync-fleet-velocity.mts`
 * against a scratch HOME / KOVO_STATE_DIR holding synthetic landing, flywheel, funnel and fleet-saturation inputs.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'

const CLI = join(import.meta.dirname, '..', 'scripts', 'sync-fleet-velocity.mts')
/** Sealed-looking identifiers planted in every input; none may reach the dashboard. */
const SEALED = ['zz-sealed-app-quokka', '/api/zz-sealed-route', 'ZZBUG-4242']

type Sandbox = { home: string; state: string; out: string }

function sandbox(t: { after: (fn: () => void) => void }): Sandbox {
  const home = mkdtempSync(join(tmpdir(), 'kovo-fleet-velocity-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const state = join(home, 'state')
  mkdirSync(state, { recursive: true })
  return { home, state, out: join(home, 'out', 'fleet-velocity.md') }
}

function run(sb: Sandbox, args: readonly string[] = ['--out', sb.out, '--json']) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    encoding: 'utf8',
    env: { PATH: process.env.PATH, HOME: sb.home, KOVO_STATE_DIR: sb.state },
    timeout: 4000,
  })
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}

const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
const HOUR = 3_600_000

function landing(sha: string, priority: string, touchesKernel: boolean, mergedAt: string) {
  return {
    schemaVersion: 1,
    sha,
    branch: `agents/${SEALED[0]}-fix`,
    stream: `${SEALED[0]}-fix`,
    priority,
    changedFiles: [`src/server/${SEALED[0]}.ts`, 'scripts/x.mts'],
    touchesKernel,
    mergedAt,
  }
}

function seedAll(sb: Sandbox): void {
  const lines = [
    landing('a'.repeat(40), 'p0', true, ago(1 * HOUR)),
    landing('b'.repeat(40), 'p0', false, ago(2 * HOUR)),
    landing('c'.repeat(40), 'p1', false, ago(3 * HOUR)),
    landing('d'.repeat(40), 'p0', false, ago(30 * HOUR)), // outside the 24h window
  ].map(e => JSON.stringify(e))
  lines.push(`{"torn": "${SEALED[2]}`)
  writeFileSync(join(sb.state, 'main-landings.jsonl'), `${lines.join('\n')}\n`)
  writeFileSync(
    join(sb.state, 'recall-flywheel-state.json'),
    JSON.stringify({
      spend: { utcDate: new Date().toISOString().slice(0, 10), usd: 42.5 },
      lastCanary10: { sha: 'e'.repeat(40), at: ago(5 * HOUR), exact: 7, expected: 10, decoyFp: 0 },
      lastRescore: { at: ago(6 * HOUR), apps: 42 },
      sealedTargets: SEALED,
    }),
  )
  writeFileSync(
    join(sb.state, 'recall-funnel-latest.json'),
    JSON.stringify({
      schema: 'kovo.recall-funnel/v1',
      generatedAt: ago(4 * HOUR),
      runKey: null,
      inputTruncated: false,
      scoredCells: 3,
      sealedCells: 1,
      unscoredCells: 0,
      controlCells: 0,
      totalBugs: 40,
      missedBugs: 30,
      funnel: [],
      cliffs: [
        {
          mode: 'intervening_share_or_grant',
          stage: 'right_oracle_rejected',
          bugsLost: 12,
          share: 0.4,
          councilCandidate: true,
        },
        {
          mode: 'never_requested',
          stage: 'never_requested',
          bugsLost: 9,
          share: 0.3,
          councilCandidate: false,
        },
        {
          mode: 'unreachable',
          stage: 'unreachable',
          bugsLost: 3,
          share: 0.1,
          councilCandidate: false,
        },
      ],
      cliffFingerprint: 'f'.repeat(16),
      council: { threshold: 0.15, status: 'none', fingerprint: null, modes: [] },
      enqueueLedger: null,
    }),
  )
  mkdirSync(join(sb.home, 'runs', 'fleet-saturation'), { recursive: true })
  writeFileSync(
    join(sb.home, 'runs', 'fleet-saturation', 'last.md'),
    '**SATURATED**: 3/3 nodes busy. CPU occupancy node-a 91%. Active leases 7.\n',
  )
}

test('renders KPIs, P0 landings, cliffs and spend into an atomic mode-0600 dashboard', t => {
  const sb = sandbox(t)
  seedAll(sb)
  const r = run(sb)
  assert.equal(r.code, 0, r.stderr)
  const { out, model } = JSON.parse(r.stdout)
  assert.equal(out, sb.out)
  assert.equal(statSync(sb.out).mode & 0o777, 0o600)
  assert.deepEqual(
    readdirSync(join(sb.home, 'out')),
    ['fleet-velocity.md'],
    'no tmp file left behind',
  )
  assert.equal(model.landings.kind, 'measured')
  assert.deepEqual(
    { ...model.landings.value, recentP0: model.landings.value.recentP0.length },
    { total: 3, p0: 2, nonP0: 1, kernel: 1, host: 2, malformedLines: 1, recentP0: 2 },
  )
  const md = readFileSync(sb.out, 'utf8')
  assert.match(md, /\| Landings \(last 24h\) \| 3 \(2 P0 · 1 non-P0\) \|/)
  assert.match(md, /\| Kernel vs host landings \(24h\) \| 1 kernel · 2 host \|/)
  assert.match(md, /\| Real-world recall \| 25\.0% \(10\/40 confirmed\) \|/)
  assert.match(md, /\| Canary-10 recall \| 70\.0% \(7\/10 exact\) \|/)
  assert.match(md, /\| Clean-twin FP \(strict 0\.0%\) \| ✅ 0\.0% \(0 FP\) \|/)
  assert.match(
    md,
    /\| Spend today \(UTC\) vs \$100\.00\/day \| \$42\.50 \/ \$100\.00 \(42\.5%\) \|/,
  )
  assert.match(md, /\| Last 42-app rescore \| \S+ \(42 apps\) \|/)
  assert.match(md, /1 malformed landing log line\(s\) skipped/)
  assert.match(md, /\| `aaaaaaaaaaaa` \| kernel \| 2 \|\n\| \S+ \| `bbbbbbbbbbbb` \| host \| 2 \|/)
  assert.doesNotMatch(md, /dddddddddddd/, 'landings older than 24h are excluded')
  assert.match(
    md,
    /1\. `intervening_share_or_grant` \(`right_oracle_rejected`\): 12 bug\(s\) lost, 40\.0% of missed/,
  )
  assert.match(md, /3\. `unreachable`/)
  assert.match(md, /Remaining today: \$57\.50/)
  assert.match(md, /> \*\*SATURATED\*\*: 3\/3 nodes busy/)
  for (const id of SEALED) {
    assert.ok(!md.includes(id), `dashboard leaks ${id}`)
    assert.ok(!r.stdout.includes(id), `--json leaks ${id}`)
  }
})

test('missing inputs render explicit "not yet measured" placeholders', t => {
  const sb = sandbox(t)
  const r = run(sb)
  assert.equal(r.code, 0, r.stderr)
  const { model } = JSON.parse(r.stdout)
  for (const k of ['landings', 'flywheel', 'funnel', 'fleet'])
    assert.equal(model[k].kind, 'not_measured', k)
  const md = readFileSync(sb.out, 'utf8')
  assert.match(md, /\| Landings \(last 24h\) \| _not yet measured_ \|/)
  assert.match(md, /\| Canary-10 recall \| _not yet measured_ \|/)
  assert.match(md, /## Top 3 Recall Cliffs\n\n_not yet measured_/)
  assert.match(md, /## Fleet Saturation\n\n_not yet measured_/)
})

test('malformed sections fail closed as unreadable without hiding siblings; stale spend is not today', t => {
  const sb = sandbox(t)
  writeFileSync(
    join(sb.state, 'recall-flywheel-state.json'),
    JSON.stringify({
      spend: { utcDate: '2000-01-01', usd: 99 },
      lastCanary10: { sha: SEALED[0], at: ago(HOUR) },
      lastRescore: { at: ago(HOUR), apps: 42 },
    }),
  )
  writeFileSync(join(sb.state, 'recall-funnel-latest.json'), '{"schema":"other"}')
  const r = run(sb)
  assert.equal(r.code, 0, r.stderr)
  const md = readFileSync(sb.out, 'utf8')
  assert.match(md, /\| Last Canary-10 \| _unreadable: lastCanary10\.sha must be a hex git sha_ \|/)
  assert.match(md, /\| Last 42-app rescore \| \S+ \(42 apps\) \|/)
  assert.match(md, /_not yet measured today \(last record 2000-01-01\)_/)
  assert.match(
    md,
    /\| Real-world recall \| _unreadable: not a kovo\.recall-funnel\/v1 snapshot_ \|/,
  )
  assert.ok(!md.includes(SEALED[0]))
})

test('a bad flag exits 2 with usage and writes nothing', t => {
  const sb = sandbox(t)
  const r = run(sb, ['--bogus'])
  assert.equal(r.code, 2)
  assert.match(r.stderr, /usage: node scripts\/sync-fleet-velocity\.mts/)
  assert.throws(() => statSync(sb.out))
})
