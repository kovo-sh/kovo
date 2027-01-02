/**
 * C103 closed-loop recall-fuzzer daemon (`scripts/c103-recall-fuzzer-daemon.mts`) + its pure triage library.
 *
 * - triage: canonical-key dedup, `(rejectCode, hop)` family grouping, open/claimed backlog suppression (pair and
 *   family refs; done rows never suppress), council suppression only while the council branch is unmerged;
 * - generated fix briefs pass the real `check-worker-brief.mjs` lint and carry the repro + pin + 0-FP verification;
 * - real process: the real fuzzer end to end, replayed reports filing P0 rows + briefs + the live report, change-
 *   triggered skips, `--force` rerun dedup, the clean-twin FP alert (exit 1 + incident row), lock contention, a real
 *   SIGTERM mid-run, and `--install-timer` through the host-control-plane single writer (systemctl PATH shim).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  canonicalKey,
  type CouncilOwnershipRule,
  type Discovery,
  renderFixBrief,
  triageDiscoveries,
} from '../scripts/lib/c103-recall-fuzzer-triage.mts'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { type BacklogItem, readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  passingCandidates,
  RECALL_KILLER_MUTATORS,
} from './helpers/tp-scenarios/recall-killer-mutators.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { loadScenarioCatalog } from './helpers/tp-scenarios/record-cell.ts'

const { lintWorkerBrief } = (await import(
  new URL('../scripts/check-worker-brief.mjs', import.meta.url).href
)) as { lintWorkerBrief(text: string): { ok: boolean; findings: unknown[] } }

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO, 'scripts', 'c103-recall-fuzzer-daemon.mts')
const MANIFEST = join(REPO, 'scripts', 'host-control-plane.json')

const disc = (
  mutation: string,
  rejectCode: string,
  seeds: string[],
  hop: 'kernel' | 'host' = 'kernel',
): Discovery => ({
  mutation,
  rejectCode,
  hop,
  seeds,
})
const row = (id: string, ref: string, status: BacklogItem['status'] = 'open'): BacklogItem => ({
  id,
  source: 'test',
  track: 'recall',
  priority: 'p0',
  urgency: 'pull',
  files: ['tests/helpers/tp-scenarios/recall-killer-mutators.ts'],
  summary: 'row',
  ref,
  status,
  createdAt: '2026-12-16T00:00:00.000Z',
  updatedAt: '2026-12-16T00:00:00.000Z',
})
const RULES: CouncilOwnershipRule[] = [
  { council: 'council-x', branch: 'agents/council-x', rejectCodes: ['code_owned'] },
]
const triage = (
  discoveries: Discovery[],
  existingBacklog: BacklogItem[] = [],
  active: string[] = [],
) =>
  triageDiscoveries({
    discoveries,
    existingBacklog,
    activeStreams: new Set(active),
    councilOwnershipRules: RULES,
  })

describe('triageDiscoveries', () => {
  test('dedups by (mutation, rejectCode, hop) and groups one family per (rejectCode, hop)', () => {
    const r = triage([
      disc('m_b', 'code_a', ['s2']),
      disc('m_a', 'code_a', ['s1']),
      disc('m_a', 'code_a', ['s3', 's1']),
      disc('m_a', 'code_a', ['s9'], 'host'),
      disc('m_c', 'code_b', ['s4']),
    ])
    assert.deepEqual(
      r.actionable.map(g => [g.rejectCode, g.hop, g.members.map(m => m.mutation)]),
      [
        ['code_a', 'host', ['m_a']],
        ['code_a', 'kernel', ['m_a', 'm_b']],
        ['code_b', 'kernel', ['m_c']],
      ],
    )
    const fam = r.actionable[1]!
    assert.deepEqual(fam.members[0]!.seeds, ['s1', 's3'])
    assert.equal(fam.ref, 'c103-recall-killer:m_a:code_a:kernel')
    assert.equal(canonicalKey(fam.members[0]!), 'c103-recall-killer:m_a:code_a')
    assert.equal(fam.slug, 'c103-recall-code-a-kernel')
    assert.deepEqual(r.suppressed, [])
  })

  test('open/claimed backlog rows suppress by pair or family ref; done rows and other hops do not', () => {
    const backlog = [
      row('pair2', 'c103-recall-killer:m_a:code_a'),
      row('fam', 'c103-recall-killer:m_x:code_b:kernel', 'claimed'),
      row('old', 'c103-recall-killer:m_d:code_d:kernel', 'done'),
      row('other', 'kernel-fp-fuzz:abc'),
    ]
    const r = triage(
      [
        disc('m_a', 'code_a', ['s1'], 'host'),
        disc('m_y', 'code_b', ['s2']),
        disc('m_y', 'code_b', ['s2'], 'host'),
        disc('m_d', 'code_d', ['s3']),
      ],
      backlog,
    )
    assert.deepEqual(
      r.suppressed.map(s => [s.key, s.reason]),
      [
        [
          'c103-recall-killer:m_a:code_a',
          { kind: 'backlog_tracked', backlogId: 'pair2', status: 'open' },
        ],
        [
          'c103-recall-killer:m_y:code_b',
          { kind: 'backlog_tracked', backlogId: 'fam', status: 'claimed' },
        ],
      ],
    )
    assert.deepEqual(
      r.actionable.map(g => g.ref),
      ['c103-recall-killer:m_y:code_b:host', 'c103-recall-killer:m_d:code_d:kernel'],
    )
  })

  test('a council suppresses its reject codes only while its branch is active', () => {
    const d = [disc('m_a', 'code_owned', ['s1']), disc('m_b', 'code_free', ['s2'])]
    const owned = triage(d, [], ['agents/council-x'])
    assert.deepEqual(
      owned.suppressed.map(s => s.reason),
      [{ kind: 'council_owned', council: 'council-x', branch: 'agents/council-x' }],
    )
    assert.deepEqual(
      owned.actionable.map(g => g.rejectCode),
      ['code_free'],
    )
    const landed = triage(d, [], [])
    assert.deepEqual(
      landed.actionable.map(g => g.rejectCode),
      ['code_free', 'code_owned'],
    )
  })

  test('the generated fix brief passes the worker-brief lint and pins repro + 0-FP verification', () => {
    const [g] = triage([
      disc('http_303_see_other_write', 'missing_attacker_baseline_control', ['seed1', 'seed2']),
      disc('csv_export_body', 'missing_attacker_baseline_control', ['seed3']),
    ]).actionable
    const text = renderFixBrief(g!, { mainSha: 'a'.repeat(40), now: '2026-12-16T00:00:00.000Z' })
    const lint = lintWorkerBrief(text)
    assert.ok(lint.ok, JSON.stringify(lint.findings))
    assert.ok(
      text.includes(
        'node scripts/c103-recall-killer-fuzzer.mts --scenario seed3 --mutator csv_export_body --json',
      ),
    )
    assert.ok(text.includes('exits 0 with `discoveries=0` and `fp=0`'))
    assert.ok(
      text.includes('Pin the failing mutant cell (seed `seed3`, mutation `csv_export_body`)'),
    )
    assert.ok(!text.includes('/home/'))
  })
})

// ---- real process -------------------------------------------------------------------------------------------------

interface Box {
  readonly home: string
  readonly state: string
  readonly rules: string
}

function box(t: TestContext): Box {
  const home = mkdtempSync(join(tmpdir(), 'c103-daemon-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const rules = join(home, 'rules.json')
  // A council branch that never exists: no suppression, whatever branches the host checkout carries.
  writeFileSync(
    rules,
    JSON.stringify([
      { council: 'none', branch: 'agents/c103-daemon-test-absent', rejectCodes: ['code_owned'] },
    ]),
  )
  return { home, state: join(home, 'state'), rules }
}

const env = (b: Box, extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({
  ...process.env,
  HOME: b.home,
  XDG_CONFIG_HOME: join(b.home, '.config'),
  KOVO_STATE_DIR: b.state,
  ...extra,
})

function daemon(b: Box, args: readonly string[], extra: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [CLI, '--council-rules', b.rules, ...args], {
    cwd: REPO,
    encoding: 'utf8',
    env: env(b, extra),
    timeout: 60_000,
  })
  return { code: r.status, out: r.stdout, err: r.stderr }
}

function writeReport(
  b: Box,
  name: string,
  discoveries: Discovery[],
  fps: object[] = [],
  over: Record<string, unknown> = {},
): string {
  const file = join(b.home, name)
  writeFileSync(
    file,
    JSON.stringify({
      seeds: ['s1', 's2'],
      cells: [{}, {}, {}, {}],
      mutators: 2,
      elapsedMs: 12,
      appliedCount: 4,
      invalid: [],
      unscored: [],
      discoveries,
      cleanTwinFps: fps,
      ...over,
    }),
  )
  return file
}

const latest = (b: Box) =>
  readFileSync(join(b.home, 'runs', 'c103-recall-fuzzer-latest.md'), 'utf8')
const briefDir = (b: Box) => join(b.home, '.cache', 'kovo', 'fuzzer-briefs')
const backlog = (b: Box) => readBacklog(join(b.state, 'coord-backlog.jsonl'))

describe('c103-recall-fuzzer-daemon (real process)', () => {
  test('runs the real fuzzer end to end: 0 FP, report + state written, unchanged HEAD then skips', t => {
    const b = box(t)
    const seed = passingCandidates(loadScenarioCatalog())[0]!.stem
    const mutator = RECALL_KILLER_MUTATORS[0]!.id
    const r = daemon(b, ['--json', '--registry-only', '--scenario', seed, '--mutator', mutator])
    assert.equal(r.code, 0, r.err)
    const s = JSON.parse(r.out)
    assert.equal(s.status, 'clean')
    assert.equal(s.fp, 0)
    assert.equal(s.seeds, 1)
    assert.ok(s.cells > 0)
    assert.match(latest(b), /Clean twins: \*\*0 FP\*\*/)
    const state = JSON.parse(readFileSync(join(b.state, 'c103-fuzzer-daemon-state.json'), 'utf8'))
    const head = spawnSync('git', ['rev-parse', 'HEAD'], {
      cwd: REPO,
      encoding: 'utf8',
    }).stdout.trim()
    assert.equal(state.lastMainSha, head)
    const again = daemon(b, ['--json', '--registry-only', '--scenario', seed, '--mutator', mutator])
    assert.equal(again.code, 0, again.err)
    assert.equal(JSON.parse(again.out).status, 'skipped_unchanged')
  })

  test('replayed discoveries file one P0 row + lint-clean brief per family; --force rerun dedups', t => {
    const b = box(t)
    const report = writeReport(b, 'report.json', [
      disc('m_a', 'code_a', ['s1']),
      disc('m_b', 'code_a', ['s2']),
      disc('m_c', 'code_b', ['s1'], 'host'),
    ])
    const first = daemon(b, ['--json', '--from-report', report])
    assert.equal(first.code, 0, first.err)
    const s = JSON.parse(first.out)
    assert.deepEqual(
      s.netNew.map((n: { ref: string; backlog: { action: string } }) => [n.ref, n.backlog.action]),
      [
        ['c103-recall-killer:m_a:code_a:kernel', 'added'],
        ['c103-recall-killer:m_c:code_b:host', 'added'],
      ],
    )
    const rows = backlog(b)
    assert.equal(rows.length, 2)
    for (const r of rows) {
      assert.equal(r.priority, 'p0')
      assert.equal(r.track, 'recall')
      assert.equal(r.defect, 'missed_finding')
      assert.ok(r.briefPath?.startsWith(briefDir(b)))
      assert.ok(lintWorkerBrief(readFileSync(r.briefPath!, 'utf8')).ok)
    }
    assert.deepEqual(readdirSync(briefDir(b)).sort(), [
      'c103-recall-code-a-kernel.md',
      'c103-recall-code-b-host.md',
    ])
    const md = latest(b)
    assert.match(md, /Net-new discoveries \(2 families\)/)
    assert.ok(md.includes(rows[0]!.briefPath!))

    const second = daemon(b, ['--json', '--from-report', report])
    assert.equal(JSON.parse(second.out).status, 'skipped_unchanged')
    const forced = daemon(b, ['--json', '--force', '--from-report', report])
    assert.equal(forced.code, 0, forced.err)
    const f = JSON.parse(forced.out)
    assert.deepEqual(f.netNew, [])
    assert.equal(f.suppressed.length, 3)
    assert.ok(
      f.suppressed.every((x: { reason: { kind: string } }) => x.reason.kind === 'backlog_tracked'),
    )
    assert.equal(backlog(b).length, 2)
    assert.match(latest(b), /Already tracked in backlog \(3\)/)
  })

  test('--dry-run triages but writes no row, brief, report or state', t => {
    const b = box(t)
    const report = writeReport(b, 'report.json', [disc('m_a', 'code_a', ['s1'])])
    const r = daemon(b, ['--json', '--dry-run', '--from-report', report])
    assert.equal(r.code, 0, r.err)
    assert.deepEqual(JSON.parse(r.out).netNew[0].backlog, { kind: 'dry_run' })
    assert.ok(!existsSync(join(b.state, 'coord-backlog.jsonl')))
    assert.ok(!existsSync(briefDir(b)))
    assert.ok(!existsSync(join(b.home, 'runs')))
    assert.ok(!existsSync(join(b.state, 'c103-fuzzer-daemon-state.json')))
  })

  test('a clean-twin FP exits 1 with an alert header and a P0 interrupt soundness incident row', t => {
    const b = box(t)
    const report = writeReport(b, 'fp.json', [], [{ seed: 's1', mutation: 'm_a', mode: 'clean' }])
    const r = daemon(b, ['--json', '--from-report', report])
    assert.equal(r.code, 1, r.err)
    assert.equal(JSON.parse(r.out).status, 'fp_alert')
    const md = latest(b)
    assert.match(md, /^# C103 recall fuzzer — latest\n\n> \*\*ALERT: 1 clean-twin FP/)
    const [incident] = backlog(b)
    assert.equal(incident?.priority, 'p0')
    assert.equal(incident?.urgency, 'interrupt')
    assert.ok(incident?.ref?.startsWith('c103-recall-fuzzer-fp:'))
    assert.ok(md.includes(incident!.id))
  })

  test('replayed reports with unscorable cells or a vacuous run are inconclusive, never clean', t => {
    const b = box(t)
    const stateFile = join(b.state, 'c103-fuzzer-daemon-state.json')
    const cases: Array<[string, Record<string, unknown>, RegExp]> = [
      ['invalid.json', { invalid: [{ seed: 's1', mutation: 'm_a' }] }, /could not be scored/],
      ['no-seeds.json', { seeds: [] }, /VACUOUS/],
      ['unapplied.json', { appliedCount: 0 }, /VACUOUS/],
    ]
    for (const [name, over, detail] of cases) {
      const r = daemon(b, ['--json', '--from-report', writeReport(b, name, [], [], over)])
      assert.equal(r.code, 2, `${name}: ${r.err}`)
      const s = JSON.parse(r.out)
      assert.equal(s.status, 'inconclusive', name)
      assert.match(s.detail, detail)
      assert.ok(!latest(b).includes('**0 FP**'), name)
      assert.ok(!existsSync(stateFile), name)
    }
    const missing = join(b.home, 'legacy.json')
    writeFileSync(
      missing,
      JSON.stringify({
        seeds: ['s1'],
        cells: [{}],
        mutators: 1,
        elapsedMs: 1,
        discoveries: [],
        cleanTwinFps: [],
      }),
    )
    const legacy = daemon(b, ['--from-report', missing])
    assert.equal(legacy.code, 2)
    assert.match(legacy.err, /malformed fuzzer report \(appliedCount\/invalid\)/)
    assert.ok(!existsSync(stateFile))
  })

  test('malformed reports and usage errors exit 2 and never advance state', t => {
    const b = box(t)
    const bad = join(b.home, 'bad.json')
    writeFileSync(
      bad,
      JSON.stringify({ seeds: [], cells: [], mutators: 1, elapsedMs: 1, discoveries: [{}] }),
    )
    const r = daemon(b, ['--from-report', bad])
    assert.equal(r.code, 2)
    assert.match(r.err, /malformed fuzzer report/)
    assert.ok(!existsSync(join(b.state, 'c103-fuzzer-daemon-state.json')))
    assert.equal(daemon(b, ['--bogus']).code, 2)
    assert.equal(daemon(b, ['--mutator', 'x', '--sample', '3']).code, 2)
  })

  test('lock contention: a live or foreign holder makes the tick a no-op; a dead or recycled holder is reclaimed', t => {
    const b = box(t)
    const report = writeReport(b, 'report.json', [disc('m_a', 'code_a', ['s1'])])
    mkdirSync(b.state, { recursive: true })
    const lock = join(b.state, 'c103-fuzzer-daemon.lock')
    const holder = (pid: number, owner: object) => JSON.stringify({ pid, owner })
    const busyWith = (text: string): void => {
      writeFileSync(lock, text)
      const busy = daemon(b, ['--json', '--from-report', report])
      assert.equal(busy.code, 0, busy.err)
      assert.equal(JSON.parse(busy.out).status, 'busy')
    }
    busyWith(holder(process.pid, bootIdentity(process.pid)))
    busyWith(holder(1, { host: `${hostname()}-other`, bootId: null, pidStart: null }))
    // Legacy pre-upgrade `host:pid` records: a live local holder and another host's holder both stay busy.
    busyWith(`${hostname()}:${process.pid}`)
    busyWith(`${hostname()}-other:1`)
    // An unparseable holder record (no provable PID, e.g. a colon-bearing host) is never taken over (fail closed).
    busyWith(`fe80::1:${process.pid}`)
    busyWith('not-a-lock-record')
    assert.ok(!existsSync(join(b.state, 'coord-backlog.jsonl')))
    if (bootIdentity(process.pid).pidStart !== null) {
      // Power cut: the recorded PID is live again but names another process (another start time): reclaimed.
      writeFileSync(lock, holder(process.pid, { ...bootIdentity(process.pid), pidStart: '1' }))
      const ran = daemon(b, ['--json', '--from-report', report, '--force'])
      assert.equal(ran.code, 0, ran.err)
      assert.equal(JSON.parse(ran.out).status, 'clean')
      assert.ok(!existsSync(lock))
    }
    const dead = spawnSync(process.execPath, ['-e', 'process.pid'])
    writeFileSync(lock, holder(dead.pid!, bootIdentity(process.pid)))
    const ran = daemon(b, ['--json', '--from-report', report, '--force'])
    assert.equal(ran.code, 0, ran.err)
    assert.equal(JSON.parse(ran.out).status, 'clean')
    assert.ok(!existsSync(lock))
  })

  test('SIGTERM mid-run stops the fuzzer child, releases the lock and writes no state', async t => {
    const b = box(t)
    // The process group is torn down after the test whatever happens; the SIGTERM below targets the daemon only.
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [
        CLI,
        '--council-rules',
        b.rules,
        '--registry-only',
        '--mutator',
        RECALL_KILLER_MUTATORS[0]!.id,
      ],
      { cwd: REPO, env: env(b), stdio: 'ignore' },
    )
    const lock = join(b.state, 'c103-fuzzer-daemon.lock')
    const deadline = Date.now() + 10_000
    while (!existsSync(lock) && Date.now() < deadline) await new Promise(r => setTimeout(r, 20))
    assert.ok(existsSync(lock), 'daemon never took its run lock')
    child.kill('SIGTERM')
    const code = await new Promise<number | null>(r => child.on('close', c => r(c)))
    assert.equal(code, 143)
    assert.ok(!existsSync(lock))
    assert.ok(!existsSync(join(b.state, 'c103-fuzzer-daemon-state.json')))
  })

  test('--install-timer reconciles the hourly unit through sync-host-control-plane', t => {
    const b = box(t)
    const repo = join(b.home, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    writeFileSync(join(repo, 'scripts', 'host-control-plane.json'), readFileSync(MANIFEST))
    writeFileSync(join(repo, 'scripts', 'c103-recall-fuzzer-daemon.mts'), '// stub\n')
    const bin = join(b.home, 'bin')
    mkdirSync(bin)
    writeFileSync(join(bin, 'systemctl'), '#!/bin/sh\nprintf \'%s\\n\' "$*" >> "$SHIM_LOG"\n')
    chmodSync(join(bin, 'systemctl'), 0o755)
    const log = join(b.home, 'systemctl.log')
    const r = daemon(b, ['--install-timer', '--repo-dir', repo], {
      PATH: `${bin}:${process.env.PATH}`,
      SHIM_LOG: log,
    })
    assert.equal(r.code, 0, r.err)
    const units = join(b.home, '.config', 'systemd', 'user')
    const timer = readFileSync(join(units, 'kovo-c103-recall-fuzzer.timer'), 'utf8')
    assert.match(timer, /^OnUnitActiveSec=1h$/m)
    const service = readFileSync(join(units, 'kovo-c103-recall-fuzzer.service'), 'utf8')
    assert.match(
      service,
      /^ExecStart=\/usr\/bin\/env node %h\/repo\/scripts\/c103-recall-fuzzer-daemon\.mts --pairwise --sample 200 --seed 1$/m,
    )
    assert.ok(
      readFileSync(log, 'utf8').includes('--user enable --now kovo-c103-recall-fuzzer.timer'),
    )
  })
})
