/**
 * `detectStructuralEscalations` (scripts/lib/fingerprint-ledger.mjs) and its `structuralEscalations` field in
 * the real `scripts/bug-hunt-gate.mjs --json` output: recurring P0/P1 classes escalate as `burst`,
 * `recurred_after_fix` (guard leak), or `consecutive_cycles`; P2-only and single-P1 classes never do.
 * Hermetic: synthetic ledgers, temp git repo, temp red-lock path.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const BUG_HUNT = join(SCRIPTS, 'bug-hunt-gate.mjs')
type Fn = (...args: any[]) => any
const lib = (await import(pathToFileURL(join(SCRIPTS, 'lib', 'fingerprint-ledger.mjs')).href)) as {
  detectStructuralEscalations: Fn
  detectClassFlushAlerts: Fn
}

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const HOUR = 3_600_000
const iso = (ms: number) => new Date(ms).toISOString()

type Hist = [number, string]
function finding(cls: string, severity: string, status: string, hist: Hist[]) {
  return {
    class: cls,
    severity,
    status,
    file: `src/${cls}.ts`,
    firstSeenAt: iso(hist[0][0]),
    updatedAt: iso(hist.at(-1)![0]),
    history: hist.map(([at, st]) => ({ at: iso(at), status: st, fixBranch: null })),
  }
}

/** One synthetic ledger covering every reason plus the negative classes, relative to `now`. */
function syntheticLedger(now: number) {
  const ago = (h: number) => now - h * HOUR
  return {
    lastAuditedSha: null,
    rotationCursor: 0,
    runs: [
      { sha: 'a'.repeat(40), previousSha: null, at: iso(ago(144)) },
      { sha: 'b'.repeat(40), previousSha: 'a'.repeat(40), at: iso(ago(96)) },
      { sha: 'c'.repeat(40), previousSha: 'b'.repeat(40), at: iso(ago(48)) },
    ],
    findings: {
      // burst: three distinct P1/P0 fingerprints opened within 24 h.
      'race-1': finding('Race', 'P1', 'open', [[ago(20), 'open']]),
      'race-2': finding('race', 'p1', 'open', [[ago(10), 'open']]),
      'race-3': finding('race ', 'P0', 'in_flight', [[ago(2), 'open']]),
      // recurred_after_fix: fixed 200 h ago, a new fingerprint opened after the fix landed.
      'authz-1': finding('authz', 'P1', 'fixed', [
        [ago(240), 'open'],
        [ago(200), 'fixed'],
      ]),
      'authz-2': finding('authz', 'P1', 'open', [[ago(180), 'open']]),
      // consecutive_cycles: opened inside run b's cycle (144h, 96h] and run c's cycle (96h, 48h].
      'leak-1': finding('leak', 'P1', 'open', [[ago(120), 'open']]),
      'leak-2': finding('leak', 'P1', 'wont_fix', [
        [ago(60), 'open'],
        [ago(50), 'wont_fix'],
      ]),
      // Negative: P2-only class that would hit every reason if it were P1.
      'style-1': finding('style', 'P2', 'fixed', [
        [ago(130), 'open'],
        [ago(110), 'fixed'],
      ]),
      'style-2': finding('style', 'P2', 'open', [[ago(70), 'open']]),
      'style-3': finding('style', 'P2', 'open', [[ago(5), 'open']]),
      'style-4': finding('style', 'P2', 'open', [[ago(3), 'open']]),
      // Negative: single P1 (fixed, then never recurred) in its own class.
      'once-1': finding('once', 'P1', 'fixed', [
        [ago(30), 'open'],
        [ago(1), 'fixed'],
      ]),
    },
  }
}

function expected(now: number) {
  const ago = (h: number) => iso(now - h * HOUR)
  return [
    {
      class: 'authz',
      reasons: ['recurred_after_fix'],
      p1Open: 1,
      p1Fixed: 1,
      fingerprints: ['authz-1', 'authz-2'],
      firstSeen: ago(240),
      lastSeen: ago(180),
    },
    {
      class: 'leak',
      reasons: ['consecutive_cycles'],
      p1Open: 1,
      p1Fixed: 0,
      fingerprints: ['leak-1', 'leak-2'],
      firstSeen: ago(120),
      lastSeen: ago(60),
    },
    {
      class: 'race',
      reasons: ['burst'],
      p1Open: 3,
      p1Fixed: 0,
      fingerprints: ['race-1', 'race-2', 'race-3'],
      firstSeen: ago(20),
      lastSeen: ago(2),
    },
  ]
}

const NOW = Date.parse('2026-12-12T12:00:00.000Z')

describe('detectStructuralEscalations', () => {
  it('flags burst, recurred_after_fix, and consecutive_cycles; never P2-only or a single P1', () => {
    const out = lib.detectStructuralEscalations(syntheticLedger(NOW), { nowMs: NOW })
    assert.deepEqual(out, expected(NOW))
  })

  it('treats a reopened fixed fingerprint as a recurrence and sorts multi-reason classes first', () => {
    const ago = (h: number) => NOW - h * HOUR
    const ledger = {
      runs: [],
      findings: {
        'guard-1': finding('guard', 'P1', 'open', [
          [ago(300), 'open'],
          [ago(250), 'fixed'],
          [ago(12), 'open'],
        ]),
        'guard-2': finding('guard', 'P1', 'open', [[ago(6), 'open']]),
        'guard-3': finding('guard', 'P0', 'open', [[ago(1), 'open']]),
        'alpha-1': finding('alpha', 'P1', 'fixed', [
          [ago(90), 'open'],
          [ago(80), 'fixed'],
        ]),
        'alpha-2': finding('alpha', 'P1', 'open', [[ago(70), 'open']]),
      },
    }
    const out = lib.detectStructuralEscalations(ledger, { nowMs: NOW })
    assert.deepEqual(
      out.map((e: { class: string; reasons: string[] }) => [e.class, e.reasons]),
      [
        ['guard', ['burst', 'recurred_after_fix']],
        ['alpha', ['recurred_after_fix']],
      ],
    )
  })

  it('needs consecutive cycles: a skipped cycle or an unknown-start first run does not chain', () => {
    const ago = (h: number) => NOW - h * HOUR
    const runs = [
      // Retained oldest run with a prior audit: its cycle start is unknown, so it is only a boundary.
      { sha: 'a', previousSha: 'z', at: iso(ago(200)) },
      { sha: 'b', previousSha: 'a', at: iso(ago(150)) },
      { sha: 'c', previousSha: 'b', at: iso(ago(100)) },
      { sha: 'd', previousSha: 'c', at: iso(ago(50)) },
    ]
    const findings = {
      'x-1': finding('x', 'P1', 'open', [[ago(250), 'open']]),
      'x-2': finding('x', 'P1', 'open', [[ago(175), 'open']]),
      'x-3': finding('x', 'P1', 'open', [[ago(75), 'open']]),
    }
    assert.deepEqual(lib.detectStructuralEscalations({ runs, findings }, { nowMs: NOW }), [])
    // Fill the skipped cycle (150h, 100h] and the chain of three consecutive cycles escalates.
    const filled = { ...findings, 'x-4': finding('x', 'P1', 'open', [[ago(120), 'open']]) }
    const out = lib.detectStructuralEscalations({ runs, findings: filled }, { nowMs: NOW })
    assert.deepEqual(
      out.map((e: { reasons: string[] }) => e.reasons),
      [['consecutive_cycles']],
    )
  })

  it('counts reopens from a closed status, not open <-> in_flight churn, and drops stale classes', () => {
    const ago = (h: number) => NOW - h * HOUR
    const runs = [
      { sha: 'a', previousSha: null, at: iso(ago(144)) },
      { sha: 'b', previousSha: 'a', at: iso(ago(96)) },
      { sha: 'c', previousSha: 'b', at: iso(ago(48)) },
    ]
    const findings = {
      // Churn only: dispatched in cycle b, held open in cycle c after a sibling's fix landed.
      'churn-1': finding('churn', 'P1', 'open', [
        [ago(100), 'in_flight'],
        [ago(60), 'open'],
        [ago(55), 'in_flight'],
        [ago(52), 'open'],
      ]),
      'churn-2': finding('churn', 'P1', 'fixed', [
        [ago(140), 'open'],
        [ago(90), 'fixed'],
      ]),
      // The same fingerprint truly reopened (fixed -> open) after its fix: a guard leak.
      'reopen-1': finding('reopen', 'P1', 'open', [
        [ago(100), 'open'],
        [ago(90), 'in_flight'],
        [ago(80), 'fixed'],
        [ago(10), 'open'],
      ]),
      // Stale: recurred after a fix long ago, everything fixed, no opening inside the window.
      'stale-1': finding('stale', 'P1', 'fixed', [
        [ago(400), 'open'],
        [ago(380), 'fixed'],
      ]),
      'stale-2': finding('stale', 'P0', 'fixed', [
        [ago(300), 'open'],
        [ago(200), 'fixed'],
      ]),
      // Same shape, but one opening is inside the window: still live although nothing is open now.
      'fresh-1': finding('fresh', 'P1', 'fixed', [
        [ago(400), 'open'],
        [ago(380), 'fixed'],
      ]),
      'fresh-2': finding('fresh', 'P1', 'fixed', [
        [ago(5), 'open'],
        [ago(2), 'fixed'],
      ]),
    }
    const out = lib.detectStructuralEscalations({ runs, findings }, { nowMs: NOW })
    assert.deepEqual(
      out.map((e: { class: string; reasons: string[]; p1Open: number }) => [
        e.class,
        e.reasons,
        e.p1Open,
      ]),
      [
        ['fresh', ['recurred_after_fix'], 0],
        ['reopen', ['recurred_after_fix'], 1],
      ],
    )
    const reopen = out.find((e: { class: string }) => e.class === 'reopen')
    assert.deepEqual([reopen.firstSeen, reopen.lastSeen], [iso(ago(100)), iso(ago(10))])
  })

  it('fails fast without a finite nowMs', () => {
    assert.throws(() => lib.detectStructuralEscalations({ runs: [], findings: {} }, {}), /nowMs/)
  })
})

describe('structuralEscalations in bug-hunt-gate --json output', () => {
  it('real process: emits escalations next to unchanged classFlushAlerts, empty on red main', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bug-hunt-escalations-'))
    dirs.push(dir)
    const repo = join(dir, 'repo')
    mkdirSync(join(repo, 'src'), { recursive: true })
    const env: NodeJS.ProcessEnv = {}
    for (const [k, v] of Object.entries(process.env)) if (!k.startsWith('GIT_')) env[k] = v
    Object.assign(env, {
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
    }
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'src', 'a.ts'), 'export const a = 1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')

    const now = Date.now()
    const ledgerPath = join(dir, 'state', 'bug-hunt-ledger.json')
    const redLock = join(dir, 'state', 'main-red.lock')
    mkdirSync(dirname(ledgerPath), { recursive: true })
    const ledger = syntheticLedger(now)
    writeFileSync(ledgerPath, JSON.stringify(ledger))
    const gate = () => {
      const args = ['--json', '--repo', repo, '--ledger', ledgerPath, '--red-lock', redLock]
      const r = spawnSync(process.execPath, [BUG_HUNT, ...args], { encoding: 'utf8', env })
      assert.equal(r.status, 0, r.stderr)
      return JSON.parse(r.stdout)
    }

    const out = gate()
    assert.equal(out.action, 'RUN_FULL')
    // Spawn starts after `now`, so every timestamp stays in the past and the windows only shrink by ms.
    assert.deepEqual(out.structuralEscalations, expected(now))
    assert.deepEqual(
      out.classFlushAlerts,
      lib.detectClassFlushAlerts(ledger, { nowMs: now }),
      'classFlushAlerts unchanged for existing readers',
    )

    writeFileSync(redLock, 'verify.yml red\n')
    const red = gate()
    assert.equal(red.action, 'YIELD_RED_MAIN')
    assert.deepEqual(red.structuralEscalations, [])
    assert.deepEqual(red.classFlushAlerts, [])
  })
})
