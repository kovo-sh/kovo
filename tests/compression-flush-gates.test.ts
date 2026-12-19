/**
 * `$0` compression gates (Rung 1, hermetic, <3s):
 *   - `detectClassFlushAlerts` (scripts/lib/fingerprint-ledger.mjs) and its `classFlushAlerts` field in the
 *     real `--json` output of both `scripts/shift-left-gate.mts` and `scripts/bug-hunt-gate.mjs`;
 *   - `scripts/check-quirk-ratchet.ts`: unwaivable FP law + identity shrink-only per-item open-FN inventories;
 *   - `scripts/tp-shrink.mts`: signature-locked ddmin over a real replay subprocess, required `--max-runs`.
 * Every case spawns the real script against its own temp git repo / ledger; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const SHIFT_LEFT = join(SCRIPTS, 'shift-left-gate.mts')
const BUG_HUNT = join(SCRIPTS, 'bug-hunt-gate.mjs')
const RATCHET = join(SCRIPTS, 'check-quirk-ratchet.ts')
const TP_SHRINK = join(SCRIPTS, 'tp-shrink.mts')

type Alert = {
  class: string
  count: number
  windowHours: number
  fingerprints: string[]
  files: string[]
  recommendation: string
}
type Detect = (
  ledger: unknown,
  opts: { nowMs: number; windowHours?: number; threshold?: number },
) => Alert[]
const ledgerLib = (await import(
  pathToFileURL(join(SCRIPTS, 'lib', 'fingerprint-ledger.mjs')).href
)) as {
  detectClassFlushAlerts: Detect
}

const tmpRoots: string[] = []
after(() => {
  for (const d of tmpRoots) rmSync(d, { recursive: true, force: true })
})

function sandbox() {
  const dir = mkdtempSync(join(tmpdir(), 'compression-flush-'))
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
  const write = (rel: string, body: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), body)
  }
  const commit = (msg: string) => {
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  const node = (script: string, ...args: string[]) =>
    spawnSync(process.execPath, [script, ...args], { cwd: repo, encoding: 'utf8', env })
  return { dir, repo, state, write, commit, node }
}

const HOUR = 3_600_000
const NOW = Date.parse('2026-12-09T12:00:00Z')
const iso = (ms: number) => new Date(ms).toISOString()
const finding = (cls: string, severity: string, ageHours: number, file = `src/${cls}.ts`) => ({
  class: cls,
  severity,
  status: 'open',
  file,
  firstSeenAt: iso(NOW - ageHours * HOUR),
  updatedAt: iso(NOW - ageHours * HOUR),
})

describe('detectClassFlushAlerts', () => {
  const detect = ledgerLib.detectClassFlushAlerts
  it('fires once 2 P1 fingerprints of one class land within 24h', () => {
    const ledger = {
      findings: {
        'a.ts:f:race': finding('race', 'P1', 2, 'src/a.ts'),
        'b.ts:g:race': finding('Race ', 'p1', 20, 'src/b.ts'),
        'c.ts:h:leak': finding('leak', 'P2', 1),
      },
    }
    assert.deepEqual(detect(ledger, { nowMs: NOW }), [
      {
        class: 'race',
        count: 2,
        windowHours: 24,
        fingerprints: ['a.ts:f:race', 'b.ts:g:race'],
        files: ['src/a.ts', 'src/b.ts'],
        recommendation: 'CLASS_FLUSH_RECOMMENDED',
      },
    ])
  })

  it('stays empty for a single finding, stale (>24h) findings, or classless entries', () => {
    assert.deepEqual(detect({ findings: { x: finding('race', 'P0', 1) } }, { nowMs: NOW }), [])
    const stale = { x: finding('race', 'P1', 1), y: finding('race', 'P1', 30) }
    assert.deepEqual(detect({ findings: stale }, { nowMs: NOW }), [])
    const classless = {
      x: { ...finding('race', 'P1', 1), class: null },
      y: finding('race', 'P1', 1),
    }
    assert.deepEqual(detect({ findings: classless }, { nowMs: NOW }), [])
  })

  it('counts a stale finding re-opened inside the window via its history transition', () => {
    const reopened = {
      ...finding('race', 'P1', 72),
      history: [
        { at: iso(NOW - 72 * HOUR), status: 'open' },
        { at: iso(NOW - 3 * HOUR), status: 'in_flight' },
      ],
    }
    const alerts = detect(
      { findings: { old: reopened, fresh: finding('race', 'P1', 1) } },
      { nowMs: NOW },
    )
    assert.deepEqual(
      alerts.map(a => [a.class, a.count]),
      [['race', 2]],
    )
    assert.throws(() => detect({ findings: {} }, { nowMs: Number.NaN }), /nowMs/)
  })
})

describe('classFlushAlerts in gate --json output', () => {
  const record = (s: ReturnType<typeof sandbox>, script: string, ledger: string, f: object) => {
    const r = s.node(script, '--json', '--ledger', ledger, '--record-finding', JSON.stringify(f))
    assert.equal(r.status, 0, r.stderr)
  }
  const P1 = (symbol: string, cls: string) => ({
    file: `src/${symbol}.ts`,
    symbol,
    class: cls,
    severity: 'P1',
  })

  for (const [name, script, extra] of [
    ['shift-left-gate.mts', SHIFT_LEFT, ['--no-pool-check']],
    ['bug-hunt-gate.mjs', BUG_HUNT, []],
  ] as const) {
    it(`${name}: empty array with one finding, an alert once a second P1 of the class lands`, () => {
      const s = sandbox()
      s.write('src/a.ts', 'export const a = 1\n')
      s.commit('init')
      const ledger = join(s.state, 'ledger.json')
      const gate = () => {
        const r = s.node(script, '--json', '--repo', s.repo, '--ledger', ledger, ...extra)
        assert.equal(r.status, 0, r.stderr)
        return JSON.parse(r.stdout)
      }
      record(s, script, ledger, P1('alpha', 'stale-cache'))
      const before = gate()
      assert.deepEqual(before.classFlushAlerts, [])
      assert.ok(
        ['RUN_SWEEP', 'RUN_FULL'].includes(before.action),
        `action unchanged: ${before.action}`,
      )
      record(s, script, ledger, P1('beta', 'stale-cache'))
      record(s, script, ledger, { ...P1('gamma', 'other'), severity: 'P3' })
      const out = gate()
      assert.equal(out.action, before.action)
      assert.deepEqual(out.classFlushAlerts, [
        {
          class: 'stale-cache',
          count: 2,
          windowHours: 24,
          fingerprints: ['src/alpha.ts:alpha:stale-cache', 'src/beta.ts:beta:stale-cache'],
          files: ['src/alpha.ts', 'src/beta.ts'],
          recommendation: 'CLASS_FLUSH_RECOMMENDED',
        },
      ])
      writeFileSync(join(s.state, 'main-red.lock'), 'verify.yml red\n')
      const red = s.node(script, '--json', '--repo', s.repo, '--ledger', ledger, ...extra)
      assert.equal(red.status, 0, red.stderr)
      const redOut = JSON.parse(red.stdout)
      assert.deepEqual(redOut.classFlushAlerts, [], 'red main yields before the ledger read')
      assert.equal(redOut.classFlushAlertsSkipped, 'main_red_lock')
    })
  }
})

describe('check-quirk-ratchet.ts', () => {
  const OVERSTRICT = 'tests/fixtures/kernel-fuzz/overstrict-fn/'
  const OPEN_FN = 'tests/fixtures/quirk-matrix/open-fn/'
  const ratchet = (s: ReturnType<typeof sandbox>, ...args: string[]) => {
    const r = s.node(RATCHET, '--json', ...args)
    return { status: r.status, stderr: r.stderr, out: r.stdout ? JSON.parse(r.stdout) : null }
  }
  /** Canonical record bytes, exactly as quirk-kit's `serializeOverstrictFn` / `serializeOpenFnTarget` write them. */
  const writeOverstrict = (s: ReturnType<typeof sandbox>, cell: string, bucket = 'veto') =>
    s.write(
      `${OVERSTRICT}${cell.split(':').join('.')}.json`,
      `${JSON.stringify({ cell, status: { bucket, kind: 'tdd_target' }, ticket: 'QK-1' }, null, 2)}\n`,
    )
  const writeOpenFn = (
    s: ReturnType<typeof sandbox>,
    shard: string,
    defect: string,
    wire: string,
  ) => {
    const stem = createHash('sha256')
      .update(JSON.stringify([shard, defect, wire]))
      .digest('hex')
      .slice(0, 16)
    const doc = { defect, shard, status: { bucket: 'b', kind: 'tdd_target' }, ticket: 'QK-2', wire }
    s.write(`${OPEN_FN}${shard}/${stem}.json`, `${JSON.stringify(doc, null, 2)}\n`)
  }

  it('passes with { checked: 0 } when no open-FN inventory exists', () => {
    const s = sandbox()
    s.write('README.md', 'x\n')
    s.commit('init')
    const r = ratchet(s)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.out.checked, 0)
    assert.equal(r.out.base, null, 'origin/main absent => no base, not an error')
  })

  it('rejects any :clean or fp- identity even with --allow-new-axis', () => {
    const s = sandbox()
    writeOverstrict(s, 'oracle_a:noise')
    writeOverstrict(s, 'oracle_a:noise:clean')
    writeOpenFn(s, 'authz', 'FP-hidden', 'canonical')
    s.commit('init')
    const r = ratchet(s, '--allow-new-axis')
    assert.equal(r.status, 1)
    assert.deepEqual(r.out.violations, [
      { kind: 'fp_law', path: OPEN_FN, keys: ['authz/FP-hidden/canonical'] },
      { kind: 'fp_law', path: OVERSTRICT, keys: ['oracle_a:noise:clean'] },
    ])
  })

  it('rejects an equal-count identity swap; passes shrink, trailer-authorized, and --allow-new-axis', () => {
    const s = sandbox()
    writeOverstrict(s, 'oracle_a:one')
    writeOverstrict(s, 'oracle_a:two')
    writeOpenFn(s, 'authz', 'bola', 'Q11=a')
    const base = s.commit('base')
    assert.equal(ratchet(s, '--base', base).status, 0)
    rmSync(join(s.repo, `${OVERSTRICT}oracle_a.two.json`))
    writeOverstrict(s, 'oracle_b:three')
    const swapped = ratchet(s, '--base', base)
    assert.equal(swapped.status, 1, 'same count, different identity')
    assert.deepEqual(swapped.out.violations, [
      {
        kind: 'tdd_target_grew',
        path: OVERSTRICT,
        keys: ['oracle_b:three'],
        count: 2,
        baseCount: 2,
      },
    ])
    assert.equal(ratchet(s, '--base', base, '--allow-new-axis').status, 0)
    s.commit('swap\n\nAllow-new-tdd-target: oracle_b:three')
    const allowed = ratchet(s, '--base', base)
    assert.equal(allowed.status, 0, allowed.stderr)
    assert.deepEqual(allowed.out.inventories[1], {
      kind: 'overstrict_fn',
      root: OVERSTRICT,
      count: 2,
      baseCount: 2,
      added: ['oracle_b:three'],
      removed: ['oracle_a:two'],
      allowedByTrailer: ['oracle_b:three'],
    })
    writeOpenFn(s, 'authz', 'bola', 'Q11=a,Q15=b')
    const grown = ratchet(s, '--base', base)
    assert.equal(grown.status, 1, 'a trailer authorizes only its exact identity')
    assert.deepEqual(grown.out.violations[0].keys, ['authz/bola/Q11=a,Q15=b'])
    rmSync(join(s.repo, OPEN_FN), { recursive: true })
    assert.equal(ratchet(s, '--base', base).status, 0, 'shrinking to empty is fine')
    assert.equal(ratchet(s, '--base', 'no-such-ref').status, 2, 'explicit bad base fails closed')
  })

  it('bans monolithic ledgers and KNOWN_* literal blocks', () => {
    const s = sandbox()
    s.write('tests/fixtures/kernel-fuzz/known-overstrict-fn.json', '{"version":1,"entries":[]}')
    const decl = ['const', 'KNOWN_OPEN_FN_CELLS'].join(' ')
    s.write('tests/zero-llm-quirk-matrix.test.ts', `${decl} = new Set(['ok-1'])\n`)
    s.commit('init')
    const r = ratchet(s, '--allow-new-axis')
    assert.equal(r.status, 1)
    assert.deepEqual(
      r.out.violations.map((v: { kind: string; path: string }) => [v.kind, v.path]),
      [
        ['monolithic_ledger', 'tests/fixtures/kernel-fuzz/known-overstrict-fn.json'],
        ['monolithic_ledger', 'tests/zero-llm-quirk-matrix.test.ts'],
      ],
    )
  })

  it('fails closed (exit 2) on an unparseable or non-canonical record instead of reporting 0', () => {
    const s = sandbox()
    s.write(`${OVERSTRICT}oracle_a.one.json`, '{oops')
    s.commit('init')
    const r = ratchet(s)
    assert.equal(r.status, 2)
    assert.match(r.stderr, /oracle_a\.one\.json/)
    writeOverstrict(s, 'oracle_a:one')
    s.write(`${OPEN_FN}state/0000000000000000.json`, '{}\n')
    assert.equal(ratchet(s).status, 2, 'closed-key / stem mismatch')
  })
})

describe('tp-shrink.mts', () => {
  /** Planted replay: `q2+q4` with depth >= 3 masks the finding; `q3` alone crashes (an errored candidate). */
  const REPLAY = [
    "let raw = ''",
    "process.stdin.on('data', d => (raw += d))",
    "process.stdin.on('end', () => {",
    '  const cx = JSON.parse(raw)',
    '  const has = q => cx.quirks.includes(q)',
    "  if (has('q3') && !has('q1')) process.exit(7)",
    '  const masked = has("q2") && has("q4") && cx.knobs.depth >= 3',
    '  const sig = masked',
    "    ? { confirmed: false, failedStage: 'terminal', reasonCode: 'masked' }",
    "    : { confirmed: true, failedStage: null, reasonCode: 'confirmed' }",
    '  process.stdout.write(JSON.stringify(sig))',
    '})',
  ].join('\n')
  const setup = () => {
    const s = sandbox()
    s.write('replay.mjs', `${REPLAY}\n`)
    const cx = {
      quirks: ['q1', 'q2', 'q3', 'q4', 'q5'],
      knobs: { depth: 9 },
      knobFloors: { depth: 0 },
    }
    s.write('cx.json', JSON.stringify(cx))
    return s
  }
  const shrink = (s: ReturnType<typeof sandbox>, ...flags: string[]) =>
    s.node(
      TP_SHRINK,
      '--json',
      '--counterexample',
      'cx.json',
      ...flags,
      '--',
      process.execPath,
      'replay.mjs',
    )

  it('shrinks through the real replay subprocess to the locked signature', () => {
    const r = shrink(setup(), '--max-runs', '200')
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(out.lockedSignature, {
      confirmed: false,
      failedStage: 'terminal',
      reasonCode: 'masked',
    })
    assert.deepEqual(out.minimal, { quirks: ['q2', 'q4'], knobs: { depth: 3 } })
    assert.equal(out.exhausted, false)
    assert.ok(out.erroredCandidates > 0, 'crashing candidates are counted, never accepted')
  })

  it('requires --max-runs (no default cap) and reports budget exhaustion', () => {
    const s = setup()
    const missing = shrink(s)
    assert.equal(missing.status, 2)
    assert.match(missing.stderr, /--max-runs <n> is required/)
    assert.equal(shrink(s, '--max-runs', '0').status, 2)
    const tight = shrink(s, '--max-runs', '3')
    assert.equal(tight.status, 0, tight.stderr)
    const out = JSON.parse(tight.stdout)
    assert.equal(out.exhausted, true)
    assert.equal(out.runs, 3)
  })

  it('exits 2 when the original counterexample itself fails to replay', () => {
    const s = setup()
    s.write('cx.json', JSON.stringify({ quirks: ['q3'], knobs: {}, knobFloors: {} }))
    const r = shrink(s, '--max-runs', '5')
    assert.equal(r.status, 2)
    assert.match(r.stderr, /replay exited 7/)
  })
})
