/**
 * `$0` compression gates (Rung 1, hermetic, <3s):
 *   - `detectClassFlushAlerts` (scripts/lib/fingerprint-ledger.mjs) and its `classFlushAlerts` field in the
 *     real `--json` output of both `scripts/shift-left-gate.mts` and `scripts/bug-hunt-gate.mjs`;
 *   - `scripts/check-quirk-ratchet.ts`: unwaivable FP law + shrink-only open-FN registries vs a git base.
 * Every case spawns the real script against its own temp git repo / ledger; nothing touches ~/.config.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const SCRIPTS = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
const SHIFT_LEFT = join(SCRIPTS, 'shift-left-gate.mts')
const BUG_HUNT = join(SCRIPTS, 'bug-hunt-gate.mjs')
const RATCHET = join(SCRIPTS, 'check-quirk-ratchet.ts')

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
  const LEDGER = 'tests/fixtures/known-open-fn.json'
  const ratchet = (s: ReturnType<typeof sandbox>, ...args: string[]) => {
    const r = s.node(RATCHET, '--json', ...args)
    return { status: r.status, stderr: r.stderr, out: r.stdout ? JSON.parse(r.stdout) : null }
  }

  it('passes with { checked: 0 } when no open-FN registry exists', () => {
    const s = sandbox()
    s.write('README.md', 'x\n')
    s.commit('init')
    const r = ratchet(s)
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.out.checked, 0)
    assert.equal(r.out.base, null, 'origin/main absent => no base, not an error')
  })

  it('rejects any :clean or fp- entry even with --allow-new-axis', () => {
    const s = sandbox()
    s.write(LEDGER, JSON.stringify(['cell-a', 'app-x:clean', 'FP-7']))
    s.commit('init')
    const r = ratchet(s, '--allow-new-axis')
    assert.equal(r.status, 1)
    assert.deepEqual(r.out.violations, [
      { kind: 'fp_law', path: LEDGER, block: null, keys: ['app-x:clean', 'FP-7'] },
    ])
    s.write(
      'tests/zero-llm-quirk-matrix.test.ts',
      "const KNOWN_OPEN_FN_CELLS = new Set(['ok-1', 'fp-hidden'])\n",
    )
    const block = ratchet(s, '--files', 'tests/zero-llm-quirk-matrix.test.ts')
    assert.equal(block.status, 1)
    assert.deepEqual(block.out.violations[0].keys, ['fp-hidden'])
  })

  it('fails a grown ledger vs --base, passes shrink / equal / --allow-new-axis', () => {
    const s = sandbox()
    s.write(LEDGER, JSON.stringify({ entries: [{ id: 'cell-a' }, { id: 'cell-b' }] }))
    const base = s.commit('base')
    s.write(
      LEDGER,
      JSON.stringify({ entries: [{ id: 'cell-a' }, { id: 'cell-b' }, { id: 'cell-c' }] }),
    )
    const grown = ratchet(s, '--base', base)
    assert.equal(grown.status, 1)
    assert.deepEqual(grown.out.violations, [
      { kind: 'open_fn_grew', path: LEDGER, block: null, keys: ['cell-c'], count: 3, baseCount: 2 },
    ])
    assert.equal(ratchet(s, '--base', base, '--allow-new-axis').status, 0)
    s.write(LEDGER, JSON.stringify({ entries: [{ id: 'cell-b' }] }))
    const shrunk = ratchet(s, '--base', base)
    assert.equal(shrunk.status, 0, shrunk.stderr)
    assert.deepEqual(shrunk.out.sources, [
      { path: LEDGER, block: null, count: 1, baseCount: 2, added: [], removed: ['cell-a'] },
    ])
    assert.equal(
      ratchet(s, '--base', 'no-such-ref').status,
      2,
      'explicit unresolvable base fails closed',
    )
  })

  it('ratchets KNOWN_* literal blocks in the fuzzer test files against the base', () => {
    const s = sandbox()
    const file = 'tests/kernel-property-fn-fp-fuzzer.test.ts'
    const block = (keys: string[]) =>
      `// header\nconst KNOWN_OVERSTRICT_KERNEL_FNS: ReadonlyMap<string, string> = new Map([\n${keys
        .map(k => `  ['${k}', 'reason, with comma'], // note ]`)
        .join('\n')}\n])\n`
    s.write(file, block(['kfn-a', 'kfn-b']))
    const base = s.commit('base')
    s.write(file, block(['kfn-a', 'kfn-b', 'kfn-c']))
    const grown = ratchet(s, '--base', base)
    assert.equal(grown.status, 1)
    assert.equal(grown.out.checked, 1)
    assert.deepEqual(grown.out.violations[0].keys, ['kfn-c'])
    assert.equal(grown.out.violations[0].block, 'KNOWN_OVERSTRICT_KERNEL_FNS')
    s.write(file, block(['kfn-b']))
    assert.equal(ratchet(s, '--base', base).status, 0)
  })

  it('fails closed (exit 2) on an unparseable ledger instead of reporting 0', () => {
    const s = sandbox()
    s.write('known-overstrict-fn.json', '{oops')
    s.commit('init')
    const r = ratchet(s)
    assert.equal(r.status, 2)
    assert.match(r.stderr, /unparseable JSON/)
  })
})
