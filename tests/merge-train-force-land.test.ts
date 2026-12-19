/**
 * FORCE-LAND a: `merge-train-queue.mjs force-land` lands a failed scripts/tests-only ticket head that has a passing
 * pre-enqueue receipt and only attributable gate failures (fast-forward + plain push to origin + landing bus +
 * the ticket settled landed with its landedSha + one force-land.jsonl row), and refuses, naming the first unmet
 * condition, a head touching src/, a kernel path, a head without a passing receipt, and an unattributable failure.
 * Hermetic: temp repo + bare origin, temp queue / gate state dirs; the landing spawns the real queue CLI.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { appendFlakyRows } from '../scripts/lib/flaky-test-ledger.mts'
import { recordPreEnqueueVerdict } from '../scripts/lib/pre-enqueue-deferral.mts'
import {
  type ForceLandTicket,
  checkForceLand,
  forceLandStatusLines,
  readForceLandRows,
} from '../scripts/lib/merge-train-force-land.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const QUEUE_CLI = join(ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t.local',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const X = 'tests/sometimes-red.test.ts'
const CASE = 'settles the async queue'

function setup(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-force-land-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const origin = join(root, 'origin.git')
  const queueDir = join(root, 'queue')
  const stateDir = join(root, 'gate')
  for (const d of [repo, queueDir, stateDir]) mkdirSync(d, { recursive: true })
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git(repo, 'add', '-A')
    git(repo, 'commit', '-q', '-m', msg)
  }
  git(root, 'init', '-q', '--bare', '-b', 'main', origin)
  git(repo, 'init', '-q', '-b', 'main')
  commit(
    {
      'README.md': 'base\n',
      'scripts/kernel-manifest.json': `${JSON.stringify({ files: ['src/server/kernel/k.ts'] })}\n`,
      'scripts/tool.mts': 'export const a = 1\n',
      'tests/tool.test.ts': "import { a } from '../scripts/tool.mts'\nconsole.log(a)\n",
      'src/app.ts': 'export const app = 1\n',
      [X]: 'export {}\n',
    },
    'base',
  )
  git(repo, 'remote', 'add', 'origin', origin)
  git(repo, 'push', '-q', 'origin', 'main')
  writeFileSync(
    join(queueDir, 'merge-train-host.json'),
    `${JSON.stringify({ host: hostname(), ssh: 'localhost', repo })}\n`,
  )
  const log = join(stateDir, 'gate.log')
  writeFileSync(
    log,
    `  FAIL ${X} (1 unlisted / 3 cases, 12ms) — boom\n    - [unlisted] ${CASE} (${X}:9:3)\n      expected 1\n`,
  )
  /** A failed ticket on branch `name` changing `files`; `receipt`: ledger a passed pre-enqueue verdict for it. */
  const ticket = (name: string, files: Record<string, string>, receipt = true): ForceLandTicket => {
    git(repo, 'checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
    git(repo, 'checkout', '-q', 'main')
    const sha = git(repo, 'rev-parse', name)
    if (receipt) {
      const result = {
        ok: true as const,
        tsc: 'ok',
        elapsedMs: 1,
        selected: 1,
        deferredBuild: 0,
        selection: 's',
      }
      recordPreEnqueueVerdict(queueDir, { branch: name, sha, result })
    }
    return {
      branch: name,
      sha,
      state: 'failed',
      status: 'GATE_FAILED',
      logPath: log,
      failure: { logPath: log, failedTests: [X] },
    }
  }
  appendFlakyRows(stateDir, [
    {
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: 'flaky-prior',
      test: X,
      cases: [CASE],
      baseSha: 'c'.repeat(40),
      fails: 1,
      runs: 3,
      log: '',
      quarantine: 'not-landed',
      ts: new Date().toISOString(),
    },
  ])
  const env = (tickets: ForceLandTicket[]) => ({ repo, queueDir, stateDir, tickets })
  return { repo, origin, queueDir, stateDir, git, ticket, env }
}

test('force-land lands a failed scripts/tests-only head through the normal landing path and ledgers it', t => {
  const s = setup(t)
  const tk = s.ticket('agents/tool', { 'scripts/tool.mts': 'export const a = 2\n' })
  const queueFile = join(s.queueDir, 'merge-train-queue.json')
  const q = {
    schema: 'kovo.merge-train-queue/v1',
    updatedAt: null,
    entries: [tk],
  }
  writeFileSync(queueFile, `${JSON.stringify(q, null, 2)}\n`)
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [QUEUE_CLI, 'force-land', '--repo', s.repo, ...args], {
      cwd: s.repo,
      encoding: 'utf8',
      env: { ...GIT_ENV, KOVO_STATE_DIR: s.queueDir, KOVO_GATE_STATE_DIR: s.stateDir },
      timeout: 30_000,
    })
  const r = run(
    '--branch',
    'agents/tool',
    '--by',
    'oncall',
    '--reason',
    'known flake blocks a tooling fix',
  )
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stderr,
    new RegExp(
      `FORCE_LANDED branch=agents/tool sha=${tk.sha.slice(0, 12)} .*attribution=${X}:flaky_unreachable`,
    ),
  )
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), tk.sha, 'pushed (fast-forward) to origin')
  assert.equal(s.git(s.repo, 'rev-parse', 'main'), tk.sha, 'local main followed')
  const entry = JSON.parse(readFileSync(queueFile, 'utf8')).entries[0]
  assert.deepEqual(
    [entry.state, entry.landedSha],
    ['landed', tk.sha],
    'red-revert maps the landing record',
  )
  assert.ok(existsSync(join(s.queueDir, 'main-landings.jsonl')), 'landing bus event')
  const ledger = readForceLandRows(s.stateDir)
  const rows = ledger.rows
  assert.deepEqual(ledger.torn, [])
  assert.deepEqual(
    rows.map(x => [x.branch, x.sha, x.by, x.reason, x.attribution]),
    [
      [
        'agents/tool',
        tk.sha,
        'oncall',
        'known flake blocks a tooling fix',
        [{ test: X, kind: 'flaky_unreachable' }],
      ],
    ],
  )
  assert.match(
    forceLandStatusLines(ledger)[0] ?? '',
    /force_land: +1 landing\(s\); last agents\/tool@/,
  )
  const again = checkForceLand(s.env([entry]), 'agents/tool')
  assert.deepEqual(again, {
    kind: 'refused',
    code: 'not_failed',
    detail: 'ticket state=landed (only a failed ticket force-lands)',
  })
})

test('force-land refuses src/, kernel paths, a missing receipt and an unattributable failure, first unmet first', t => {
  const s = setup(t)
  const tickets = [
    s.ticket('agents/src', { 'src/app.ts': 'export const app = 2\n', 'scripts/tool.mts': 'x\n' }),
    s.ticket('agents/kern', { 'src/server/kernel/k.ts': 'export {}\n' }),
    s.ticket('agents/manifest', {
      'scripts/kernel-manifest.json': '{"files":["src/server/kernel/k.ts","a"]}\n',
    }),
    s.ticket('agents/noreceipt', { 'scripts/tool.mts': 'export const a = 3\n' }, false),
    s.ticket('agents/reach', { [X]: 'export const touched = 1\n' }),
    {
      ...s.ticket('agents/phase', { 'scripts/tool.mts': 'export const a = 4\n' }),
      logPath: join(s.stateDir, 'tc.log'),
    },
  ]
  writeFileSync(
    join(s.stateDir, 'tc.log'),
    `  FAIL ${X} (1 unlisted / 3 cases, 1ms)\nworker-gate: FAILED_PHASES=typecheck\n`,
  )
  const why = (b: string) => {
    const c = checkForceLand(s.env(tickets), b)
    return c.kind === 'refused' ? `${c.code}: ${c.detail}` : 'eligible'
  }
  assert.equal(why('agents/missing'), 'no_ticket: no merge-train ticket for agents/missing')
  assert.equal(
    why('agents/src'),
    'outside_scripts_tests: touches src/app.ts (only scripts/** and tests/** force-land)',
  )
  assert.equal(why('agents/kern'), 'kernel_path: touches kernel path(s) src/server/kernel/k.ts')
  assert.equal(
    why('agents/manifest'),
    'kernel_path: touches kernel path(s) scripts/kernel-manifest.json',
  )
  assert.match(
    why('agents/noreceipt'),
    /^no_passing_receipt: pre-enqueue fact=unchecked for [0-9a-f]{12} \(needs a passed verdict\)$/,
  )
  assert.equal(
    why('agents/reach'),
    `unattributable_test: ${X}: reachable from agents/reach (its diff touches the file)`,
  )
  assert.equal(why('agents/phase'), 'unattributable_phase: FAIL typecheck')
})

test('base-red, base-flaky and no-verdict gates are attributable', t => {
  const s = setup(t)
  const tool = (n: string, v: string) =>
    s.ticket(n, { 'scripts/tool.mts': `export const a = ${v}\n` })
  const red = {
    ...tool('agents/red', '5'),
    failure: { logPath: join(s.stateDir, 'gate.log'), failedTests: [] },
  }
  const flaky = { ...tool('agents/flaky', '6'), failure: null }
  appendFlakyRows(s.stateDir, [
    {
      kind: 'flaky_test',
      origin: 'gate_rerun',
      id: 'flaky-this-gate',
      test: X,
      cases: [CASE],
      baseSha: 'd'.repeat(40),
      fails: 2,
      runs: 3,
      log: join(s.stateDir, 'gate.log'),
      quarantine: 'not-landed',
      ts: new Date().toISOString(),
    },
  ])
  const infra = { ...tool('agents/infra', '7'), logPath: null, infraFaults: 3 }
  const verdict = { ...tool('agents/verdict', '8'), logPath: null }
  const att = (tk: ForceLandTicket) => {
    const c = checkForceLand(s.env([tk]), tk.branch)
    if (c.kind === 'eligible') return c.attribution.map(a => a.kind).join(',')
    return c.kind === 'refused' ? `${c.code}: ${c.detail}` : c.kind
  }
  assert.equal(att(red), 'base_red')
  assert.equal(att(flaky), 'base_flaky')
  assert.equal(att(infra), 'no_verdict')
  assert.equal(att(verdict), 'no_gate_log: failed gate log - unreadable')
})

/** A failed `agents/tool` ticket in a real queue file, and a runner of the real `force-land` verb. */
function queued(s: ReturnType<typeof setup>) {
  const tk = s.ticket('agents/tool', { 'scripts/tool.mts': 'export const a = 2\n' })
  const queueFile = join(s.queueDir, 'merge-train-queue.json')
  const q = {
    schema: 'kovo.merge-train-queue/v1',
    updatedAt: null,
    entries: [tk],
  }
  writeFileSync(queueFile, `${JSON.stringify(q, null, 2)}\n`)
  const run = () =>
    spawnSync(
      process.execPath,
      [
        QUEUE_CLI,
        'force-land',
        '--repo',
        s.repo,
        '--branch',
        'agents/tool',
        '--by',
        'oncall',
        '--reason',
        'r',
      ],
      {
        cwd: s.repo,
        encoding: 'utf8',
        env: { ...GIT_ENV, KOVO_STATE_DIR: s.queueDir, KOVO_GATE_STATE_DIR: s.stateDir },
        timeout: 30_000,
      },
    )
  const entry = () => JSON.parse(readFileSync(queueFile, 'utf8')).entries[0]
  return { tk, run, entry }
}

test('a ledger write failing after the push never strands the ticket: it is settled landed at push time', t => {
  const s = setup(t)
  const { tk, run, entry } = queued(s)
  mkdirSync(join(s.stateDir, 'force-land.jsonl')) // appendFileSync -> EISDIR after the landing is pushed
  const r = run()
  assert.equal(r.status, 0, r.stderr)
  assert.equal(s.git(s.origin, 'rev-parse', 'main'), tk.sha, 'pushed')
  assert.match(
    r.stderr,
    /force-land: warning: landed [0-9a-f]{12} but force-land\.jsonl append failed: EISDIR/,
  )
  assert.match(r.stderr, /FORCE_LANDED branch=agents\/tool/)
  assert.deepEqual([entry().state, entry().landedSha], ['landed', tk.sha])
  assert.ok(existsSync(join(s.queueDir, 'main-landings.jsonl')), 'the bus still hears the landing')
})

test('re-running force-land on a failed ticket whose head is already in main reconciles it landed', t => {
  const s = setup(t)
  const { tk, run, entry } = queued(s)
  s.git(s.repo, 'merge', '-q', '--ff-only', tk.sha) // a run that pushed, then died before settling
  const r = run()
  assert.equal(r.status, 0, r.stderr)
  assert.match(
    r.stderr,
    new RegExp(
      `FORCE_LAND_RECONCILED branch=agents/tool sha=${tk.sha.slice(0, 12)} landed=${tk.sha.slice(0, 12)}`,
    ),
  )
  assert.doesNotMatch(r.stderr, /empty_diff/)
  assert.deepEqual([entry().state, entry().landedSha], ['landed', tk.sha])
  // A merge landing: the ticket maps to the first-parent merge commit red-revert bisects.
  const other = s.ticket('agents/other', { 'tests/tool.test.ts': 'console.log(2)\n' })
  s.git(s.repo, 'commit', '-q', '--allow-empty', '-m', 'main moves')
  s.git(s.repo, 'merge', '-q', '--no-ff', '-m', 'land other', other.sha)
  const c = checkForceLand(s.env([other]), 'agents/other')
  assert.deepEqual(c, {
    kind: 'on_main',
    ticket: other,
    landedSha: s.git(s.repo, 'rev-parse', 'main'),
  })
})

test('a failed head on main reconciles only an unsettled landing, never a reverted one', t => {
  const s = setup(t)
  const { tk, run, entry } = queued(s)
  const queueFile = join(s.queueDir, 'merge-train-queue.json')
  const setTicket = (patch: Record<string, unknown>) =>
    writeFileSync(
      queueFile,
      `${JSON.stringify({ schema: 'kovo.merge-train-queue/v1', updatedAt: null, entries: [{ ...tk, ...patch }] })}\n`,
    )
  s.git(s.repo, 'merge', '-q', '--ff-only', tk.sha) // landed (pushed) ...
  const pre = s.git(s.repo, 'rev-parse', `${tk.sha}^1`)
  s.git(s.repo, 'revert', '--no-edit', tk.sha) // ... then red-revert put a revert on main
  const amend = `Revert landing\n\nRevert-of: ${pre}..${tk.sha}\n`
  s.git(s.repo, 'commit', '-q', '--amend', '-m', amend)
  // pmr-dcbaaadb4cd4: red-revert re-opened it failed / REVERTED_RED: refused, the revert record stands.
  setTicket({ status: 'REVERTED_RED' })
  let r = run()
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /FORCE_LAND_REFUSED branch=agents\/tool reason=reverted_landing: .*REVERTED_RED/,
  )
  assert.deepEqual(
    [entry().state, entry().status, entry().landedSha],
    ['failed', 'REVERTED_RED', undefined],
  )
  assert.doesNotMatch(r.stderr, /FORCE_LAND_RECONCILED/)
  // Re-enqueued at the same head and re-failed: the status is gone, the Revert-of on main still refuses.
  setTicket({ status: 'GATE_FAILED' })
  r = run()
  assert.equal(r.status, 1, r.stderr)
  assert.match(
    r.stderr,
    /reason=reverted_landing: landing [0-9a-f]{12} of [0-9a-f]{12} is reverted on main/,
  )
  assert.notEqual(entry().state, 'landed')
  // git revert's own `This reverts commit <sha>` line is a revert too.
  s.git(s.repo, 'commit', '-q', '--amend', '-m', `Revert\n\nThis reverts commit ${tk.sha}.\n`)
  const c = checkForceLand(s.env([{ ...tk, status: 'GATE_FAILED' }]), 'agents/tool')
  assert.equal(c.kind === 'refused' && c.code, 'reverted_landing')
  // pmr-3ed0ca00a170: no revert on main (a push that died before settling): reconciled landed.
  s.git(s.repo, 'reset', '-q', '--hard', tk.sha)
  r = run()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /FORCE_LAND_RECONCILED branch=agents\/tool/)
  assert.deepEqual([entry().state, entry().landedSha], ['landed', tk.sha])
})

test('a torn or malformed force-land.jsonl row is reported, never fatal to --status', t => {
  const s = setup(t)
  const good = {
    kind: 'force_land',
    ts: '2026-01-01T00:00:00.000Z',
    branch: 'agents/a',
    sha: 'a'.repeat(40),
    tip: 'b'.repeat(40),
    by: 'oncall',
    reason: 'r',
    logPath: null,
    attribution: [{ test: X, kind: 'base_red' }],
  }
  writeFileSync(
    join(s.stateDir, 'force-land.jsonl'),
    `${JSON.stringify(good)}\n${JSON.stringify({ ...good, attribution: 'x' })}\n{"kind":"force_la`,
  )
  const ledger = readForceLandRows(s.stateDir)
  assert.deepEqual(ledger.rows, [good])
  assert.deepEqual(
    ledger.torn.map(x => x.line),
    [2, 3],
  )
  const lines = forceLandStatusLines(ledger)
  assert.match(lines[0] ?? '', /force_land: +1 landing\(s\); last agents\/a@aaaaaaaa/)
  assert.match(
    lines[1] ?? '',
    /force_land_torn: +2 unreadable row\(s\) .*line 2: attribution is not an array; line 3: unparseable/,
  )
  const daemon = spawnSync(
    process.execPath,
    [join(ROOT, 'scripts', 'merge-queue-daemon.mjs'), '--status'],
    {
      cwd: s.repo,
      encoding: 'utf8',
      env: { ...GIT_ENV, KOVO_STATE_DIR: s.queueDir, KOVO_GATE_STATE_DIR: s.stateDir },
      timeout: 30_000,
    },
  )
  assert.equal(daemon.status, 0, daemon.stderr)
  assert.match(daemon.stdout, /force_land_torn: +2 unreadable row/)
})
