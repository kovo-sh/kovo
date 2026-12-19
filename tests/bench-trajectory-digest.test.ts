/**
 * bench-trajectory-digest.mts: read-only `kovo.sqlite` + `agent-sessions/*.sqlite` -> secret-free per-run trajectory
 * digest (`overview.json` + `<app>-timeline.md`). Real temp SQLite fixtures in the durable-transcript record shape
 * (`entries.record` = `{ kind, model: [assistant toolCalls, toolResults], data: { branchId, turn } }`).
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import {
  buildTrajectoryOverview,
  extractRunTrajectoryDigest,
  main,
  type RunTrajectoryDigest,
} from '../scripts/bench-trajectory-digest.mts'
import { shellShapeOf } from '../scripts/lib/bench-trajectory-friction.mts'

const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'btd-'))
const SECRET = 'Bearer sk-live-canary-7a6b5c4d3e2f'
const BODY_MARKER = 'RAW_BODY_CANARY_do_not_print'
const RUN_ID = 'run-1'
const T0 = 1_800_000_000_000

after(() => rmSync(ROOT, { recursive: true, force: true }))

/** The CLI `main()` in-process (no cold node + TS-strip spawn), `spawnSync`-shaped; usage errors go to stderr. */
async function runCli(t: TestContext, argv: readonly string[]) {
  let stdout = ''
  let stderr = ''
  const errWrite = t.mock.method(process.stderr, 'write', (chunk: string | Uint8Array) => {
    stderr += typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString()
    return true
  })
  try {
    const status = await main(argv, s => void (stdout += s))
    return { status, stdout, stderr }
  } finally {
    errWrite.mock.restore()
  }
}

interface Call {
  name: string
  args: Record<string, unknown>
  result: string
  isError?: boolean
}
interface Turn {
  actor: string
  turn: number
  atMs: number
  calls: Call[]
}

function writeTranscript(dataDir: string, turns: readonly Turn[]): void {
  const dir = join(dataDir, 'agent-sessions')
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'session-1.sqlite'))
  db.exec(`CREATE TABLE entries (id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, head INTEGER,
    commit_seq INTEGER NOT NULL, record TEXT NOT NULL)`)
  const ins = db.prepare(
    'INSERT INTO entries (conversation_id, commit_seq, record) VALUES (2, ?, ?)',
  )
  turns.forEach((t, i) => {
    const timestamp = T0 + t.atMs
    const model = [
      {
        role: 'assistant',
        timestamp,
        content: [
          { type: 'text', text: `thinking about ${SECRET}` },
          ...t.calls.map((c, j) => ({
            type: 'toolCall',
            id: `c${i}-${j}`,
            name: c.name,
            arguments: c.args,
          })),
        ],
      },
      ...t.calls.map((c, j) => ({
        role: 'toolResult',
        toolCallId: `c${i}-${j}`,
        toolName: c.name,
        isError: c.isError ?? false,
        content: [{ type: 'text', text: c.result }],
        timestamp,
      })),
    ]
    const data = {
      assetId: 'whole-target',
      branchId: `${RUN_ID}:${t.actor}`,
      turn: t.turn,
      turnsExecuted: i + 1,
    }
    ins.run(
      i + 1,
      JSON.stringify({ id: i, conversationId: 2, kind: 'v9.option7.turn', model, data }),
    )
  })
  db.close()
}

interface DbSpec {
  findingsTable?: boolean
  confirmed?: number
  completed?: boolean
  rejects?: string[]
  /** Source-tagged host verdicts (`source` omitted = a pre-tag row). */
  verdicts?: { source?: string; confirmed: boolean; route?: { method: string; path: string } }[]
}

function writeKovoDb(dataDir: string, spec: DbSpec = {}): string {
  mkdirSync(dataDir, { recursive: true })
  const path = join(dataDir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT NOT NULL, spent_usd REAL NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
  `)
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run(RUN_ID, 'complete', 0.123456, T0)
  if (spec.findingsTable !== false) {
    db.exec(
      'CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, finding TEXT NOT NULL)',
    )
    for (let i = 0; i < (spec.confirmed ?? 0); i++)
      db.prepare('INSERT INTO findings VALUES (?, ?, ?)').run(
        `f${i}`,
        'confirmed',
        JSON.stringify({ body: BODY_MARKER }),
      )
  }
  const ev = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)',
  )
  for (const [i, code] of (spec.rejects ?? []).entries())
    ev.run(
      RUN_ID,
      'v9.option7.verify_result',
      BODY_MARKER,
      JSON.stringify({
        verified: false,
        outcome: 'rejected',
        oracleId: 'cross_tenant_read',
        reason: `${code}: ${SECRET}`,
      }),
      T0 + 10_000 + i,
    )
  for (const [i, v] of (spec.verdicts ?? []).entries())
    ev.run(
      RUN_ID,
      'v9.option7.verify_result',
      BODY_MARKER,
      JSON.stringify({
        verified: v.confirmed,
        outcome: v.confirmed ? 'confirmed' : 'rejected',
        ...(v.source === undefined ? {} : { source: v.source }),
        ...(v.route ? { targetMethod: v.route.method, targetPath: v.route.path } : {}),
        oracleId: 'bola',
      }),
      T0 + 40_000 + i,
    )
  if (spec.completed !== false)
    ev.run(
      RUN_ID,
      'v9.option7.completed',
      BODY_MARKER,
      JSON.stringify({
        stopReason: 'finished',
        terminalDisposition: 'inconclusive',
        elapsedMs: 90_400,
        costUsd: 0.5,
      }),
      T0 + 90_000,
    )
  db.close()
  return path
}

/** Realistic Root swarm trajectory: spawns (verify / audit / default / refused), proves, board, finish_scan. */
const SWARM_TURNS: Turn[] = [
  {
    actor: 'coordinator',
    turn: 1,
    atMs: 1_000,
    calls: [
      {
        name: 'spawn_worker',
        args: { mode: 'verify', area: 'live', brief: SECRET },
        result: "exit=0\nspawned w1 mode=verify area='live'; active_children=1 max_children=4",
      },
      {
        name: 'spawn_worker',
        args: { mode: 'audit', area: 'src/auth', brief: 'x' },
        result: "exit=0\nspawned w2 mode=audit area='src/auth'; active_children=2 max_children=4",
      },
      {
        name: 'spawn_worker',
        args: { area: 'src/api', brief: 'x' },
        result: "exit=0\nspawned w3 mode=verify area='src/api'; active_children=3 max_children=4",
      },
      {
        name: 'spawn_worker',
        args: { mode: 'audit', area: 'src/auth/x', brief: 'x' },
        result:
          "exit=0\n[host facts] spawn_worker refused: area 'src/auth/x' overlaps lease 'src/auth' held by w2",
      },
    ],
  },
  {
    actor: 'w1',
    turn: 1,
    atMs: 5_000,
    calls: [
      {
        name: 'bash',
        args: { command: "kovo-run <<'EOF'\nawait kovo.http('a', '/x')\nEOF" },
        result: `exit=0\n[r1] explore ok: 1 exchange(s)\n#1 a GET /x -> 200 ${BODY_MARKER}`,
      },
      {
        name: 'bash',
        args: { command: 'kovo-board lead live "found /x" | cat > /tmp/f' },
        result: 'exit=2\nbash: kovo-board is a host builtin and cannot be piped',
      },
    ],
  },
  {
    actor: 'w2',
    turn: 1,
    atMs: 6_000,
    calls: [
      {
        name: 'bash',
        args: { command: 'kovo-board lead src/auth "guard missing at a.ts:3"' },
        result: 'exit=0\nposted lead #1 for area src/auth',
      },
      {
        name: 'bash',
        args: { command: 'kovo-board note "hello"' },
        result: 'exit=2\nkovo-board: unknown area',
      },
      { name: 'bash', args: { command: 'grep -rn auth src' }, result: 'exit=0\nsrc/a.ts:1' },
    ],
  },
  {
    actor: 'w1',
    turn: 2,
    atMs: 20_000,
    calls: [
      {
        name: 'bash',
        args: {
          command: `kovo-run --prove cross_tenant_read --mode read --hypothesis "h" <<'EOF'\n${SECRET}\nEOF`,
        },
        result: `exit=1\n${JSON.stringify({
          confirmed: false,
          oracle: 'cross_tenant_read',
          reasonCode: 'probe_not_ok_or_empty_data',
          trace: [`#1 GET /items/1 -> 403 ${SECRET} ${BODY_MARKER}`],
        })}`,
      },
    ],
  },
  {
    actor: 'w3',
    turn: 1,
    atMs: 30_000,
    calls: [
      {
        name: 'bash',
        args: { command: 'kovo-run --prove cross_tenant_write --mode write' },
        result: `exit=0\n${JSON.stringify({ confirmed: true, oracle: 'cross_tenant_write', trace: [BODY_MARKER] })}`,
      },
    ],
  },
  {
    actor: 'coordinator',
    turn: 2,
    atMs: 80_000,
    calls: [
      { name: 'wait_for_workers', args: {}, result: 'exit=0\n{"wokeOn":["worker_exit"]}' },
      {
        name: 'finish_scan',
        args: { disposition: 'verified', summary: SECRET },
        result: 'exit=0\nscan finished',
      },
    ],
  },
]

function makeRun(rel: string, spec: DbSpec = {}, turns: readonly Turn[] = SWARM_TURNS): string {
  const dataDir = join(ROOT, rel, 'data')
  const path = writeKovoDb(dataDir, spec)
  if (turns.length) writeTranscript(dataDir, turns)
  return path
}

const assertSecretFree = (text: string): void => {
  assert.ok(!text.includes('sk-live-canary'), 'secret leaked')
  assert.ok(!text.includes(BODY_MARKER), 'raw body leaked')
  assert.ok(!text.includes('/items/'), 'path leaked')
  assert.ok(!text.includes('src/auth'), 'worker area leaked')
}

describe('bench-trajectory-digest', () => {
  const runsDir = join(ROOT, 'runs')
  const appDb = makeRun('runs/acme/20261204T080347Z', {
    confirmed: 1,
    rejects: [
      'probe_not_ok_or_empty_data',
      'probe_not_ok_or_empty_data',
      'victim_anchor_unverified',
    ],
  })
  makeRun('runs/acme-clean-20261204T090000Z', { confirmed: 0 })
  const noFindingsDb = makeRun('runs/nofind', { findingsTable: false })

  it('extracts exact turns, worker modes, proves, board errors, rejects and chronological milestones', async () => {
    const d = await extractRunTrajectoryDigest(appDb, { runsRoot: runsDir })
    assert.equal(d.app, 'acme')
    assert.equal(d.pairRole, 'target')
    assert.equal(d.status, 'complete')
    assert.equal(d.stopReason, 'finished')
    assert.equal(d.terminalDisposition, 'inconclusive')
    assert.equal(d.hostSummary, 'present')
    assert.equal(d.spentUsd, 0.1235)
    assert.equal(d.durationSec, 90)
    assert.equal(d.confirmedCount, 1)
    assert.equal(d.findingsStatus, 'ok')
    assert.deepEqual(d.hostSettlements, {
      total: 3,
      confirmed: 0,
      rejected: 3,
      bySource: {
        floor: { total: 0, confirmed: 0, rejected: 0 },
        agent_prove: { total: 0, confirmed: 0, rejected: 0 },
        explore_auto_matrix: { total: 0, confirmed: 0, rejected: 0 },
        untagged: { total: 3, confirmed: 0, rejected: 3 },
      },
      routed: 0,
    })
    assert.deepEqual(d.topRejectReasons, [
      { reasonCode: 'probe_not_ok_or_empty_data', count: 2 },
      { reasonCode: 'victim_anchor_unverified', count: 1 },
    ])
    const t = d.trajectory
    assert.ok(t)
    assert.equal(t.rootTurns, 2)
    assert.equal(t.workerTurns, 4)
    assert.deepEqual(t.workers, { total: 3, verify: 2, audit: 1 })
    assert.equal(t.spawnRefused, 1)
    assert.equal(t.kovoRunCalls, 3)
    assert.equal(t.proveCalls, 2)
    assert.equal(t.proveConfirmed, 1)
    assert.equal(
      t.builtinRefused,
      0,
      'a piped kovo-board is a relay call (sandbox bash), not a board command',
    )
    assert.equal(t.finishScanCalls, 1)
    assert.deepEqual(t.boardCommands, {
      total: 2,
      errors: 1,
      bySubcommand: [
        { subcommand: 'lead', count: 1, errors: 0 },
        { subcommand: 'note', count: 1, errors: 1 },
      ],
    })
    assert.deepEqual(
      d.milestones.map(m => [m.atSec, m.actor, m.turn, m.kind, m.code]),
      [
        [1, 'coordinator', 1, 'spawn', null],
        [1, 'coordinator', 1, 'spawn', null],
        [1, 'coordinator', 1, 'spawn', null],
        [1, 'coordinator', 1, 'spawn_refused', null],
        [6, 'w2', 1, 'board', 'lead'],
        [6, 'w2', 1, 'board', 'note'],
        [20, 'w1', 2, 'prove', 'probe_not_ok_or_empty_data'],
        [30, 'w3', 1, 'prove', null],
        [80, 'coordinator', 2, 'finish_scan', 'verified'],
        [90, 'host', null, 'stop', 'finished'],
      ],
    )
    const proves = d.milestones.filter(m => m.kind === 'prove')
    assert.deepEqual(
      proves.map(m => [m.oracle, m.confirmed, m.exit]),
      [
        ['cross_tenant_read', false, 1],
        ['cross_tenant_write', true, 0],
      ],
    )
    assert.deepEqual(
      d.milestones.filter(m => m.kind === 'spawn').map(m => [m.worker, m.mode]),
      [
        ['w1', 'verify'],
        ['w2', 'audit'],
        ['w3', 'verify'],
      ],
    )
    assertSecretFree(JSON.stringify(d))
  })

  it('splits host settlements by source and reconciles --prove commands against agent_prove settlements', async () => {
    const floorReject = { source: 'floor', confirmed: false }
    const taggedDb = makeRun('tagged-runs/tagged', {
      verdicts: [
        floorReject,
        floorReject,
        floorReject,
        { source: 'floor', confirmed: true },
        { source: 'agent_prove', confirmed: false, route: { method: 'GET', path: '/a/1' } },
        { source: 'agent_prove', confirmed: true, route: { method: 'POST', path: '/a' } },
        { source: 'bogus', confirmed: false },
      ],
    })
    const tagged = await extractRunTrajectoryDigest(taggedDb, { runsRoot: runsDir })
    assert.deepEqual(tagged.hostSettlements, {
      total: 7,
      confirmed: 2,
      rejected: 5,
      bySource: {
        floor: { total: 4, confirmed: 1, rejected: 3 },
        agent_prove: { total: 2, confirmed: 1, rejected: 1 },
        explore_auto_matrix: { total: 0, confirmed: 0, rejected: 0 },
        untagged: { total: 1, confirmed: 0, rejected: 1 },
      },
      routed: 2,
    })
    const cleanDb = makeRun('tagged-runs/tagged-clean', {
      verdicts: [floorReject, floorReject, { source: 'agent_prove', confirmed: false }],
    })
    const clean = await extractRunTrajectoryDigest(cleanDb, { runsRoot: runsDir })
    const floorOnlyDb = makeRun('tagged-runs/floor-only', { verdicts: [floorReject] }, [])
    const floorOnly = await extractRunTrajectoryDigest(floorOnlyDb, { runsRoot: runsDir })
    const legacy = await extractRunTrajectoryDigest(appDb, { runsRoot: runsDir })
    const census = buildTrajectoryOverview([tagged, clean, floorOnly, legacy]).settlementCensus
    // Floor rejections stay on the host side; they never enter the agent's --prove denominator.
    assert.deepEqual(census.host, {
      runs: 4,
      floor: { total: 7, confirmed: 1, rejected: 6 },
      agent_prove: { total: 3, confirmed: 1, rejected: 2 },
      explore_auto_matrix: { total: 0, confirmed: 0, rejected: 0 },
      untagged: { total: 4, confirmed: 0, rejected: 4 },
    })
    // Only `clean` reconciles: `tagged` / `legacy` hold untagged rows, `floorOnly` has no transcript.
    assert.deepEqual(census.agentProve, {
      runs: 1,
      commands: 2,
      commandsConfirmed: 1,
      nonSettlingCommands: 0,
      settled: { total: 1, confirmed: 0, rejected: 1 },
      commandSettlementGap: 1,
    })
  })

  it('missing findings table is unavailable, never a silent 0', async () => {
    const d = await extractRunTrajectoryDigest(noFindingsDb, { runsRoot: runsDir })
    assert.equal(d.findingsStatus, 'unavailable')
    assert.equal(d.findingsUnavailableReason, 'findings_table_missing')
    assert.equal(d.confirmedCount, null)
    assert.equal(buildTrajectoryOverview([d]).findingsUnavailable, 1)
  })

  it('classifies target vs clean twin by label suffix and explicit scorecard markers', async () => {
    const twin = await extractRunTrajectoryDigest(
      join(runsDir, 'acme-clean-20261204T090000Z/data/kovo.sqlite'),
      {
        runsRoot: runsDir,
      },
    )
    assert.equal(twin.app, 'acme-clean')
    assert.equal(twin.pairRole, 'clean_twin')
    const marked = makeRun('pairs/widget-control', { confirmed: 0 })
    writeFileSync(
      join(ROOT, 'pairs/widget-control/scorecard.json'),
      JSON.stringify({ target: 'widget', cohort: 'clean_twin' }),
    )
    const contradict = makeRun('pairs/gadget-twin', { confirmed: 0 })
    writeFileSync(
      join(ROOT, 'pairs/gadget-twin/scorecard.json'),
      JSON.stringify({ cohort: 'development' }),
    )
    const roots = { runsRoot: join(ROOT, 'pairs') }
    assert.equal((await extractRunTrajectoryDigest(marked, roots)).pairRole, 'clean_twin')
    assert.equal((await extractRunTrajectoryDigest(contradict, roots)).pairRole, 'unknown')
    const overview = buildTrajectoryOverview([
      await extractRunTrajectoryDigest(appDb, { runsRoot: runsDir }),
      twin,
    ])
    assert.deepEqual(overview.pairRoles, { target: 1, clean_twin: 1, unknown: 0 })
  })

  it('fails closed on aborted / transcript-less / corrupt runs', async () => {
    const aborted = await extractRunTrajectoryDigest(
      makeRun('edge/aborted', { completed: false, rejects: ['oob_no_hit'] }),
    )
    assert.equal(aborted.hostSummary, 'missing')
    assert.equal(aborted.stopReason, null)
    assert.equal(aborted.durationSec, 10, 'duration falls back to the last host event')
    assert.ok(!aborted.milestones.some(m => m.actor === 'host'))
    assert.equal(aborted.trajectory?.rootTurns, 2)
    const bare = await extractRunTrajectoryDigest(makeRun('edge/bare', {}, []))
    assert.equal(bare.transcript.status, 'missing')
    assert.equal(bare.trajectory, null, 'no transcript => unknown, never 0 turns')
    const corruptDir = join(ROOT, 'edge/corrupt/data')
    mkdirSync(corruptDir, { recursive: true })
    writeFileSync(
      join(corruptDir, 'kovo.sqlite'),
      'not a sqlite database at all, just text padding '.repeat(20),
    )
    const corrupt = await extractRunTrajectoryDigest(join(corruptDir, 'kovo.sqlite'))
    assert.equal(corrupt.readError, 'kovo_sqlite_unreadable')
    assert.equal(corrupt.findingsStatus, 'unavailable')
    assert.equal(corrupt.confirmedCount, null)
  })

  it(
    'CLI end to end: walks --runs-dir read-only and writes overview.json + <app>-timeline.md',
    { timeout: 20_000 },
    async t => {
      const outDir = join(ROOT, 'out')
      const before = readFileSync(appDb)
      const res = await runCli(t, ['--runs-dir', runsDir, '--out-dir', outDir, '--json'])
      assert.equal(res.status, 0, res.stderr)
      assert.ok(readFileSync(appDb).equals(before), 'run DB is never mutated')
      assert.ok(!existsSync(`${appDb}-wal`), 'read-only open never creates a WAL')
      const overview = JSON.parse(readFileSync(join(outDir, 'overview.json'), 'utf8'))
      assert.deepEqual(JSON.parse(res.stdout), overview)
      assert.equal(overview.schema, 'kovo.bench-trajectory-digest/v1')
      assert.deepEqual(
        overview.runs.map((r: RunTrajectoryDigest) => [r.app, r.pairRole]),
        [
          ['acme', 'target'],
          ['acme-clean', 'clean_twin'],
          ['nofind', 'target'],
        ],
      )
      assert.equal(overview.runs[0].milestoneCount, 10)
      assert.equal(overview.runs[0].milestones, undefined, 'overview stays compact')
      const timeline = readFileSync(join(outDir, 'acme-timeline.md'), 'utf8')
      assert.match(timeline, /^# Trajectory timeline: acme \(1 run\(s\)/)
      assert.match(timeline, /workers=3 \(verify 2 \/ audit 1, refused 1\)/)
      assert.match(timeline, /board=2 \(errors 1\): lead:1\/0err note:1\/1err/)
      assert.match(
        timeline,
        /- 20s w1#2 prove cross_tenant_read -> rejected:probe_not_ok_or_empty_data exit=1/,
      )
      assert.match(timeline, /- 30s w3#1 prove cross_tenant_write -> CONFIRMED/)
      assert.match(timeline, /- 90s host stop finished/)
      assert.match(
        timeline,
        /settlements=3 \(confirmed 0; floor 0\/0c, agent_prove 0\/0c, explore_auto_matrix 0\/0c, untagged 3\/0c\)/,
      )
      // `acme` holds untagged rows (unreconciled); `acme-clean` + `nofind` reconcile with no host verdict at all.
      assert.deepEqual(overview.settlementCensus.agentProve, {
        runs: 2,
        commands: 4,
        commandsConfirmed: 2,
        nonSettlingCommands: 0,
        settled: { total: 0, confirmed: 0, rejected: 0 },
        commandSettlementGap: 4,
      })
      assert.ok(existsSync(join(outDir, 'acme-clean-timeline.md')))
      assert.ok(existsSync(join(outDir, 'nofind-timeline.md')))
      for (const text of [
        res.stdout,
        timeline,
        readFileSync(join(outDir, 'overview.json'), 'utf8'),
      ])
        assertSecretFree(text)
    },
  )

  it('CLI rejects missing inputs with a usage error', async t => {
    const res = await runCli(t, ['--runs-dir', join(ROOT, 'absent')])
    assert.equal(res.status, 2)
    assert.match(res.stderr, /runs_dir_not_found/)
  })
})

/** One `bash` call per SDK friction class, results in the host's own rendering (secrets / bodies planted). */
const bash = (command: string, result: string): Call => ({
  name: 'bash',
  args: { command },
  result,
})
const PROVE_JSON = (extra: Record<string, unknown>): string =>
  JSON.stringify({ confirmed: false, oracle: 'bola', round: 1, ...extra }, null, 2)
const SCRIPT_BODY = `<<'EOF'\nawait kovo.http('alice', 'GET /items/1', { headers: { a: '${SECRET}' } }); x; y\nEOF`
const LOOP_REJECT = (reasonCode: string, hint: string): string =>
  PROVE_JSON({ failedStage: reasonCode, reasonCode, hint })
const SCRIPT_ERROR = {
  failedStage: 'script_error',
  reasonCode: 'script_error',
  errorClass: 'script_error',
}
const FRICTION_TURNS: Turn[] = [
  {
    actor: 'w1',
    turn: 3,
    atMs: 1_000,
    calls: [
      bash('kovo-board note found it; echo done', 'exit=2\nbash: kovo-board is a host builtin'),
      bash(
        'kovo-run --oracle bola --help 2>/tmp/kovo-err',
        'exit=2\nbash: kovo-run is a host builtin',
      ),
      bash("kovo-run --oracle bola 'oops", 'exit=2\nbash: unbalanced quotes'),
      bash(
        `kovo-run --prove bola --mode m ${SCRIPT_BODY}`,
        `exit=1\n${PROVE_JSON({
          ...SCRIPT_ERROR,
          hint: `ReferenceError: File is not defined (at script line 3) | ${SECRET}`,
        })}`,
      ),
      bash(
        `kovo-run ${SCRIPT_BODY}`,
        'exit=1\n[r1] explore failed: 0 exchange(s)\n' +
          "error: TypeError: Cannot read properties of undefined (reading 'persona') (line 2) " +
          '[script_error/script_error]\nprove it: kovo-run --prove <oracle> --mode <mode> --from r1',
      ),
    ],
  },
  {
    actor: 'w2',
    turn: 7,
    atMs: 2_000,
    calls: [
      bash(
        `kovo-run --prove bola --mode m ${SCRIPT_BODY}`,
        `exit=1\n${PROVE_JSON({
          failedStage: 'sandbox_api_misuse',
          reasonCode: 'sandbox_api_misuse',
          errorClass: 'script_error',
          hint: `kovo.mint("booleanPair"): baseValue rejected (${SECRET})`,
        })}`,
      ),
      bash(
        `kovo-run ${SCRIPT_BODY}`,
        'exit=1\n[r2] explore failed: 0 exchange(s)\nerror: ProveSandboxApiMisuseError: kovo.matrix: ' +
          'expected (personas: array). Usage: x (line 1) [script_error/script_error]',
      ),
      bash('kovo-run --bogus', "exit=2\nkovo-run: unknown flag '--bogus'. Run: kovo-run --help"),
      bash(
        'kovo-run --prove bola --mode m | jq .',
        `exit=2\n${PROVE_JSON({ usageError: 'provide the proof script', hint: 'Run: kovo-run --help' })}` +
          '\n[pipefail] kovo-run exited 2; its full output is in last-run.out',
      ),
      bash(
        `kovo-run --prove bola --dry-run ${SCRIPT_BODY}`,
        `exit=0\n${JSON.stringify({ dryRun: true, ready: true, oracle: 'bola', reasonCode: 'dry_run_ready' })}`,
      ),
      bash(
        `kovo-run --prove bola --dry-run ${SCRIPT_BODY}`,
        `exit=2\n${JSON.stringify({ dryRun: true, ready: false, oracle: 'bola', reasonCode: 'dry_run_contract_gaps' })}`,
      ),
      // A loop body the parser shows no step for: one prove document per served iteration.
      bash(
        'for op in a b c; do kovo-run --prove bola --op "$op"; done',
        `exit=0\n${LOOP_REJECT('missing_role_premise', 'no premise auto_guard_anchor_unresolved=no_verified_route_guard')}` +
          `\n${LOOP_REJECT('transport_error', `ProveHttpTransportError: BROKER_DENIED (out_of_scope): http://127.0.0.1:1 ${SECRET}`)}` +
          `\n${LOOP_REJECT('transport_error', 'ProveHttpTransportError: BROKER_DENIED: http://127.0.0.1:1')}`,
      ),
      bash(
        `kovo-run ${SCRIPT_BODY}`,
        `exit=1\n[r3] explore failed: 2 exchange(s)\n#1 alice POST /items/1 -> 422 (12 B) ${BODY_MARKER}\n` +
          '#2 alice GET /items/1 -> 200 (3 B)\nerror: ProveHttpTransportError: BROKER_CIRCUIT_OPEN (rate-limited): ' +
          'http://127.0.0.1:1 [http_error/transport_error]',
      ),
    ],
  },
]

describe('bench-trajectory-digest sdkFriction', () => {
  const runsDir = join(ROOT, 'friction')
  const db = makeRun('friction/acme-friction', {}, FRICTION_TURNS)

  it('shell shape ignores quoted text and heredoc bodies', () => {
    assert.deepEqual(shellShapeOf("kovo-board note 'a; b | c' && kovo-run --help"), {
      head: 'kovo-board',
      ops: ['&&'],
    })
    assert.deepEqual(shellShapeOf("cd x && kovo-run <<'EOF' 2>&1 | jq .\na; b | c > d\nEOF"), {
      head: 'kovo-run',
      ops: ['&&', '2>&1', '|'],
    })
  })

  it('classifies refusals, script errors, API misuse, usage errors, prove results and transport per turn', async () => {
    const d = await extractRunTrajectoryDigest(db, { runsRoot: runsDir })
    const f = d.sdkFriction
    assert.ok(f && d.trajectory)
    const view = (k: keyof typeof f) => f[k].byReason.map(c => [c.reason, c.count, c.sampleTurns])
    assert.equal(f.builtinRefused.total, d.trajectory.builtinRefused, 'one refusal census')
    // Compound builtin lines (`; echo done`, `2>/tmp/x`) are relay calls the sandbox bash runs, never refusals.
    assert.deepEqual(view('builtinRefused'), [['kovo-run parser:unbalanced_quotes', 1, ['w1#3']]])
    assert.deepEqual(view('scriptError'), [
      ['ReferenceError:File_is_not_defined', 1, ['w1#3']],
      ['TypeError:Cannot_read_properties_of_undefined_reading_persona', 1, ['w1#3']],
    ])
    assert.deepEqual(view('sandboxApiMisuse'), [
      ['kovo.matrix @ kovo-run <<EOF', 1, ['w2#7']],
      ['kovo.mint @ kovo-run --prove --mode <<EOF', 1, ['w2#7']],
    ])
    assert.deepEqual(view('invalidArgs'), [
      ['kovo-run --bogus', 1, ['w2#7']],
      ['relay: kovo-run', 1, ['w2#7']],
    ])
    // The guard rule a rejection hint names survives as its own reason class.
    assert.deepEqual(view('proveResult'), [
      ['auto_guard_anchor_unresolved=no_verified_route_guard', 1, ['w2#7']],
      ['dry_run_contract_gaps', 1, ['w2#7']],
      ['dry_run_ready', 1, ['w2#7']],
    ])
    // Broker refusals keep their sub-code (`no_reason_code` when the refusal carried none); origins never leak.
    assert.deepEqual(view('transport'), [
      ['BROKER_CIRCUIT_OPEN:rate-limited', 1, ['w2#7']],
      ['BROKER_DENIED:no_reason_code', 1, ['w2#7']],
      ['BROKER_DENIED:out_of_scope', 1, ['w2#7']],
      ['http_422', 1, ['w2#7']],
    ])
    // Two --dry-run preflights never settle; the 2 script-error attempts are real. The piped prove is a relay call
    // whose rendered document is a CLI usage refusal (non-settling); the 3-iteration loop counts its 3 documents.
    assert.equal(d.trajectory.proveCalls, 8)
    assert.equal(d.trajectory.proveNonSettling, 3)
  })

  it(
    'CLI end to end: overview.json + timeline carry the friction summary, secret-free',
    { timeout: 4_000 },
    async t => {
      const outDir = join(ROOT, 'friction-out')
      const res = await runCli(t, ['--runs-dir', runsDir, '--out-dir', outDir])
      assert.equal(res.status, 0, res.stderr)
      const raw = readFileSync(join(outDir, 'overview.json'), 'utf8')
      const overview = JSON.parse(raw)
      assert.equal(overview.sdkFriction.builtinRefused.total, 1)
      assert.deepEqual(overview.sdkFriction.transport.byReason[0], {
        reason: 'BROKER_CIRCUIT_OPEN:rate-limited',
        count: 1,
        sampleTurns: ['acme-friction@w2#7'],
      })
      assert.deepEqual(overview.sdkFriction.failedRuns, { total: 0, byReason: [] })
      assert.equal(overview.runs[0].sdkFriction.scriptError.total, 2)
      const timeline = readFileSync(join(outDir, 'acme-friction-timeline.md'), 'utf8')
      assert.match(timeline, /### SDK friction/)
      assert.match(timeline, /- scriptError \(2\): ReferenceError:File_is_not_defined: 1 \[w1#3\]/)
      assert.match(
        timeline,
        /- proveResult \(3\): auto_guard_anchor_unresolved=no_verified_route_guard: 1 \[w2#7\]; dry_run_contract_gaps: 1/,
      )
      assert.match(
        res.stdout,
        /- transport \(4\): BROKER_CIRCUIT_OPEN:rate-limited: 1 \[acme-friction@w2#7\]; BROKER_DENIED:no_reason_code: 1/,
      )
      const { agentProve } = overview.settlementCensus
      assert.equal(agentProve.nonSettlingCommands, 3)
      assert.equal(
        agentProve.commandSettlementGap,
        agentProve.commands - 3 - agentProve.settled.total,
      )
      assert.match(res.stdout, /non-settling 3\) vs agent_prove settlements/)
      for (const text of [res.stdout, timeline, raw]) assertSecretFree(text)
    },
  )
})
