/**
 * bench-trajectory-digest.mts on failed / partial runs (Gate-2 autopsy regressions):
 *   1. a `v9.option7.failed` run reports `outcome: failed` + its concrete stop reason (never `stop: -` / `complete`);
 *   2. exit-0 `--prove <o> --help` is never `prove_result_unparsed`; a piped `--prove` is a `relay` call the sandbox
 *      bash ran (its exit is the filter's, no pipefail), so it is never read as a verdict; historical host-piped rows
 *      keep their actual settlement code (jq field paths, surviving JSON members) and an exit-0 settling `--prove`
 *      stays confirmed;
 *   3. verdict rows carrying only the host settlement `mode` keep floor / agent_prove attribution (never `untagged`).
 * Real temp SQLite fixtures; tool results are produced by the host's own dispatcher (`dispatchCodingSwarmToolCall`)
 * and help renderer (`kovoRunHelpOf`), never paraphrased; the CLI is spawned end to end.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { kovoRunHelpOf } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  type CodingSwarmToolHandlers,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  extractRunTrajectoryDigest,
  type TrajectoryOverview,
} from '../scripts/bench-trajectory-digest.mts'
import { classifyKovoRunCall, runOutcomeOf } from '../scripts/lib/bench-trajectory-classify.mts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'bench-trajectory-digest.mts',
)
const TMP_BASE = process.env.KOVO_TMP_DIR || join(homedir(), '.cache/kovo/tmp')
mkdirSync(TMP_BASE, { recursive: true })
const ROOT = mkdtempSync(join(TMP_BASE, 'btd-failed-'))
const SECRET = 'Bearer sk-live-canary-9f8e7d6c5b4a'
const RUN_ID = 'run-f'
const T0 = 1_800_000_000_000
const ORACLE = 'intra_tenant_rbac'
const verdictText = (o: Record<string, unknown>): string =>
  JSON.stringify({ oracle: ORACLE, ...o }, null, 2)

after(() => rmSync(ROOT, { recursive: true, force: true }))

/**
 * One `bash` call through the host's real dispatcher; `kovoRun` is the stubbed builtin seam and `shell` stands in for
 * the sandbox bash a relay call runs in (`sandbox` = what bash printed; a pipe's exit is the filter's).
 */
async function hostBash(
  command: string,
  kovoRun: { exitCode: number; text: string },
  sandbox: { exitCode: number; text: string } = { exitCode: 0, text: '' },
): Promise<string> {
  const h: CodingSwarmToolHandlers = {
    kovoRun: async () => kovoRun,
    kovoBoard: () => ({ exitCode: 0, text: '' }),
    shell: async (_command, _argv, _stdin, hostBuiltins) => {
      assert.equal(hostBuiltins, 'relayed', 'only relay calls reach the shell in this fixture')
      return sandbox
    },
    counter: () => {},
  }
  const call = {
    id: 'x',
    type: 'function' as const,
    function: { name: 'bash', arguments: JSON.stringify({ command }) },
  }
  const out = await dispatchCodingSwarmToolCall(call, h)
  return `exit=${out.exitCode}\n${out.text}` // the worker loop's tool-result framing
}

interface Call {
  command: string
  result: string
}

function writeTranscript(
  dataDir: string,
  turns: readonly { actor: string; atMs: number; calls: Call[] }[],
): void {
  const dir = join(dataDir, 'agent-sessions')
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'session-1.sqlite'))
  db.exec(
    'CREATE TABLE entries (id INTEGER PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
  )
  const ins = db.prepare('INSERT INTO entries (commit_seq, record) VALUES (?, ?)')
  turns.forEach((t, i) => {
    const timestamp = T0 + t.atMs
    const ids = t.calls.map((_, j) => `c${i}-${j}`)
    const model = [
      {
        role: 'assistant',
        timestamp,
        content: t.calls.map((c, j) => ({
          type: 'toolCall',
          id: ids[j],
          name: 'bash',
          arguments: { command: c.command },
        })),
      },
      ...t.calls.map((c, j) => ({
        role: 'toolResult',
        toolCallId: ids[j],
        toolName: 'bash',
        isError: false,
        content: [{ type: 'text', text: c.result }],
        timestamp,
      })),
    ]
    const data = { branchId: `${RUN_ID}:${t.actor}`, turn: i + 1 }
    ins.run(i + 1, JSON.stringify({ kind: 'v9.option7.turn', model, data }))
  })
  db.close()
}

function writeFailedRunDb(dataDir: string): string {
  mkdirSync(dataDir, { recursive: true })
  const path = join(dataDir, 'kovo.sqlite')
  const db = new DatabaseSync(path)
  db.exec(`
    CREATE TABLE runs (id TEXT PRIMARY KEY, status TEXT NOT NULL, spent_usd REAL NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, kind TEXT NOT NULL,
      message TEXT NOT NULL, detail TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE findings (id TEXT PRIMARY KEY, status TEXT NOT NULL, finding TEXT NOT NULL);
  `)
  // `runs.status` says `complete`: the run finalizer settled it, but the engine run itself failed.
  db.prepare('INSERT INTO runs VALUES (?, ?, ?, ?)').run(RUN_ID, 'complete', 0.42, T0)
  const ev = db.prepare(
    'INSERT INTO events (run_id, kind, message, detail, created_at) VALUES (?, ?, ?, ?, ?)',
  )
  const verdicts: Record<string, unknown>[] = [
    // Pre-tag rows: only the host settlement `mode` (single_hop = floor, two_round = agent_prove).
    { verified: false, outcome: 'rejected', mode: 'single_hop', oracleId: 'cross_tenant_read' },
    { verified: false, outcome: 'rejected', mode: 'single_hop', oracleId: 'cross_tenant_read' },
    { verified: true, outcome: 'confirmed', mode: 'two_round', oracleId: ORACLE },
    { verified: false, outcome: 'rejected', mode: 'two_round', oracleId: ORACLE },
    // Tagged row: the tag wins.
    {
      verified: false,
      outcome: 'rejected',
      mode: 'two_round',
      source: 'agent_prove',
      oracleId: ORACLE,
    },
    // Neither tag nor mode: genuinely untagged.
    { verified: false, outcome: 'rejected', oracleId: ORACLE },
  ]
  verdicts.forEach((d, i) =>
    ev.run(RUN_ID, 'v9.option7.verify_result', 'v', JSON.stringify(d), T0 + 20_000 + i),
  )
  ev.run(
    RUN_ID,
    'report.partial',
    'Partial report created.',
    JSON.stringify({ version: 1 }),
    T0 + 59_000,
  )
  ev.run(
    RUN_ID,
    'v9.option7.failed',
    `Kovo Swarm failed: ${SECRET}`,
    JSON.stringify({
      engineId: 'coding-swarm',
      errorName: 'SwarmRunFailedError',
      error: `coding-swarm: 1 failure(s): ${SECRET}`,
      settlement: { kind: 'engine_failure' },
      elapsedMs: 61_400,
      stopReason: 'root_failed',
    }),
    T0 + 61_000,
  )
  db.close()
  return path
}

async function fixture(): Promise<{ runsDir: string; dbPath: string }> {
  const runsDir = join(ROOT, 'runs')
  const dataDir = join(runsDir, 'acme', 'data')
  const verdict = (o: Record<string, unknown>): string =>
    JSON.stringify({ oracle: ORACLE, ...o }, null, 2)
  const rejected = verdict({
    confirmed: false,
    reasonCode: 'victim_anchor_unverified',
    trace: [SECRET],
  })
  const help = kovoRunHelpOf(['--prove', ORACLE, '--help'])
  assert.ok(help && help.exitCode === 0, 'the host renders --prove <oracle> --help at exit 0')
  const helpCmd = `kovo-run --prove ${ORACLE} --help`
  writeTranscript(dataDir, [
    {
      actor: 'coordinator',
      atMs: 1_000,
      calls: [{ command: helpCmd, result: `exit=0\n${help.text}` }],
    },
    {
      actor: 'w1',
      atMs: 2_000,
      calls: [
        // `| jq .` over a settled rejection: the sandbox bash prints the verdict and exits with jq's 0.
        {
          command: `kovo-run --prove ${ORACLE} --from r1 | jq .`,
          result: await hostBash(
            `kovo-run --prove ${ORACLE} --from r1 | jq .`,
            { exitCode: 1, text: rejected },
            { exitCode: 0, text: rejected },
          ),
        },
      ],
    },
    {
      actor: 'w1',
      atMs: 3_000,
      calls: [
        // `| jq .reasonCode`: the verdict object was filtered away; exit 0 is jq's, never a confirmation.
        {
          command: `kovo-run --prove ${ORACLE} --from r1 | jq .reasonCode`,
          result: await hostBash(
            `kovo-run --prove ${ORACLE} --from r1 | jq .reasonCode`,
            { exitCode: 1, text: rejected },
            { exitCode: 0, text: '"victim_anchor_unverified"\n' },
          ),
        },
      ],
    },
    {
      actor: 'w1',
      atMs: 4_000,
      calls: [
        {
          command: `kovo-run --prove ${ORACLE} --from r1 --dry-run`,
          result: await hostBash(`kovo-run --prove ${ORACLE} --from r1 --dry-run`, {
            exitCode: 2,
            text: 'kovo-run: pass either --from r<N> or a script, not both',
          }),
        },
      ],
    },
    {
      actor: 'w1',
      atMs: 5_000,
      calls: [
        {
          command: `kovo-run --prove ${ORACLE} --from r2`,
          result: await hostBash(`kovo-run --prove ${ORACLE} --from r2`, {
            exitCode: 0,
            text: verdict({ confirmed: true }),
          }),
        },
      ],
    },
  ])
  return { runsDir, dbPath: writeFailedRunDb(dataDir) }
}

describe('bench-trajectory-digest failed / partial runs', () => {
  const fx = fixture()

  it('reports a v9.option7.failed run as failed with its concrete stop reason, report kind and settlement', async () => {
    const d = await extractRunTrajectoryDigest((await fx).dbPath, { runsRoot: (await fx).runsDir })
    assert.equal(d.status, 'complete', 'runs.status stays the raw column')
    assert.equal(d.outcome, 'failed')
    assert.equal(d.stopReason, 'root_failed')
    assert.deepEqual(d.failure, { errorName: 'SwarmRunFailedError', settlement: 'engine_failure' })
    assert.equal(d.report, 'partial')
    assert.equal(d.hostSummary, 'present', 'a failed terminal event is a host summary')
    assert.equal(d.durationSec, 61)
    const last = d.milestones.at(-1)
    assert.equal(last?.kind, 'failed')
    assert.equal(last?.code, 'root_failed')
  })

  it('never reads a relay (piped) prove or exit-0 --prove --help as a verdict', async () => {
    const d = await extractRunTrajectoryDigest((await fx).dbPath, { runsRoot: (await fx).runsDir })
    const t = d.trajectory
    assert.ok(t)
    assert.equal(t.kovoRunCalls, 5, 'the two piped proves ran in the sandbox bash (relay calls)')
    assert.equal(t.proveCalls, 4, 'relayed proves count; registry --help is not a prove attempt')
    assert.equal(t.proveConfirmed, 1, "jq's exit 0 after a relay prove is never a confirmation")
    assert.equal(t.kovoRunErrors, 0)
    const proves = d.milestones.filter(m => m.kind === 'prove')
    assert.deepEqual(
      proves.map(m => [m.code, m.exit, m.confirmed, m.oracle]),
      [
        ['prove_refused', 2, false, ORACLE],
        [null, 0, true, ORACLE],
      ],
    )
  })

  it('keeps the actual settlement code of a piped / filtered --prove result', () => {
    const argv = ['--prove', ORACLE, '--from', 'r1']
    const note = '\n[pipefail] kovo-run exited 1; its full output is in last-run.out'
    const classify = (pipe: readonly string[] | null, body: string, exit = 1) => {
      const v = classifyKovoRunCall(argv, pipe, { exit, body })
      assert.ok(v.kind === 'prove')
      return [v.reasonCode, v.confirmed, v.oracle, v.settles]
    }
    const code = 'victim_anchor_unverified'
    const rejected = verdictText({
      confirmed: false,
      failedStage: 'oracle',
      reasonCode: code,
      hint: 'h',
    })
    // jq field-path lists map each output line back onto its member (`-r` prints strings raw).
    assert.deepEqual(classify(['jq', '-r', '.reasonCode'], `${code}${note}`), [
      code,
      false,
      null,
      true,
    ])
    assert.deepEqual(
      classify(
        ['jq', '-c', '.confirmed, .oracle, .reasonCode'],
        `false\n"${ORACLE}"\n"${code}"${note}`,
      ),
      [code, false, ORACLE, true],
    )
    // Surviving pretty-JSON members (`head`, `rg`) or a compact line cut short keep the code too.
    const head = rejected.split('\n').slice(0, 5).join('\n')
    assert.deepEqual(classify(['head', '-5'], `${head}${note}`), [code, false, ORACLE, true])
    const cut = JSON.stringify(JSON.parse(rejected)).slice(0, -10)
    assert.deepEqual(classify(null, cut), [code, false, ORACLE, true])
    // An escaped key inside a string value is never read as a member.
    const nested = `{"hint": "see \\"reasonCode\\": \\"spoofed\\"" ...`
    assert.deepEqual(classify(['head', '-1'], `${nested}${note}`), [
      'prove_result_filtered',
      false,
      null,
      true,
    ])
    // A program that is not a plain field-path list, or a line-count mismatch, is never guessed.
    assert.deepEqual(classify(['jq', '-r', '.hint | length'], `1${note}`), [
      'prove_result_filtered',
      false,
      null,
      true,
    ])
    assert.deepEqual(classify(['jq', '.reasonCode, .oracle'], `"${code}"${note}`), [
      'prove_result_filtered',
      false,
      null,
      true,
    ])
    // Exit 0 on a settling --prove is the kernel's confirmation, even when the filter erased the verdict.
    assert.deepEqual(classify(['jq', '-r', '.reasonCode'], 'null', 0), [null, true, null, true])
    assert.deepEqual(classify(['jq', '.receiptId'], '"r-1"', 0), [null, true, null, true])
    // ... but never for a dry run, a usage refusal or a filtered `confirmed: false`.
    const dry = classifyKovoRunCall([...argv, '--dry-run'], ['jq', '.ready'], {
      exit: 0,
      body: 'true',
    })
    assert.ok(dry.kind === 'prove' && !dry.confirmed && !dry.settles)
    const usage = classifyKovoRunCall(argv, ['head', '-2'], {
      exit: 0,
      body: '{\n  "usageError": "x",',
    })
    assert.ok(usage.kind === 'prove' && !usage.confirmed && !usage.settles)
    assert.deepEqual(classify(['jq', '.confirmed'], 'false', 0), [
      'prove_result_filtered',
      false,
      null,
      true,
    ])
  })

  it('attributes mode-only verdict rows to floor / agent_prove; only tag-and-mode-less rows are untagged', async () => {
    const d = await extractRunTrajectoryDigest((await fx).dbPath, { runsRoot: (await fx).runsDir })
    assert.deepEqual(d.hostSettlements?.bySource, {
      floor: { total: 2, confirmed: 0, rejected: 2 },
      agent_prove: { total: 3, confirmed: 1, rejected: 2 },
      explore_auto_matrix: { total: 0, confirmed: 0, rejected: 0 },
      untagged: { total: 1, confirmed: 0, rejected: 1 },
    })
  })

  it('terminal outcome: latest terminal event wins; stop reason falls back to settlement then error class', () => {
    const ev = (id: number, detail: Record<string, unknown>) => ({ id, at: null, detail })
    const failed = ev(5, {
      errorName: 'SwarmRunFailedError',
      settlement: { kind: 'provider_outage_no_progress' },
    })
    assert.equal(runOutcomeOf(null, failed).kind, 'failed')
    const o = runOutcomeOf(ev(3, { stopReason: 'finished' }), failed)
    assert.ok(o.kind === 'failed')
    assert.equal(o.stopReason, 'provider_outage_no_progress')
    const bare = runOutcomeOf(null, ev(5, { errorName: 'Error' }))
    assert.ok(bare.kind === 'failed')
    assert.equal(bare.stopReason, 'Error')
    const later = runOutcomeOf(ev(9, { terminationReason: 'budget' }), failed)
    assert.ok(later.kind === 'completed')
    assert.equal(later.stopReason, 'budget')
    assert.equal(runOutcomeOf(null, null).kind, 'missing')
  })

  it('CLI end to end: overview + timeline name the failure, secret-free', async () => {
    const { runsDir } = await fx
    const outDir = join(ROOT, 'out')
    const md = spawnSync(process.execPath, [SCRIPT, '--runs-dir', runsDir, '--out-dir', outDir], {
      encoding: 'utf8',
      timeout: 4_000,
    })
    assert.equal(md.status, 0, md.stderr)
    assert.match(md.stdout, /\| acme \| acme \| target \| failed \(complete\) \| root_failed \|/)
    assert.match(
      md.stdout,
      /host settlements \(1 runs\): floor 2\/0c, agent_prove 3\/1c, explore_auto_matrix 0\/0c, untagged 1\/0c/,
    )
    const timeline = readFileSync(join(outDir, 'acme-timeline.md'), 'utf8')
    assert.match(timeline, /outcome=failed status=complete stop=root_failed .*report=partial/)
    assert.match(timeline, /error=SwarmRunFailedError settlement=engine_failure/)
    assert.match(timeline, /host failed root_failed/)
    assert.match(
      timeline,
      /- kovo-run=5 \(errors 0\) prove=4 /,
      'relayed proves are counted end to end',
    )
    assert.doesNotMatch(timeline, /prove_result_unparsed/)
    const overview = JSON.parse(
      readFileSync(join(outDir, 'overview.json'), 'utf8'),
    ) as TrajectoryOverview
    assert.equal(overview.hostSummaryMissing, 0)
    assert.equal(overview.runs[0]?.outcome, 'failed')
    assert.deepEqual(overview.sdkFriction.failedRuns, {
      total: 1,
      byReason: [{ reason: 'root_failed', count: 1, sampleTurns: ['acme'] }],
    })
    assert.deepEqual(
      overview.sdkFriction.proveResult.byReason.map(c => [c.reason, c.count]),
      [['prove_refused', 1]],
    )
    assert.match(md.stdout, /- failedRuns \(1\): root_failed: 1 \[acme\]/)
    for (const text of [md.stdout, timeline, JSON.stringify(overview)])
      assert.ok(!text.includes(SECRET))
  })
})
