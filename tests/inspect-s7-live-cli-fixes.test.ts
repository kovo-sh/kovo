/**
 * INSPECT-CLI-FIXES S7: three live `kovo inspect` usability fixes, proven through the real `scripts/cli.ts` process.
 *
 *   1. Nested auto-scratch: every `<data-dir>/scratch/<runId>/ws-*\/scratch` root is discovered without `--scratch`,
 *      and `r1` of two workspaces joins per root (`scratchRoot`) without colliding; an explicit `--scratch <missing>`
 *      still fails closed (usage exit 8).
 *   2. Run discovery: `kovo inspect runs` and `GET /api/inspect/runs` list runs newest first; `summary` / `timeline` /
 *      `why` default `<runId>` to a single-run data dir (or `--latest`) and fail listing every run id when ambiguous.
 *   3. Launch + filters: `npm run inspect -- --help` works with the same Node hardening flags as `scan`; `timeline`
 *      (`--kind`, `--after`, `--limit`) and `why` (`--oracle`, `--op`, `--limit`) return exactly the filtered rows, and
 *      `why` filters before any snapshot is decoded or counterfactually evaluated.
 *
 * Every run leaves the run DB SHA-256-identical with no `-wal` / `-shm` sidecar.
 */
import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { newRun } from '../src/domain.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { Store } from '../src/server/store.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORIGIN = 'https://app-a.inspect-s7.example'
const PKG = JSON.parse(readFileSync(join(REPO_ROOT, 'package.json'), 'utf8')) as {
  scripts: Record<string, string>
}
const nodeFlagsOf = (script: string): string[] =>
  script.split(' ').filter(arg => arg.startsWith('--'))
/** `scripts/cli.ts`'s hardening flags, read from the `scan` script (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = nodeFlagsOf(PKG.scripts.scan!)

type TestHost = { after(fn: () => void | Promise<void>): void }

interface DataDir {
  readonly dir: string
  readonly dataDir: string
  /** Run ids, oldest first. */
  readonly runIds: readonly string[]
  readonly workerId: string
  readonly sessionId: string
}

/** A data dir with `runCount` runs (created_at 1000, 2000, ...); the newest run carries the events / KIS rows. */
function dataDirWith(t: TestHost, runCount: number): DataDir {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-s7-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  const store = new Store(dataDir)
  const runIds: string[] = []
  let workerId = ''
  let sessionId = ''
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'inspect-s7',
      seeds: [ORIGIN],
      environment: 'public',
    })
    for (let i = 0; i < runCount; i++) {
      const run = store.run(
        store.createRun(
          newRun.parse({
            requestId: randomUUID(),
            projectId: project.id,
            goal: `goal-${i}`,
            capabilityTier: 2,
          }),
        ).id,
      )
      runIds.push(run.id)
      if (i === runCount - 1) {
        const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'inspect', 'test')
        workerId = worker.id
        sessionId = worker.sessionId
        for (const kind of [
          'probe.alpha',
          'probe.beta',
          'probe.alpha',
          'probe.beta',
          'probe.alpha',
        ])
          store.event(run.id, kind, `${kind} event`, { kind })
      }
    }
  } finally {
    store.close()
  }
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  runIds.forEach((id, i) =>
    db.prepare('UPDATE runs SET created_at = ? WHERE id = ?').run((i + 1) * 1000, id),
  )
  const newest = runIds.at(-1)!
  // Undecodable snapshot rows: any row the SQL filter does not exclude is counted as `invalidSnapshots`, so the counts
  // prove which rows reached decode + counterfactual evaluation.
  const kis = [
    ['flow_canary', 'GET /api/notes/{id}'],
    ['flow_canary', 'POST /api/notes'],
    ['tenancy_canary', 'GET /api/notes/{id}'],
    ['flow_canary', 'GET /api/notes/{id}/share'],
  ] as const
  kis.forEach(([oracle, opId], i) =>
    db
      .prepare(`INSERT INTO kernel_input_snapshots (id, run_id, attempt_index, oracle, op_id, outcome, reason_code,
        snapshot_json, created_at) VALUES (?, ?, ?, ?, ?, 'rejected', 'probe_reject', 'not json', ?)`)
      .run(`kis-${i}`, newest, i, oracle, opId, String(i)),
  )
  for (const id of ['ex-a', 'ex-b']) {
    db.prepare(`INSERT INTO broker_exchanges (id, run_id, assignment_id, scope_revision, origin, final_origin,
      redirect_origins, method, path_and_query, persona_handle, status, media_type, req_headers, resp_headers,
      body_preview, body_artifact_id, body_sha256, duration_ms, created_at) VALUES (?, ?, ?, 0, ?, ?, '[]', 'GET',
      '/api/notes/n1', 'alice', 200, 'application/json', '{}', '{}', '{}', NULL, ?, 7, 0)`).run(
      id,
      newest,
      workerId,
      ORIGIN,
      ORIGIN,
      id,
    )
  }
  db.close()
  return { dir, dataDir, runIds, workerId, sessionId }
}

/** `<dataDir>/scratch/<runId>/ws-{a,b}/scratch`, each with its own `r1` written by the real explore producer. */
function writeWorkspaces(d: DataDir): { wsA: string; wsB: string } {
  const runDir = join(d.dataDir, 'scratch', d.runIds.at(-1)!)
  const ws = (name: string, toolCallId: string, exchangeId: string): string => {
    const root = join(runDir, name, 'scratch')
    const scratch = new WorkerScratch(root, undefined)
    scratch.stageExploreScript(
      'r1',
      'a()',
      () => {},
      { kind: 'tool_call', toolCallId },
      d.sessionId,
    )
    writeFileSync(join(scratch.exploreDir, 'r1-e1.meta.json'), JSON.stringify({ exchangeId }))
    return root
  }
  const wsA = ws('ws-a', 'call-a', 'ex-a')
  const wsB = ws('ws-b', 'call-b', 'ex-b')
  // The run-shared plane is a sibling of every `ws-*` with no sidecar dirs: never a scratch root.
  mkdirSync(join(runDir, 'shared', 'kovo-sdk'), { recursive: true })
  return { wsA, wsB }
}

const runDbDigest = (d: DataDir): string =>
  createHash('sha256')
    .update(readFileSync(join(d.dataDir, 'kovo.sqlite')))
    .digest('hex')
const assertNoSidecars = (d: DataDir): void =>
  assert.deepEqual(
    ['-wal', '-shm'].filter(s => existsSync(join(d.dataDir, `kovo.sqlite${s}`))),
    [],
  )

interface CliResult {
  readonly code: number | null
  readonly stdout: string
  readonly stderr: string
}

/**
 * Query spawns opt out of failing on the 50 ms linear-regexp startup probe (`cli-process-hardening.ts`), which is
 * wall-clock and flakes under a loaded test runner; they still launch with every hardening flag. `npm run inspect`
 * runs strict.
 */
const QUERY_ENV = { KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST: '1' } as const

function spawnCollect(
  t: TestHost,
  cmd: string,
  args: readonly string[],
  d: DataDir,
  extraEnv: Readonly<Record<string, string>> = {},
) {
  return new Promise<CliResult>((resolveRun, rejectRun) => {
    const { child } = spawnDisposable(t, cmd, [...args], {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_DATA_DIR: d.dataDir, NODE_ENV: 'test', ...extraEnv },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', chunk => (stdout += chunk))
    child.stderr?.on('data', chunk => (stderr += chunk))
    child.once('error', rejectRun)
    child.once('close', code => resolveRun({ code, stdout, stderr }))
  })
}

const cli = (t: TestHost, d: DataDir, args: readonly string[]): Promise<CliResult> =>
  spawnCollect(
    t,
    process.execPath,
    [...CLI_NODE_FLAGS, 'scripts/cli.ts', 'inspect', ...args, '--data-dir', d.dataDir],
    d,
    QUERY_ENV,
  )

/** Run spawns one at a time (parallel spawns starve each other's startup probes). */
async function inSequence<const T extends readonly (() => Promise<CliResult>)[]>(
  runs: T,
): Promise<{ [K in keyof T]: CliResult }> {
  const results: CliResult[] = []
  for (const run of runs) results.push(await run())
  return results as { [K in keyof T]: CliResult }
}

function resultOf(r: CliResult): any {
  assert.equal(r.code, 0, r.stderr)
  return JSON.parse(r.stdout).result
}

/** Real `kovo inspect serve --port 0`; resolves its URL from the startup line, stops it with SIGTERM. */
async function serve(
  t: TestHost,
  d: DataDir,
): Promise<{ url: string; stop: () => Promise<number | null> }> {
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [...CLI_NODE_FLAGS, 'scripts/cli.ts', 'inspect', 'serve', '--data-dir', d.dataDir],
    {
      cwd: REPO_ROOT,
      env: { ...process.env, KOVO_DATA_DIR: d.dataDir, NODE_ENV: 'test', ...QUERY_ENV },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  const exited = new Promise<number | null>(r => child.once('close', code => r(code)))
  let stderr = ''
  child.stderr?.on('data', chunk => (stderr += chunk))
  const url = await new Promise<string>((resolveUrl, rejectUrl) => {
    let out = ''
    child.stdout?.on('data', chunk => {
      out += chunk
      const at = out.indexOf('listening on ')
      if (at !== -1 && out.indexOf(' ', at + 13) !== -1)
        resolveUrl(out.slice(at + 13, out.indexOf(' ', at + 13)))
    })
    void exited.then(code => rejectUrl(new Error(`serve exited ${code}: ${stderr}`)))
  })
  return {
    url,
    stop: () => {
      child.kill('SIGTERM')
      return exited
    },
  }
}

test('multi-workspace auto-scratch: ws-a + ws-b r1 join per root without --scratch; --scratch <missing> fails closed', async t => {
  const d = dataDirWith(t, 1)
  const { wsA, wsB } = writeWorkspaces(d)
  const runId = d.runIds[0]!
  const digest = runDbDigest(d)
  const [exA, exB, missing] = await inSequence([
    () => cli(t, d, ['exchange', runId, 'ex-a', '--json']),
    () => cli(t, d, ['exchange', runId, 'ex-b', '--json']),
    () => cli(t, d, ['exchange', runId, 'ex-a', '--scratch', join(d.dir, 'no-such-scratch')]),
  ])
  const a = resultOf(exA)
  assert.equal(a.record.kind, 'found')
  assert.deepEqual(a.rounds, [
    { kind: 'linked', scratchRoot: wsA, round: 1, toolCallId: 'call-a', exchangeIds: ['ex-a'] },
  ])
  assert.deepEqual(resultOf(exB).rounds, [
    { kind: 'linked', scratchRoot: wsB, round: 1, toolCallId: 'call-b', exchangeIds: ['ex-b'] },
  ])
  assert.equal(missing.code, 8)
  assert.match(missing.stderr, /--scratch .*no-such-scratch: not a directory/)

  const server = await serve(t, d)
  const caps = await (await fetch(`${server.url}/api/inspect/capabilities`)).json()
  assert.deepEqual(caps.scratch, { kind: 'scratch', roots: [wsA, wsB] }, 'shared/ is never a root')
  assert.equal(await server.stop(), 0)
  assert.equal(runDbDigest(d), digest)
  assertNoSidecars(d)
})

test('run discovery: runs newest first (CLI + HTTP); <runId> defaults on one run or --latest, fails listing ids', async t => {
  const multi = dataDirWith(t, 3)
  const single = dataDirWith(t, 1)
  const [oldest, middle, newest] = multi.runIds
  const digest = runDbDigest(multi)
  const [runsJson, runsText, ambiguous, latest, latestWhy, alone, latestWithId] = await inSequence([
    () => cli(t, multi, ['runs', '--json']),
    () => cli(t, multi, ['runs']),
    () => cli(t, multi, ['summary']),
    () => cli(t, multi, ['summary', '--latest', '--json']),
    () => cli(t, multi, ['why', '--latest', '--json']),
    () => cli(t, single, ['timeline', '--kind', 'probe.beta', '--json']),
    () => cli(t, multi, ['summary', oldest!, '--latest']),
  ])
  const listed = resultOf(runsJson)
  assert.deepEqual(
    listed.map((r: { runId: string; createdAt: number; goal: string }) => [
      r.runId,
      r.createdAt,
      r.goal,
    ]),
    [
      [newest, 3000, 'goal-2'],
      [middle, 2000, 'goal-1'],
      [oldest, 1000, 'goal-0'],
    ],
  )
  assert.equal(runsText.code, 0, runsText.stderr)
  assert.ok(runsText.stdout.indexOf(newest!) < runsText.stdout.indexOf(oldest!))

  assert.equal(ambiguous.code, 8)
  assert.ok(
    ambiguous.stderr.includes(
      `has 3 runs; pass one or --latest. Available run ids (newest first): ${newest}, ${middle}, ${oldest}`,
    ),
    ambiguous.stderr,
  )
  assert.equal(resultOf(latest).value.runId, newest)
  assert.equal(resultOf(latestWhy).runId, newest)
  const timeline = resultOf(alone)
  assert.deepEqual(
    timeline.map((e: { kind: string }) => e.kind),
    ['probe.beta', 'probe.beta'],
    'single-run data dir needs no <runId>',
  )
  assert.equal(latestWithId.code, 8)
  assert.match(
    latestWithId.stderr,
    /--latest applies only to summary\|timeline\|why without <runId>/,
  )

  const server = await serve(t, multi)
  const res = await fetch(`${server.url}/api/inspect/runs`)
  assert.equal(res.status, 200)
  const body = await res.json()
  assert.deepEqual(body.result, listed, 'HTTP and CLI list the same runs')
  assert.equal((await fetch(`${server.url}/api/inspect/runs?limit=1`)).status, 400)
  assert.equal(await server.stop(), 0)
  assert.equal(runDbDigest(multi), digest)
  assertNoSidecars(multi)
})

test('launch + filters: npm run inspect works; timeline / why return exactly the filtered rows, why filters pre-decode', async t => {
  assert.deepEqual(nodeFlagsOf(PKG.scripts.inspect!), CLI_NODE_FLAGS)
  assert.equal(CLI_NODE_FLAGS.length, 3)
  assert.ok(PKG.scripts.inspect!.endsWith(' scripts/cli.ts inspect'))

  const d = dataDirWith(t, 1)
  const runId = d.runIds[0]!
  const digest = runDbDigest(d)
  const [help, full, alpha, page, firstTwo, whyAll, whyOracle, whyOp, whyLimit, refused, badLimit] =
    await inSequence([
      () => spawnCollect(t, 'npm', ['run', '--silent', 'inspect', '--', '--help'], d),
      () => cli(t, d, ['timeline', runId, '--json']),
      () => cli(t, d, ['timeline', runId, '--kind', 'probe.alpha', '--json']),
      () =>
        cli(t, d, [
          'timeline',
          runId,
          '--kind',
          'probe.alpha',
          '--limit',
          '1',
          '--after',
          '0',
          '--json',
        ]),
      () => cli(t, d, ['timeline', runId, '--limit', '2', '--json']),
      () => cli(t, d, ['why', runId, '--json']),
      () => cli(t, d, ['why', runId, '--oracle', 'flow_canary', '--json']),
      () => cli(t, d, ['why', runId, '--oracle', 'flow_canary', '--op', 'notes/{id}', '--json']),
      () =>
        cli(t, d, [
          'why',
          runId,
          '--oracle',
          'flow_canary',
          '--op',
          'notes/{id}',
          '--limit',
          '1',
          '--json',
        ]),
      () => cli(t, d, ['summary', runId, '--kind', 'probe.alpha']),
      () => cli(t, d, ['timeline', runId, '--limit', '0']),
    ])
  assert.equal(help.code, 0, help.stderr)
  assert.match(help.stdout, /kovo inspect runs/)
  assert.match(
    help.stdout,
    /kovo inspect timeline \[<runId> \| --latest\] \[--kind <name>\] \[--after <id>\] \[--limit <n>\]/,
  )
  assert.match(
    help.stdout,
    /kovo inspect why \[<runId> \| --latest\] \[--oracle <name>\] \[--op <substr>\] \[--limit <n>\]/,
  )

  type Ev = { id: number; kind: string }
  const all: Ev[] = resultOf(full)
  const alphas = all.filter(e => e.kind === 'probe.alpha')
  assert.equal(alphas.length, 3)
  assert.deepEqual(resultOf(alpha), alphas)
  const afterFirst: Ev[] = resultOf(
    await cli(t, d, [
      'timeline',
      runId,
      '--kind',
      'probe.alpha',
      '--after',
      String(alphas[0]!.id),
      '--limit',
      '1',
      '--json',
    ]),
  )
  assert.deepEqual(afterFirst, [alphas[1]], '--after is exclusive, --limit keeps the first n')
  assert.deepEqual(resultOf(page), [alphas[0]])
  assert.deepEqual(resultOf(firstTwo), all.slice(0, 2))

  // Undecodable rows count as invalid only when the SQL filter let them through to decode.
  const counts = (r: CliResult) => {
    const w = resultOf(r)
    assert.equal(w.analysis.totalRejected, 0)
    return [w.matchedRows, w.snapshots + w.invalidSnapshots, w.filter]
  }
  assert.deepEqual(counts(whyAll), [4, 4, { oracle: null, opSubstring: null, limit: null }])
  assert.deepEqual(counts(whyOracle), [
    3,
    3,
    { oracle: 'flow_canary', opSubstring: null, limit: null },
  ])
  assert.deepEqual(counts(whyOp), [
    2,
    2,
    { oracle: 'flow_canary', opSubstring: 'notes/{id}', limit: null },
  ])
  assert.deepEqual(counts(whyLimit), [
    2,
    1,
    { oracle: 'flow_canary', opSubstring: 'notes/{id}', limit: 1 },
  ])

  assert.equal(refused.code, 8)
  assert.match(
    refused.stderr,
    /kovo inspect summary does not take --kind \(takes no filter flags\)/,
  )
  assert.equal(badLimit.code, 8)
  assert.match(badLimit.stderr, /limit must be an integer >= 1, got "0"/)

  const server = await serve(t, d)
  const http = await fetch(
    `${server.url}/api/inspect/runs/${runId}/timeline?kind=probe.alpha&limit=2`,
  )
  assert.deepEqual((await http.json()).result, alphas.slice(0, 2))
  const bad = await fetch(`${server.url}/api/inspect/runs/${runId}/timeline?oracle=x`)
  assert.equal(bad.status, 400)
  assert.match(
    (await bad.json()).reason,
    /unexpected query parameter "oracle" \(accepted: kind, after, limit\)/,
  )
  assert.equal(await server.stop(), 0)
  assert.equal(runDbDigest(d), digest)
  assertNoSidecars(d)
})
