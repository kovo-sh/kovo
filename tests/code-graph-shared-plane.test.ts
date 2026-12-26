/**
 * The run-shared plane's code graph: `seedSharedPlane` stages `code-graph.sqlite` (0444, rollback journal) +
 * `code-graph.md` beside the topology docs (white-box only, fail-open on a build error), and the `kovo-graph` host
 * builtin serves read-only queries over it — as one plain call and as a relayed step of a compound command.
 */
import assert from 'node:assert/strict'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { REPO_TREE_DOC } from '../src/server/discovery/repo-topology.ts'
import {
  isCodingSwarmHostBuiltin,
  parseCodingSwarmCommand,
} from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  codeGraphOpeningLine,
  runKovoGraphBuiltin,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import type { RunSharedPlane } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import {
  CODE_GRAPH_DB_FILE,
  CODE_GRAPH_SUMMARY_FILE,
  renderSharedPlaneReadme,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  type CodingSwarmToolHandlers,
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { CODE_GRAPH_CORPUS, writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'

const dirs: string[] = []
const tmp = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

type Counters = Record<string, number>

/** Seed a plane from `repoRoot`: the seed itself resolves once the code-graph build settled (built or failed). */
async function seed(
  repoRoot: string | null,
  sharedDir: string,
  signal: AbortSignal = new AbortController().signal,
): Promise<{ counters: Counters; drain: () => Promise<void> }> {
  const counters: Counters = {}
  const surface = createSeamSurface({
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot,
    origins: ['http://127.0.0.1:9'],
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
  })
  await surface.seedSharedPlane(sharedDir, signal)
  return { counters, drain: () => surface.drainCodeGraph() }
}

const viewsGetLine = (): number =>
  CODE_GRAPH_CORPUS['app/views.py']!.split('\n').findIndex(l => l.includes('def get(')) + 1

const noBump = (): void => undefined

describe('code graph on the run-shared plane', () => {
  let repo = ''
  let shared = ''
  let plane: RunSharedPlane
  let counters: Counters = {}

  before(async () => {
    repo = writeCodeGraphCorpus()
    dirs.push(repo)
    shared = tmp('kovo-cg-plane-')
    plane = { hostDir: shared, mountedAt: '/kovo-shared' }
    counters = (await seed(repo, shared)).counters
  })
  after(() => {
    for (const d of dirs) rmSync(d, { recursive: true, force: true })
  })

  it('seedSharedPlane stages code-graph.sqlite (0444, journal_mode=delete) and code-graph.md', () => {
    assert.equal(counters['surface.code_graph.built'], 1)
    assert.equal(counters['surface.code_graph.files'], Object.keys(CODE_GRAPH_CORPUS).length)
    assert.equal(counters['surface.code_graph.build_failed'], undefined)
    const dbPath = join(shared, CODE_GRAPH_DB_FILE)
    assert.equal(statSync(dbPath).mode & 0o777, 0o444)
    const db = new DatabaseSync(dbPath, { readOnly: true })
    try {
      const row = db.prepare('PRAGMA journal_mode').get() as { journal_mode: string }
      assert.equal(row.journal_mode, 'delete')
    } finally {
      db.close()
    }
    const summary = readFileSync(join(shared, CODE_GRAPH_SUMMARY_FILE), 'utf8')
    assert.match(summary, /^# code graph · \d+ files/)
    assert.ok(!summary.includes(repo), 'the summary never names the host repo path')
    // The topology docs still ride the same seed.
    assert.ok(statSync(join(shared, REPO_TREE_DOC)).isFile())
  })

  it('fail-open: a build error is counted, the seed never throws and no summary appears', async () => {
    const broken = tmp('kovo-cg-broken-')
    // A non-empty directory where the database must land: the builder's final rename fails.
    mkdirSync(join(broken, CODE_GRAPH_DB_FILE))
    writeFileSync(join(broken, CODE_GRAPH_DB_FILE, 'occupied'), '')
    const c = (await seed(repo, broken)).counters
    assert.equal(c['surface.code_graph.build_failed'], 1)
    assert.equal(c['surface.code_graph.built'], undefined)
    assert.equal(c['surface.mounted'], 1, 'the topology docs were still seeded')
    const failedPlane = { hostDir: broken, mountedAt: '/kovo-shared' }
    assert.match(
      codeGraphOpeningLine(failedPlane),
      /^Code graph: unavailable for this whole run \(build failed: E\w+ \(rename\)\); use rg/,
    )
    const r = await runKovoGraphBuiltin(failedPlane, ['overview'], undefined, noBump)
    assert.equal(r.exitCode, 1)
    assert.match(
      r.text,
      /no code graph for this whole run \(build failed: E\w+ \(rename\)\); do not retry/,
    )
    assert.ok(!r.text.includes(broken), 'never a host path')
  })

  it('fail-open abort: an aborted seed resolves at once, counted; the teardown aborts and joins the build', async () => {
    const aborted = tmp('kovo-cg-aborted-')
    const ac = new AbortController()
    ac.abort(new Error('run stopped'))
    const { counters: c, drain } = await seed(repo, aborted, ac.signal)
    assert.equal(c['surface.code_graph.stage_wait_aborted'], 1)
    assert.equal(c['surface.code_graph.built'], undefined, 'the seed did not wait for the build')
    assert.equal(c['surface.mounted'], 1, 'the topology docs were still seeded')
    await drain()
    assert.equal(c['surface.code_graph.build_aborted'], 1, 'drainCodeGraph ended the live build')
    assert.equal(c['surface.code_graph.build_failed'], undefined, 'an abort is not a failure')
    assert.ok(!existsSync(join(aborted, CODE_GRAPH_SUMMARY_FILE)), 'nothing was published')
  })

  it('fail-open abort mid-build: aborting the signal releases the wait before the build settles', async () => {
    const mid = tmp('kovo-cg-mid-')
    const ac = new AbortController()
    const counters: Counters = {}
    const surface = createSeamSurface({
      timeline: UNRECORDED_TURN0,
      runtime: liveHostRuntime,
      repoRoot: repo,
      origins: ['http://127.0.0.1:9'],
      externalReport: null,
      runtimeSpecRows: [],
      listTemplates: () => [],
      rolePairs: () => [],
      bump: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    const seeding = surface.seedSharedPlane(mid, ac.signal)
    ac.abort(new Error('sandbox disposed'))
    await seeding
    assert.equal(counters['surface.code_graph.stage_wait_aborted'], 1)
    assert.equal(counters['surface.code_graph.built'], undefined)
    await surface.drainCodeGraph()
    assert.equal(counters['surface.code_graph.build_aborted'], 1)
  })

  it('a black-box run stages no graph', async () => {
    const bb = tmp('kovo-cg-bb-')
    const c = (await seed(null, bb)).counters
    assert.equal(c['surface.code_graph.built'], undefined)
    assert.equal(c['surface.code_graph.build_failed'], undefined)
    assert.equal(codeGraphOpeningLine({ hostDir: bb, mountedAt: '/kovo-shared' }), '')
  })

  it('the standalone builtin answers read-only queries and refuses --db / build', async () => {
    const sym = await runKovoGraphBuiltin(plane, ['symbols', 'AdminView'], undefined, noBump)
    assert.equal(sym.exitCode, 0, sym.text)
    assert.match(sym.text, /^app\/views\.py:\d+: .*AdminView/m)
    const piped = await runKovoGraphBuiltin(
      plane,
      ['symbols', '-'],
      `app/views.py:${viewsGetLine() + 1}:        return self.render(request)\n`,
      noBump,
    )
    assert.equal(piped.exitCode, 0, piped.text)
    assert.match(piped.text, /AdminView\.get \(from app\/views\.py:\d+\)/)
    assert.equal((await runKovoGraphBuiltin(plane, ['--help'], undefined, noBump)).exitCode, 0)
    const db = await runKovoGraphBuiltin(
      plane,
      ['--db', '/etc/passwd', 'overview'],
      undefined,
      noBump,
    )
    assert.equal(db.exitCode, 2)
    assert.match(db.text, /--db is not served/)
    assert.equal(
      (await runKovoGraphBuiltin(plane, ['build', '/repos'], undefined, noBump)).exitCode,
      2,
    )
    assert.equal((await runKovoGraphBuiltin(plane, ['bogus'], undefined, noBump)).exitCode, 2)
    const write = await runKovoGraphBuiltin(plane, ['sql', 'DELETE FROM defs'], undefined, noBump)
    assert.equal(write.exitCode, 1)
    const attach = await runKovoGraphBuiltin(
      plane,
      ['sql', `ATTACH DATABASE '${join(shared, CODE_GRAPH_DB_FILE)}' AS other`],
      undefined,
      noBump,
    )
    assert.equal(attach.exitCode, 1)
    assert.match(attach.text, /not authorized/)
  })

  it('the opening line points at the summary and inlines it once the graph is ready', () => {
    const line = codeGraphOpeningLine(plane)
    assert.match(line, /^Code graph: kovo-graph overview/)
    const summary = readFileSync(join(shared, CODE_GRAPH_SUMMARY_FILE), 'utf8').trimEnd()
    assert.ok(line.endsWith(`/kovo-shared/code-graph.md\n${summary}`))
  })

  it('kovo-graph is a host builtin: a plain call dispatches directly, a pipe relays through the sandbox bash', async () => {
    assert.equal(isCodingSwarmHostBuiltin('kovo-graph'), true)
    const graphCalls: Array<{ argv: string[]; stdin: string | undefined }> = []
    const shells: Array<{ command: string; hostBuiltins: string }> = []
    const counters: string[] = []
    const h: CodingSwarmToolHandlers = {
      kovoRun: () => assert.fail('no kovo-run'),
      kovoBoard: () => assert.fail('no kovo-board'),
      kovoGraph: (argv, stdin) => {
        graphCalls.push({ argv, stdin })
        return runKovoGraphBuiltin(plane, argv, stdin, noBump)
      },
      shell: async (command, _argv, _stdin, hostBuiltins) => {
        shells.push({ command, hostBuiltins })
        return { exitCode: 0, text: '' }
      },
      counter: name => void counters.push(name),
    }
    const call = (command: string) =>
      dispatchCodingSwarmToolCall(
        {
          id: 'c1',
          type: 'function',
          function: { name: 'bash', arguments: JSON.stringify({ command }) },
        },
        h,
      )
    const direct = await call('kovo-graph callers formatUser 2>&1')
    assert.equal(direct.exitCode, 0, direct.text)
    assert.deepEqual(graphCalls[0]!.argv, ['callers', 'formatUser'])
    assert.ok(counters.includes('tool.kovo_graph'))

    const piped = 'rg -n "self.render" app/views.py | kovo-graph symbols -'
    const parsed = parseCodingSwarmCommand(piped, undefined, 'execute')
    assert.equal(parsed.kind, 'relay')
    assert.deepEqual(parsed.kind === 'relay' ? parsed.steps.map(s => s.builtin) : [], [
      'kovo-graph',
    ])
    await call(piped)
    assert.deepEqual(shells, [{ command: piped, hostBuiltins: 'relayed' }])
  })

  it('the bash schema and the plane README document kovo-graph and both plane files', () => {
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
    assert.match(bash, /kovo-graph overview\|symbols/)
    const readme = renderSharedPlaneReadme()
    for (const needle of [
      '/kovo-shared/code-graph.sqlite',
      '/kovo-shared/code-graph.md',
      'kovo-graph',
    ])
      assert.ok(readme.includes(needle), needle)
  })
})
