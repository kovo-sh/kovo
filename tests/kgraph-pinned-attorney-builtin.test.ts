/**
 * Rung-1 (<5s, no Docker, no real LLM): the post-loop reviewer's one host builtin, `kovo-graph` over the pinned commit.
 *
 * The real `bindPinnedRepoReviewer` (store, git intake, turn driver, code-graph build, shell pool) runs against a
 * loopback `/v1/responses` server. Its container is a real host `bash` whose mounts are played by path substitution
 * (`helpers/host-bash-session.ts`).
 */
import { NOTHING_OMITTED } from '../src/server/verify/policy-corroboration/omitted-exchange-tools.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { prepareCalls, serverResponseSink, writeSseReply } from '../scripts/lib/synth-llm/wire.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  brandPhase1AbortSignal,
  brandPhase2AbortSignal,
} from '../src/server/core/lifecycle/phase-signals.ts'
import { createPinnedCodeGraph } from '../src/server/orchestration/judged-attorney-shell.ts'
import { bindPinnedRepoReviewer } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import type { WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import {
  pinRepoIntake,
  type PinnedRepo,
} from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { hostBashSession } from './helpers/host-bash-session.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { synthProfile } from './helpers/synth-turn-driver.ts'
import { withEnv } from './helpers/with-env.ts'
import { stubWorkerBackend } from './helpers/worker-backend-stub.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const PINNED: Readonly<Record<string, string>> = {
  'src/repo.ts': 'export function loadRecord(id: string) {\n  return { id }\n}\n',
  'src/service.ts':
    "import { loadRecord } from './repo.ts'\nexport function readRecord(id: string) {\n  return loadRecord(id)\n}\n",
  'src/routes.ts':
    "import { readRecord } from './service.ts'\nexport function showRecord(req: { id: string }) {\n  return readRecord(req.id)\n}\n",
}
/** Written to the live checkout and the live run's scratch after the pin: none of it may reach the reviewer. */
const LEAK = 'unpinnedLeak'
const LIVE_SOURCE = `export function ${LEAK}() {\n  return 1\n}\n`

interface Fixture {
  readonly dir: string
  readonly liveRepo: string
  readonly liveScratch: string
  readonly repo: PinnedRepo
}

async function fixture(t: TestContext): Promise<Fixture> {
  const dir = storeScratchDir('kovo-kgraph-pin-')
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const liveRepo = join(dir, 'live-repo')
  const write = (root: string, path: string, text: string): void => {
    mkdirSync(dirname(join(root, path)), { recursive: true })
    writeFileSync(join(root, path), text)
  }
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', liveRepo, '-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa', ...args],
      { stdio: 'ignore' },
    )
  for (const [path, text] of Object.entries(PINNED)) write(liveRepo, path, text)
  git('init', '-q')
  git('add', '.')
  git('commit', '-qm', 'fixture')
  const pin = await pinRepoIntake(liveRepo, join(dir, 'pins'), livePhase2Signal())
  assert.ok(pin.kind === 'pinned', JSON.stringify(pin))
  // The checkout moves on after intake: one later commit, one uncommitted file, one edit of a pinned file.
  write(liveRepo, 'src/committed-later.ts', LIVE_SOURCE)
  git('add', '.')
  git('commit', '-qm', 'later')
  write(liveRepo, 'src/uncommitted.ts', LIVE_SOURCE)
  write(liveRepo, 'src/repo.ts', LIVE_SOURCE)
  // The live run's own plane: wire index, board facts, and lead / oracle labels.
  const liveScratch = join(dir, 'scratch', 'run-live')
  for (const file of ['wire-index.jsonl', 'shared-facts.jsonl', 'confirmed-findings.jsonl'])
    write(liveScratch, join('shared', file), `{"oracle":"${LEAK}","lead":"${LEAK}"}\n`)
  return { dir, liveRepo, liveScratch, repo: pin.repo }
}

interface WireBody {
  readonly input: readonly { readonly type?: string; readonly output?: unknown }[]
  readonly tools: readonly { readonly name?: string; readonly description?: string }[]
}

/** Run each command as one reviewer turn, then submit; `outputs` are the tool results the model was sent, in order. */
async function reviewCommands(t: TestContext, f: Fixture, commands: readonly string[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const bodies: WireBody[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      const seq = bodies.push(JSON.parse(Buffer.concat(chunks).toString('utf8')) as WireBody) - 1
      const command = commands[seq]
      const call =
        command === undefined
          ? { name: 'submit_verdict', arguments: {} }
          : { name: 'bash', arguments: { command } }
      const wire = {
        responseId: `resp_${seq}`,
        model: 'kovo-synth',
        text: '',
        calls: prepareCalls([call], seq),
        usage: { input: 10, output: 5, cached: 0 },
      }
      void writeSseReply(serverResponseSink(res), wire, undefined, { sleep: async () => undefined })
    })
  })
  const storage = openPrimedStore(join(f.dir, 'store'))
  t.after(() => storage.close())
  const { runId } = await setupApprovedRun(storage, { budgetUsd: 10 })
  const { signal } = new AbortController()
  const mounts: WorkerSessionOptions[] = []
  const modes: number[] = []
  const bound = bindPinnedRepoReviewer({
    timeline: UNRECORDED_REVIEW,
    session: {
      run: storage.run(runId),
      assignment: { id: 'w-kgraph' } as never,
      secrets: [],
      turnSource: 'llm',
      graph: {
        storage,
        signal: brandPhase1AbortSignal(signal),
        backend: stubWorkerBackend({
          openSession: async (_id, _signal, options) => {
            assert.ok(options?.sharedDir && options.reposDir)
            assert.equal(
              options.scratchDir,
              undefined,
              'a reviewer container has no writable scratch mount',
            )
            mounts.push(options)
            modes.push(statSync(join(options.sharedDir, 'code-graph.sqlite')).mode & 0o777)
            return hostBashSession(t, options).session
          },
        }),
        profiles: [synthProfile({ baseUrlFor: () => `${origin}/v1` } as never, 's', 'synth', 100)],
        runtime: liveHostRuntime,
      },
    },
    config: { kind: 'run_pool' },
    repo: f.repo,
    leadCount: 1,
    signal: brandPhase2AbortSignal(signal),
    deadlineMs: Date.now() + 600_000,
    expireWallIfDue: () => undefined,
    maxWallMs: 600_000,
    reviewerId: 'tier2-attorney',
    sandboxCloseFailedEvent: 'policy.tier2_judged.sandbox_close_failed',
  })
  assert.ok(bound.kind === 'bound', JSON.stringify(bound))
  try {
    const end = await bound.review<'verdict' | 'unfinished'>(
      {
        leadId: 'lead-1',
        system: 'Review the source.',
        caseFile: 'One case.',
        priorBodies: [],
        ...NOTHING_OMITTED,
        verdictTool: {
          name: 'submit_verdict',
          description: 'Submit.',
          parameters: { type: 'object', properties: {} },
        },
      },
      {
        submit: () => ({ kind: 'accepted', end: 'verdict' }),
        turnEnded: () => undefined,
        exchangeRead: () => undefined,
        unfinished: () => 'unfinished',
      },
      signal,
    )
    assert.equal(end, 'verdict')
  } finally {
    await bound.close()
  }
  const outputs = bodies
    .at(-1)!
    .input.filter(m => m.type === 'function_call_output')
    .map(m => (typeof m.output === 'string' ? m.output : JSON.stringify(m.output)))
  assert.equal(outputs.length, commands.length)
  const events = storage.client
    .prepare('SELECT kind FROM events WHERE run_id = ?')
    .all(runId)
    .map(r => String(r.kind))
  return { outputs, bodies, mounts, modes, events }
}

test('the reviewer resolves a multi-file caller / callee chain on the pinned commit', async t => {
  const f = await fixture(t)
  const run = await reviewCommands(t, f, [
    'kovo-graph callers loadRecord --depth all',
    'kovo-graph callees showRecord --depth all',
    "cd /repos && grep -rn 'return loadRecord' src | kovo-graph symbols -",
    'kovo-graph overview',
  ])
  const [callers, callees, piped, overview] = run.outputs
  assert.match(callers!, /src\/service\.ts:\d+/)
  assert.match(callers!, /src\/routes\.ts:\d+/)
  assert.match(callees!, /readRecord/)
  assert.match(callees!, /loadRecord/)
  assert.match(piped!, /src\/service\.ts:\d+.*readRecord/, 'a pipe reaches the same builtin')
  assert.match(overview!, /3 files/)
  const bash = run.bodies[0]!.tools.find(tool => tool.name === 'bash')
  assert.match(bash!.description!, /kovo-graph overview\|symbols\|callers/)
  assert.deepEqual(run.modes, [0o444], 'the published graph is read-only')
  assert.ok(run.events.includes('post_loop_review.code_graph'), run.events.join(' '))
  assert.ok(run.mounts.length > 0)
  for (const m of run.mounts) {
    assert.ok(!existsSync(m.reposDir!), 'the exported tree is removed at close')
    assert.ok(!existsSync(m.sharedDir!), 'the plane is removed at close')
  }
})

test('blindness: later commits, the working tree, live scratch and board files never reach the reviewer', async t => {
  const f = await fixture(t)
  const run = await reviewCommands(t, f, [
    `kovo-graph symbols ${LEAK}`,
    'kovo-graph sql "SELECT path FROM files ORDER BY path"',
    `kovo-graph --db ${join(f.liveScratch, 'shared', 'code-graph.sqlite')} overview`,
    `kovo-graph build ${f.liveRepo}`,
    'kovo-board list; echo "exit=$?"',
    'kovo-run --prove bola <<\'EOF\'\nkovo.probe(() => {})\nEOF\necho "exit=$?"',
    // The plane holds the relay's socket, which no `grep` can read: BSD's says so unless told to skip it.
    `grep -rlaF -D skip ${LEAK} /repos /kovo-shared; echo "exit=$?"`,
    'ls /kovo-shared',
    'ls -d /kovo-scratch',
  ])
  const [symbols, files, db, build, board, prove, sweep, plane, scratch] = run.outputs
  assert.match(symbols!, new RegExp(`no symbols matching ${LEAK}`))
  assert.deepEqual(
    files!.split('\n').filter(line => line.includes('src/')),
    Object.keys(PINNED).sort(),
    'the graph holds exactly the pinned files',
  )
  assert.match(db!, /--db is not served/)
  assert.match(build!, /build is host-run/)
  assert.match(board!, /kovo-board: not served in this review[^]*exit=2/)
  assert.match(prove!, /kovo-run: not served in this review[^]*exit=2/)
  assert.equal(sweep!.trim(), 'exit=1', 'no mounted file holds a live byte')
  for (const live of ['wire-index', 'shared-facts', 'confirmed-findings', 'source-routes'])
    assert.ok(!plane!.includes(live), `${live} is not on the reviewer plane`)
  assert.match(plane!, /code-graph\.sqlite/)
  assert.match(scratch!, /No such file or directory/)
  assert.ok(run.mounts.length > 0)
  for (const m of run.mounts)
    for (const dir of [m.reposDir!, m.sharedDir!])
      for (const live of [f.liveRepo, f.liveScratch])
        assert.ok(!dir.startsWith(live), `${dir} is outside ${live}`)
})

test('closing mid-build aborts and joins the graph build, so nothing writes to a removed plane', async t => {
  const f = await fixture(t)
  const plane = join(f.dir, 'plane')
  mkdirSync(plane)
  const counts: Record<string, number> = {}
  const graph = createPinnedCodeGraph(f.liveRepo, liveHostRuntime, (name, delta = 1) => {
    counts[name] = (counts[name] ?? 0) + delta
  })
  const seeding = graph.seed(plane, new AbortController().signal)
  await graph.drain()
  await seeding
  assert.deepEqual(counts, { 'surface.code_graph.build_aborted': 1 })
  assert.ok(!existsSync(join(plane, 'code-graph.md')), 'nothing was published')
})
