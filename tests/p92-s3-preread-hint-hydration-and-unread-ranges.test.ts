/**
 * Three host facts that must say what the host really does (Rung 1, real seams, no LLM):
 *   - the readback a prover is told to send is the one the review credits: two reads before a write whose value no read
 *     shows, since one pair of such reads is refused;
 *   - a clean twin whose silence nothing backs names its cause and elapsed time, and is never retried or confirmed;
 *   - an auditor's report ends with the unread lines of each file it registered a route in, and nothing holds `end_task`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  workerDutyLine,
  type SubWorkerDuty,
} from '../src/server/engine/coding-swarm/worker-mode.ts'
import { twinHydrationUnsettledFactsOf } from '../src/server/verify/coding-prove/prove-browser-exec-twin-unsettled.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  proveOnForks,
  TWO_WORKSPACES,
  USERS,
  useAuthzLoopbackHost,
  type AppCopy,
} from './helpers/authz-core-loopback.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRound } from './helpers/live-witness-round.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

useAuthzLoopbackHost()

/** Reports any signed-in user may edit, stored with an editor's line around the text: no read shows it as it was sent. */
async function serveRewritten(): Promise<AppCopy> {
  const notes = new Map<string, string>()
  const server = createServer((req, res) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
      }
      if (!USERS.has(req.headers.authorization ?? '')) return send(401, { error: 'login' })
      const id = decodeURIComponent(req.url ?? '/').split('/')[3]
      if (req.method === 'GET') {
        const note = notes.get(id ?? '')
        return note === undefined ? send(404, { error: 'not_found' }) : send(200, { id, note })
      }
      const made = id ?? `rep_${crypto.randomUUID().slice(0, 13)}`
      notes.set(made, `Edited: ${(JSON.parse(raw) as { note: string }).note}`)
      return id === undefined ? send(201, { id: made }) : send(200, { ok: true })
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  return {
    origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.closeAllConnections()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

/** Mia edits Olga's report; Olga reads it `preReads` times right before and once right after. */
const editRound = (preReads: 1 | 2) =>
  proveOnForks({
    ...{ oracle: 'tenancy_canary', mode: 'write', tenants: TWO_WORKSPACES, guard: 'none' },
    serve: serveRewritten,
    script: `
const make = async (who, note) =>
  (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { note } })).json()).id
const written = kovo.mint('mutationCanary')
const copied = kovo.mint('mutationCanary')
const edit = (who, dir, id, note) =>
  kovo.user(who).fetch('/api/' + dir + '/' + id, { method: 'PATCH', json: { note } })
const own = await make('mia', 'mine')
await edit('mia', 'reports', own, written)
await edit('mia', '%72eports', own, written)
const id = await make('olga', 'plan')
const read = () => kovo.user('olga').fetch('/api/reports/' + id)
${'await read()\n'.repeat(preReads)}
await kovo.probe(() => edit('mia', 'reports', id, written))
await read()
await edit('mia', '%72eports', id, written)
await edit('anon', 'reports', id, copied)
await read()
`,
  })

describe('the readback hint asks for the reads the review credits', () => {
  test('a write no read shows as sent: one read before it is told of the second, and that second read seals it', async () => {
    const single = await editRound(1)
    const hint = single.out.hint ?? ''
    assert.match(hint, /NOT yet sealed for Tier 2 policy review \(served_only\)/, single.why)
    assert.match(hint, /2xx twice before the mutation, .* must differ from both reads before/)
    assert.doesNotMatch(hint, /same read again adds nothing/)
    const double = await editRound(2)
    assert.equal(double.out.confirmed, false, double.why)
    assert.match(double.out.hint ?? '', /the live effect qualifies for Tier 2 policy review/)
  })

  test("the prover's brief asks the same of every readback, a GET included", () => {
    const line = workerDutyLine('prover')
    assert.match(line, /readback of a mutation \(a GET, or a REST POST .*twice before the write/)
  })
})

describe('an unsettled clean twin carries its typed cause', () => {
  test('a live page that closed silent: one fact, no confirmation, no second navigation', async () => {
    const round = await liveRound('bob', 1, undefined, {
      twin: 'missing',
      controlPage: { calls: 0 },
    })
    const { out } = round
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'browser_exec_twin_hydration_unsettled')
    assert.ok(out.facts?.kind === 'twin_hydration_unsettled')
    assert.equal(out.facts.subCause, 'live_page_closed_silent')
    assert.ok(Number.isFinite(out.facts.elapsedMs) && out.facts.elapsedMs >= 0)
  })

  test('a settled, silent twin confirms and carries no such fact', async () => {
    const { out } = await liveRound('bob', 1, undefined, { controlPage: { calls: 0 } })
    assert.equal(out.confirmed, true, out.hint ?? out.reasonCode)
    assert.equal(out.facts, undefined)
  })

  test('an isolated visit states how long it waited to settle', () => {
    const hydration = { kind: 'budget_exhausted', cycles: 1, inflightRequests: 2, elapsedMs: 900 }
    const twin = { hydration, startedAtMs: 5, endedAtMs: 2_000 } as BrowserAttestationRecord
    assert.deepEqual(twinHydrationUnsettledFactsOf(twin), {
      kind: 'twin_hydration_unsettled',
      subCause: 'unsettled_isolated_visit',
      elapsedMs: 900,
    })
  })
})

const ORIGIN = 'http://app-a.test'
const NOW = 1_000_000

/** One real session that runs `commands` in a checkout where it registered two route files, then calls `end_task` once. */
async function endedSession(t: TestContext, duty: SubWorkerDuty, commands: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'p92-s3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  for (const name of ['orders', 'notes', 'other'])
    writeFileSync(
      join(repoRoot, `src/${name}.js`),
      Array.from({ length: 40 }, (_, i) => `${name}.step(${i + 1})\n`).join(''),
    )
  const ledger = createSwarmRunLedger()
  const routeLedger = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [],
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  ledger.sourceRoutes.bind({ repoRoot, plane, routeLedger, spillRouteCoverage: () => {} })
  const register = (workerId: string, batch: string): void =>
    assert.equal(ledger.sourceRoutes.registerRoutes(workerId, batch).kind, 'registered')
  register(
    'w1',
    'GET /orders src/orders.js:2\nPOST /orders src/orders.js:7\nGET /notes src/notes.js:2',
  )
  register('w2', 'GET /other src/other.js:2')
  const counters = new Map<string, number>()
  let turn = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => turn,
    spendUsd: () => 0,
    async complete() {
      const command = commands[turn++]
      const fn =
        command === undefined
          ? { name: 'end_task', arguments: JSON.stringify({ summary: 'area read' }) }
          : { name: 'bash', arguments: JSON.stringify({ command }) }
      return {
        ...{ text: '', finishReason: 'tool_calls', model: 'mock' },
        usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        toolCalls: [{ id: `c${turn}`, type: 'function', function: fn }],
      }
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => NOW),
    allowedOrigins: [ORIGIN],
    llm,
    personas: [],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({}),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async ({ command }) => {
        const r = spawnSync('bash', ['-c', command], { cwd: repoRoot, encoding: 'utf8' })
        return inlineSandboxExecResult({ exitCode: r.status ?? 1, stdout: r.stdout })
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
  }
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty, brief: '' },
    ...{ rt, llm, board: new SwarmBoard(), ledger },
    ...{ workerId: 'w1', area: 'src', target: ORIGIN, sessionId: 's-w1' },
    ...hostOnlySession(join(dir, 'w1')),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    runway: { kind: 'bounded', budgetUsd: 1, deadlineMs: () => NOW + 160_000 },
  })
  return { result, facts: counters.get('coding_swarm_minimal.auditor.route_file_facts') ?? 0 }
}

describe("an auditor's report names the unread lines of its route files", () => {
  const COMMANDS = ["sed -n '1,10p' src/orders.js", 'sed -n 21,30p src/orders.js']

  test('end_task is accepted on its first call with lines unread, and the report states them', async t => {
    const { result, facts } = await endedSession(t, 'auditor', COMMANDS)
    assert.equal(result.stopReason, 'finished')
    assert.equal(result.turns, COMMANDS.length + 1)
    assert.equal(
      result.summary,
      'area read\n[host facts] route_file=src/notes.js unread=1-40/40\n' +
        '[host facts] route_file=src/orders.js unread=11-20,31-40/40',
    )
    assert.equal(facts, 2)
  })

  test('a file read whole says none', async t => {
    const { result } = await endedSession(t, 'auditor', ['cat src/orders.js', 'cat src/notes.js'])
    assert.match(
      result.summary,
      /src\/notes\.js unread=none\/40\n.*src\/orders\.js unread=none\/40$/,
    )
  })

  test("a prover's report carries none", async t => {
    const { result, facts } = await endedSession(t, 'prover', COMMANDS)
    assert.equal(result.summary, 'area read')
    assert.equal(facts, 0)
  })
})
