/**
 * C3 W2 cutover (Rung 1, hermetic). A scripted Root and two children run through the production engine over the real
 * seam workspace binding and `WorkerShellPool`; only the LLM, the target and the Docker boundary (a "container" is the
 * worker image's own `shell_exec` runner on the host) are simulated.
 *   - the run's vault values are scrubbed from every shared fact, a value rotated mid-run included;
 *   - spawned workers that only read source open no container of their own;
 *   - the agent ceiling is `MemAvailable - labStandbyReserve`;
 *   - a `lead=#N` spawn opens on the lead's verbatim source lines (edge E5), a plain spawn does not.
 */
import { repoPath } from './helpers/branded-seams.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { SWARM_AGENT_HOST_MEMORY_BOUNDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  leadPacketReader,
  renderAnchorPacket,
} from '../src/server/engine/coding-swarm/anchor-packet-attach.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  bindSeamWorkspace,
  disposeSeamWorkspace,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { LeadPacketRead } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  labStandbyReserveBytes,
  seamHostFactsOf,
} from '../src/server/engine/coding-swarm/swarm-host-facts.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { createWorkerShellPool } from '../src/server/engine/worker-shell-pool.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import type { WorkerSessionOptions } from '../src/server/runtime/sandbox/worker-backend.ts'
import { LAB_PRIMARY_DEFAULT_MEMORY_BYTES } from '../src/server/run-safety-budgets.ts'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://app-a.test'
const VIEW = 'app/views/preview.py'
const AGENT = SWARM_AGENT_HOST_MEMORY_BOUNDS.bytesPerAgent
const BOOT_SECRET = 'boot-session-4f1c9a77'
const ROTATED_SECRET = 'rotated-session-b83d20ee'
const viewLine = (n: number): string => `line_${n} = render(${n})`
const viewLines = (from: number, to: number): string[] =>
  Array.from({ length: to - from + 1 }, (_, i) => viewLine(from + i))

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'c3-w2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function checkout(dir: string): string {
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'app/views'), { recursive: true })
  writeFileSync(join(root, VIEW), `${viewLines(1, 60).join('\n')}\n`)
  return root
}

/** The production workspace binding of a white-box run over a real pool of `capacity` shared sessions. */
function workspaceOver(
  t: TestContext,
  dir: string,
  repo: string,
  bump: (name: string, delta?: number) => void,
) {
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-c3-w2',
    reposDir: repo,
    capacity: 2,
    onCloseFailed: error => assert.fail(String(error)),
    onSlowStart: () => undefined,
    backend: {
      async openSession(_id: string, _signal: AbortSignal, options: WorkerSessionOptions) {
        const scratchDir = options.scratchDir ?? mkdtempSync(join(dir, 'container-tmp-'))
        const run = createShellExecRunner({ scratchDir })
        return {
          close: async () => undefined,
          shellExec: (req: Parameters<typeof run>[0]) => run({ ...req, env: { KOVO_REPO: repo } }),
        }
      },
    },
  })
  const st = { seam: { v9RepoDir: repo, signal: null }, bump }
  const port = { kind: 'docker_pool', pool, runScratchDir: join(dir, 'scratch') } as const
  const binding = bindSeamWorkspace(st, port, () => {}, UNRECORDED_TURN0)
  assert.ok(binding.kind === 'docker_pool')
  t.after(async () => {
    await disposeSeamWorkspace(binding)
    await pool.close()
  })
  return { pool, sandbox: binding.sandbox }
}

/** `swarm-prompt-doctrine.ts` verbatim: the one scoring objective every role opens on. */
const SCORING_OBJECTIVE =
  'Scoring: only a host-confirmed kernel verdict of a `kovo.probe` script confirms a defect; others can seal ' +
  'an effect (`effect_policy_open`) for policy review: once sealed, never re-prove the same, higher or owner ' +
  'role; try untested non-AuthZ sinks, lower roles, anon. Use the ' +
  "handler's real HTTP verb (GET / POST / PATCH / DELETE)."

type Call = readonly [name: string, args: Readonly<Record<string, unknown>>]

/** The Root's turns: it spawns one worker (`w1`) on the lead it posted and a plain one (`w2`). */
const ROOT_SCRIPT: readonly Call[] = [
  ['bash', { command: `kovo-board fact --basis source_only alice signs in with ${BOOT_SECRET}` }],
  ['bash', { command: `kovo-board fact --basis source_only alice now holds ${ROTATED_SECRET}` }],
  [
    'bash',
    {
      command: `kovo-board lead --at ${VIEW}:44 --route 'GET /preview' --oracle template_eval renders input`,
    },
  ],
  ['spawn_worker', { duty: 'prover', area: 'app', brief: 'settle the lead', lead: 3 }],
  ['spawn_worker', { duty: 'auditor', area: 'app', brief: 'map the other handlers' }],
  ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
]

function runEngine(t: TestContext, availableAgents = 11) {
  const dir = tempDir(t)
  const repo = checkout(dir)
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1): void =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const { pool, sandbox } = workspaceOver(t, dir, repo, bump)
  const openings = new Map<string, string>()
  const transcript: string[] = []
  const systemPrompts = new Set<string>()
  const secrets: NamedSecret[] = [{ placeholder: '[alice:boot]', value: BOOT_SECRET }]
  const reply = (id: string, call: Call | null) => ({
    text: call === null ? 'read the handlers' : '',
    toolCalls:
      call === null
        ? []
        : [
            {
              id,
              type: 'function' as const,
              function: { name: call[0], arguments: JSON.stringify(call[1]) },
            },
          ],
    finishReason: call === null ? 'stop' : 'tool_calls',
    usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.001 },
    model: 'mock',
  })
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      systemPrompts.add(String(req.messages[0]?.content))
      const text = req.messages.map(m => m.content ?? '').join('\n')
      const worker = ['w1', 'w2'].find(w => text.includes(`[root brief for ${w} `))
      if (worker === undefined) {
        // The session is refreshed after the first turn: a scrubber frozen at boot would miss the new value.
        secrets.push({ placeholder: '[alice:rotated]', value: ROTATED_SECRET })
        transcript.push(...req.messages.flatMap(m => (m.role === 'tool' ? [m.content ?? ''] : [])))
        return reply(`${id}:${turn}`, ROOT_SCRIPT[Math.min(turn, ROOT_SCRIPT.length - 1)]!)
      }
      if (turn === 0) openings.set(worker, text)
      const sweep: Call = ['bash', { command: `grep -c render ${VIEW}` }]
      return reply(`${id}:${turn}`, turn === 0 ? sweep : null)
    },
  })
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c3-w2',
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    vaultSecrets: () => secrets,
    hostMemory: () => ({
      memAvailableBytes: availableAgents * AGENT,
      standbyReserveBytes: 4 * AGENT,
    }),
    workspaces: { kind: 'provisioned', ...sandbox, open: sandbox.openWorkspace },
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      listOracles: () => [],
      runProofScript: async () => assert.fail('no proof round expected'),
      runExploreScript: async () => assert.fail('no explore round expected'),
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: { rootDir: repo, readSlice: async () => assert.fail('no slice read expected') },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: bump,
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(50, 0),
      elapsedSec: () => 1,
    },
    runScratchDir: join(dir, 'scratch'),
  }
  const run = codingSwarmEngine.run(rt, {
    target: `${TARGET}/`,
    budgetUsd: 50,
    deadlineMs: undefined,
    signal: undefined,
  })
  return { run, counters, openings, transcript, systemPrompts, pool }
}

describe('the production engine over the W2 wiring', () => {
  it('scrubs vault values, sizes from headroom, opens no container for readers and attaches the lead packet', async t => {
    const r = runEngine(t)
    await r.run
    const swarm = (name: string): number => r.counters.get(`coding_swarm.${name}`) ?? 0

    // Vault secrets: bound at boot, read live.
    assert.ok(swarm('board.vault_scrubber_exact_values') > 0)
    const opened = [...r.openings.values()].join('\n')
    assert.match(opened, /alice signs in with \[alice:boot\]/)
    assert.match(opened, /alice now holds \[alice:rotated\]/)
    for (const value of [BOOT_SECRET, ROTATED_SECRET]) assert.ok(!opened.includes(value), value)

    // 11 slots of MemAvailable - 4 of standby reserve = 7 free beside the running Root: 7 children ($50 affords far more).
    assert.equal(swarm('root.max_children'), 7)

    // Both children swept the source over the shared pool.
    assert.equal(swarm('root.spawn'), 2)
    assert.equal(r.counters.get('workspace.shared_pool_exec'), 2)
    assert.equal(r.counters.get('workspace.container_opened'), undefined)
    assert.equal(r.pool.stats().dedicated, 0)

    // E5: only the worker spawned on the lead opens on its source lines.
    assert.equal(swarm('root.spawn.lead_followup'), 1)
    const rows = viewLines(32, 56).map((line, i) => `${32 + i}\t${line}`)
    const packet = [
      `[source ${VIEW}:44] /repos/${VIEW} lines 32-56, read by the host:`,
      ...rows,
      'settle the lead',
    ].join('\n')
    assert.ok(r.openings.get('w1')?.includes(packet), 'the worker opens on its source lines')
    assert.ok(!r.openings.get('w2')?.includes(`[source ${VIEW}`), 'a plain spawn carries no packet')
    assert.ok(r.transcript.some(text => /spawned w2 area='app'; active_children=/.test(text)))

    assert.equal(r.systemPrompts.size, 3, 'one Root prompt, one per duty')
    const scored = [...r.systemPrompts].filter(p => p.includes(SCORING_OBJECTIVE))
    assert.equal(
      scored.length,
      2,
      'the Root and the prover prove; the auditor is told nothing of it',
    )
  })

  it('a worker on the shared pool still spawns past the opening width of the container slots', async t => {
    const r = runEngine(t, 5) // 5 - 4 of standby reserve = 1 free slot, which no reader on the pool uses up
    await r.run
    assert.equal(r.counters.get('coding_swarm.root.max_children'), 1)
    assert.equal(r.counters.get('coding_swarm.root.spawn'), 2)
    assert.equal(r.counters.get('coding_swarm.root.spawn.refused_full'), undefined)
  })
})

describe('leadPacketReader', () => {
  it('withholds an oversize packet whole and an unreadable anchor, and counts both', () => {
    const at = { path: repoPath('dist/app.js'), line: 1 }
    const packet = { ...at, startLine: 1, endLine: 1, text: 'x'.repeat(500) }
    const sources = {
      leadPacket: (seq: number): LeadPacketRead =>
        seq === 1
          ? { kind: 'read', packet }
          : seq === 2
            ? { kind: 'unanchored' }
            : { kind: 'refused', reason: 'file not found' },
    }
    const counts: string[] = []
    const bytes = Buffer.byteLength(renderAnchorPacket(packet))
    const reader = (max: number) => leadPacketReader(sources, max, name => void counts.push(name))
    assert.equal(reader(bytes)(1), packet)
    assert.equal(reader(bytes)(2), null)
    assert.deepEqual(counts, [])
    assert.equal(reader(bytes - 1)(1), null)
    assert.equal(reader(bytes)(3), null)
    assert.deepEqual(counts, [
      'root.spawn.anchor_packet_withheld_oversize',
      'root.spawn.anchor_packet_unreadable',
    ])
  })
})

describe('seam host facts', () => {
  const unused = async (): Promise<never> => assert.fail('the port is never called')
  const bound = {
    kind: 'bound',
    port: { fork: unused, forkability: unused },
  } as const satisfies V9Option7ExecutionSeam['v9ForkUniverse']

  it('reserves the default standby only for a forkable local target', () => {
    const lab = 'http://127.0.0.1:8080'
    assert.equal(labStandbyReserveBytes(bound, lab), LAB_PRIMARY_DEFAULT_MEMORY_BYTES)
    assert.equal(labStandbyReserveBytes(bound, 'https://app-a.example'), 0)
    assert.equal(labStandbyReserveBytes({ kind: 'unavailable', reason: 'x' }, lab), 0)
    assert.equal(labStandbyReserveBytes(undefined, lab), 0)
  })

  it('reads the session keyring and the live persona records', () => {
    const persona: ResolvedPersona = {
      id: 'p1',
      handle: 'alice',
      roleLabel: 'member',
      originAllowlist: [],
      authKind: 'bearer',
      headerName: null,
      secret: BOOT_SECRET,
      canaryMarkers: [],
    }
    const keyring = [{ placeholder: '[custody]', value: 'custody-value-0099' }]
    const seam = {
      transcript: { directory: '/none', sessionId: 's', secrets: keyring },
      swarmRuntime: { personas: new Map([['alice', persona]]) },
      v9ForkUniverse: bound,
      v9LabCopy: { state: () => ({ kind: 'preparing', elapsedSec: 7 }) as const },
      hostPassiveIntrospect: { kind: 'unavailable' } as const,
    }
    const facts = seamHostFactsOf(seam, 'http://127.0.0.1:8080')
    const values = () => facts.vaultSecrets().map(s => s.value)
    assert.ok(values().includes('custody-value-0099'))
    assert.ok(values().includes(BOOT_SECRET))
    persona.secret = ROTATED_SECRET
    assert.ok(values().includes(ROTATED_SECRET))
    const memory = facts.hostMemory()
    assert.ok(memory.memAvailableBytes > 0)
    assert.equal(memory.standbyReserveBytes, LAB_PRIMARY_DEFAULT_MEMORY_BYTES)
    assert.deepEqual(facts.labCopy(), { kind: 'preparing', elapsedSec: 7 })
  })
})
