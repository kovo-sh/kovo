/**
 * Jailed, scrubbed run-file inspection (`src/server/app/rpc/run-fs-jail.ts`) + its RPC ownership gate and the
 * orphan-sweep retention of run-keyed scratch dirs (<5s, loopback filesystem only).
 *
 * - `..` traversal, absolute paths, in-root symlinks, symlinked run roots, and non-custody run ids fail closed;
 * - one run's root can never reach another run's files, and the RPC refuses a run from another project;
 * - persona secret needles + credential heuristics are scrubbed (also across a slice boundary and in file names);
 * - slices are bounded (registered ceiling), paginate to EOF without splitting UTF-8, and count served slices;
 * - a retained-but-inactive run's `scratch/<runId>` survives the orphan sweep; a purged run's is swept;
 * - producer -> consumer loopback: the real swarm workspace scratch (`createSeamSandbox`) and the engine's host-only
 *   worker scratch (`codingSwarmEngine`) write under the run root the viewer lists, and survive normal lane exit.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import {
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { spawnSync } from 'node:child_process'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { afterEach, beforeEach, describe, test } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { RUN_FS_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-run-fs.ts'
import { createActionContext } from '../src/server/app/action-context.ts'
import {
  listRunFiles,
  readRunFileSlice,
  resolveRunFsDir,
  RunFsError,
} from '../src/server/app/rpc/run-fs-jail.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import {
  prepareStickyScratchDir,
  resolveRunScratchRoot,
} from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { GcLivenessSnapshot } from '../src/server/storage/repos/evidence-pins.ts'
import { sweepOrphansWithSnapshot } from '../src/server/storage/storage-maintenance-orphans.ts'
import { withEnv } from './helpers/with-env.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { realRunStore } from './helpers/real-run-store.ts'

/** Bounded run horizon: a stalled engine loop aborts in seconds instead of hanging the file-level timeout. */
const RUN_DEADLINE_MS = 20_000
const RUN_A = 'run_alpha_0001'
const RUN_B = 'run_bravo_0002'
const NEEDLE = 'persona-canary-needle-7f3a9c'
const SECRETS = [{ value: NEEDLE, placeholder: '[REDACTED:persona]' }]
const SCRUB = { secrets: SECRETS, zdr: false }

/** The files two runs left in the data folder `dir`. */
function leaveRunFiles(dir: string): void {
  for (const run of [RUN_A, RUN_B])
    mkdirSync(join(dir, 'scratch', run, 'outputs'), { recursive: true })
  writeFileSync(join(dir, 'scratch', RUN_A, 'outputs', 'turn-1.txt'), `seen ${NEEDLE} here\nok\n`)
  writeFileSync(join(dir, 'scratch', RUN_B, 'private.txt'), 'run b only\n')
}

let [tempDir, dataDir] = ['', '']
beforeEach(() => {
  dataDir = tempDir = mkdtempSync(join(tmpdir(), 'kovo-run-fs-'))
  leaveRunFiles(dataDir)
})
afterEach(() => rmSync(tempDir, { recursive: true, force: true }))

const code = (fn: () => unknown): string => {
  try {
    fn()
  } catch (error) {
    assert.ok(error instanceof RunFsError, String(error))
    return error.code
  }
  return 'NO_ERROR'
}

describe('run-fs jail', () => {
  test('rejects ../ traversal, absolute paths and cross-run escapes', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    for (const bad of [
      '..',
      `../${RUN_B}/private.txt`,
      'outputs/../../x',
      `${dataDir}/scratch/${RUN_B}/private.txt`,
    ]) {
      assert.equal(
        code(() => readRunFileSlice(dir, bad, SCRUB)),
        'RUN_FS_PATH_REJECTED',
        bad,
      )
      assert.equal(
        code(() => listRunFiles(dir, bad, SCRUB)),
        'RUN_FS_PATH_REJECTED',
        bad,
      )
    }
    assert.equal(
      code(() => resolveRunFsDir(dataDir, 'scratch', '../' + RUN_B)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(dir, 'private.txt', SCRUB)),
      'RUN_FS_NOT_FOUND',
    )
  })

  test('rejects symlink escapes (in-root link and symlinked run root)', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    symlinkSync(
      join(dataDir, 'scratch', RUN_B, 'private.txt'),
      join(dataDir, 'scratch', RUN_A, 'leak.txt'),
    )
    symlinkSync(join(dataDir, 'scratch', RUN_B), join(dataDir, 'scratch', RUN_A, 'other'))
    assert.equal(
      code(() => readRunFileSlice(dir, 'leak.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(dir, 'other/private.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => listRunFiles(dir, 'other', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    const listed = listRunFiles(dir, '', SCRUB)
    assert.equal(listed.entries.find(e => e.name === 'leak.txt')?.kind, 'symlink')

    const linkedRun = 'run_linked_0003'
    symlinkSync(join(dataDir, 'scratch', RUN_B), join(dataDir, 'scratch', linkedRun))
    const linkedDir = resolveRunFsDir(dataDir, 'scratch', linkedRun)
    assert.equal(
      code(() => listRunFiles(linkedDir, '', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
    assert.equal(
      code(() => readRunFileSlice(linkedDir, 'private.txt', SCRUB)),
      'RUN_FS_PATH_REJECTED',
    )
  })

  test('scrubs persona needles + credential headers in text and file names', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    writeFileSync(
      join(dataDir, 'scratch', RUN_A, 'req.txt'),
      `Authorization: Bearer ${NEEDLE}-bearer-tail\n`,
    )
    writeFileSync(join(dataDir, 'scratch', RUN_A, `dump-${NEEDLE}.txt`), 'x')
    const slice = readRunFileSlice(dir, 'outputs/turn-1.txt', SCRUB)
    assert.ok(!slice.text.includes(NEEDLE))
    assert.ok(slice.text.includes('[REDACTED:persona]'))
    assert.ok(!readRunFileSlice(dir, 'req.txt', SCRUB).text.includes(NEEDLE))
    // A secret straddling a page boundary never leaks a fragment: every page is cut from the scrubbed view.
    const pages: string[] = []
    for (let offset: number | null = 0; offset !== null;) {
      const page = readRunFileSlice(dir, 'outputs/turn-1.txt', { ...SCRUB, offset, limitBytes: 7 })
      pages.push(page.text)
      offset = page.nextOffset
    }
    assert.ok(!pages.some(p => NEEDLE.slice(0, 7).includes(p) && p.length >= 6))
    assert.equal(pages.join(''), slice.text)
    const named = listRunFiles(dir, '', SCRUB).entries.filter(
      e => e.kind === 'file' && e.path === null,
    )
    assert.equal(named.length, 1)
    assert.ok(!named[0]!.name.includes(NEEDLE))
  })

  test('bounded slice pagination: clamped window, UTF-8 safe, EOF, binary + counters', () => {
    const dir = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    const body = 'é'.repeat(50_000) + 'tail'
    writeFileSync(join(dataDir, 'scratch', RUN_A, 'big.txt'), body)
    const before = readRunFileSlice(dir, 'outputs/turn-1.txt', SCRUB).counters[
      'rpc.run_fs.slices_served'
    ]
    const huge = readRunFileSlice(dir, 'big.txt', {
      ...SCRUB,
      limitBytes: 10 * RUN_FS_BUDGETS.maxSliceBytes,
    })
    assert.ok(huge.endOffset - huge.offset <= RUN_FS_BUDGETS.maxSliceBytes)
    let text = ''
    let pages = 0
    for (let offset: number | null = 0; offset !== null; pages += 1) {
      const page = readRunFileSlice(dir, 'big.txt', { ...SCRUB, offset, limitBytes: 33_333 })
      assert.ok(page.endOffset - page.offset <= 33_333)
      assert.ok(!page.text.includes('�'))
      text += page.text
      offset = page.nextOffset
    }
    assert.equal(text, body)
    assert.ok(pages >= 3)
    const odd = readRunFileSlice(dir, 'big.txt', { ...SCRUB, offset: 1, limitBytes: 1 })
    assert.equal(odd.text, 'é')
    writeFileSync(join(dataDir, 'scratch', RUN_A, 'blob.bin'), Buffer.from([1, 0, 2]))
    const bin = readRunFileSlice(dir, 'blob.bin', SCRUB)
    assert.equal(bin.binary, true)
    assert.equal(bin.text, '')
    assert.ok(bin.counters['rpc.run_fs.slices_served'] >= before + pages + 2)
    assert.equal(
      code(() => readRunFileSlice(dir, 'outputs', SCRUB)),
      'RUN_FS_NOT_A_FILE',
    )
    assert.equal(
      listRunFiles(resolveRunFsDir(dataDir, 'artifacts', RUN_A), '', SCRUB).rootExists,
      false,
    )
  })

  test('a FIFO swapped in for a listed file is rejected without blocking the event loop', () => {
    const fifo = join(dataDir, 'scratch', RUN_A, 'REPORT.md')
    assert.equal(spawnSync('mkfifo', [fifo]).status, 0)
    // Child process + hard timeout: a blocking open() with no writer must fail this test, never hang the runner.
    const jail = pathToFileURL(
      join(import.meta.dirname, '../src/server/app/rpc/run-fs-jail.ts'),
    ).href
    const probe = [
      `import { readRunFileSlice, resolveRunFsDir } from ${JSON.stringify(jail)}`,
      `const dir = resolveRunFsDir(${JSON.stringify(dataDir)}, 'scratch', ${JSON.stringify(RUN_A)})`,
      `const scrub = { secrets: [], zdr: false }`,
      `try { readRunFileSlice(dir, 'REPORT.md', scrub); console.log('NO_ERROR') }`,
      `catch (error) { console.log(error.code ?? String(error)) }`,
      `console.log(readRunFileSlice(dir, 'outputs/turn-1.txt', scrub).text.endsWith('ok\\n'))`,
    ].join('\n')
    const child = spawnSync(process.execPath, ['--input-type=module', '-e', probe], {
      encoding: 'utf8',
      timeout: 15_000,
    })
    assert.equal(child.signal, null, 'readRunFileSlice blocked on a FIFO (child killed by timeout)')
    assert.equal(child.status, 0, child.stderr)
    assert.deepEqual(child.stdout.trim().split('\n'), ['RUN_FS_NOT_A_FILE', 'true'])
  })
})

describe('run-fs RPC ownership', () => {
  test('serves the owning project and refuses another project or another run id', t => {
    /** A workspace in which both runs are those of `projectId`. */
    const ctx = (projectId: string) => {
      const onTeardown = (fn: () => void) => t.after(fn)
      const { store } = realRunStore(onTeardown, {
        runs: [RUN_A, RUN_B],
        project: { id: projectId },
      })
      leaveRunFiles(store.directory)
      return createActionContext({ store: () => store })
    }
    const req = {
      projectId: 'p1',
      runId: RUN_A,
      root: 'scratch' as const,
      path: 'outputs/turn-1.txt',
    }
    const slice = runsRpc.readRunFileSlice(ctx('p1'), req)
    assert.ok(slice.text.endsWith('ok\n'))
    assert.throws(() => runsRpc.readRunFileSlice(ctx('p2'), req), /RUN_FS_FORBIDDEN/)
    assert.throws(() => runsRpc.listRunFiles(ctx('p2'), { ...req, path: '' }), /RUN_FS_FORBIDDEN/)
    const cross = { ...req, path: `../${RUN_B}/private.txt` }
    assert.throws(() => runsRpc.readRunFileSlice(ctx('p1'), cross), /RUN_FS_PATH_REJECTED/)
  })
})

describe('orphan sweep retains run-keyed scratch while the run row is retained', () => {
  test('inactive retained run kept; purged run swept', () => {
    const stale = (Date.now() - 3 * 60 * 60_000) / 1000
    for (const file of [
      join(dataDir, 'scratch', RUN_A, 'outputs', 'turn-1.txt'),
      join(dataDir, 'scratch', RUN_B, 'private.txt'),
    ]) {
      utimesSync(file, stale, stale)
    }
    const snapshot: GcLivenessSnapshot = {
      activeRunIds: new Set(),
      protectedRunIds: new Set(),
      liveRunIds: new Set([RUN_A]),
      liveTenantSegments: new Set(),
      liveSessionIds: new Set(),
      activeSessionIds: new Set(),
      referencedArtifacts: new Set(),
      referencedBlobs: new Set(),
      pinnedEvidenceIds: new Set(),
      pinnedRunIds: new Set(),
      pins: { pinned: 0, released: 0, expired: 0 },
    }
    const host = {
      dataDir,
      scratchDirs: [],
      orphanGraceMs: 60 * 60_000,
      liveScratchDirs: new Set<string>(),
      safeUnlinkFile: () => ({ deleted: false, bytes: 0, skippedSymlink: false }),
    }
    sweepOrphansWithSnapshot(host, snapshot, Date.now())
    const dirA = resolveRunFsDir(dataDir, 'scratch', RUN_A)
    assert.ok(readRunFileSlice(dirA, 'outputs/turn-1.txt', SCRUB).text.endsWith('ok\n'))
    const dirB = resolveRunFsDir(dataDir, 'scratch', RUN_B)
    assert.equal(
      code(() => readRunFileSlice(dirB, 'private.txt', SCRUB)),
      'RUN_FS_NOT_FOUND',
    )
  })
})

describe('run scratch producer -> run-file viewer loopback', () => {
  const RUN_C = 'run_charlie_0003'
  const closesStore: (() => void)[] = []
  let ctx: ReturnType<typeof createActionContext>
  beforeEach(() => {
    const seed = { runs: [RUN_C], project: { id: 'p1' } }
    const { store } = realRunStore(fn => void closesStore.push(fn), seed)
    dataDir = store.directory
    ctx = createActionContext({ store: () => store })
  })
  afterEach(() => closesStore.splice(0).forEach(close => close()))
  const list = (path: string) =>
    runsRpc.listRunFiles(ctx, { projectId: 'p1', runId: RUN_C, root: 'scratch', path })
  const read = (path: string) =>
    runsRpc.readRunFileSlice(ctx, { projectId: 'p1', runId: RUN_C, root: 'scratch', path })

  test('a released sticky workspace leaves its spill under <dataDir>/scratch/<runId>', async () => {
    const runRoot = resolveRunScratchRoot(dataDir, RUN_C, {})!
    assert.equal(list('').rootExists, false)
    const counters: string[] = []
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: { acquire: () => Promise.reject(new Error('no container in this loopback')) },
      bump: name => void counters.push(name),
      seedSharedPlane: () => undefined,
      runScratchDir: runRoot,
    })
    const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
    writeFileSync(join(ws.scratchDir, 'outputs', 'turn-1.txt'), 'spill body\nend\n')
    // The run-shared plane is a sibling of every ws-* under the run root (never nested in a private scratch).
    assert.equal(ws.shared.hostDir, join(realpathSync(runRoot), 'shared'))
    assert.equal(ws.shared.mountedAt, '/kovo-shared')
    await ws.release()
    await sandbox.dispose()
    assert.ok(
      statSync(ws.shared.hostDir).isDirectory(),
      'a persistent run-shared plane survives dispose',
    )

    assert.equal(statSync(runRoot).mode & 0o777, 0o755)
    assert.ok(!counters.includes('workspace.run_scratch_unmountable'))
    const top = list('')
    assert.equal(top.rootExists, true)
    const wsDir = top.entries.find(e => e.kind === 'dir' && e.name.startsWith('ws-'))
    assert.ok(wsDir?.path, 'workspace dir listed under the run root')
    const outputs = list(`${wsDir.path}/scratch/outputs`)
    assert.deepEqual(
      outputs.entries.map(e => e.name),
      ['turn-1.txt'],
    )
    const slice = read(`${wsDir.path}/scratch/outputs/turn-1.txt`)
    assert.equal(slice.text, 'spill body\nend\n')
  })

  test('DooD: a run root outside the container scratch dir stays ephemeral; inside it persists', () => {
    const containerScratch = join(dataDir, 'dood-scratch')
    const env = {
      KOVO_HOST_SCRATCH_DIR: '/srv/kovo-scratch',
      KOVO_CONTAINER_SCRATCH_DIR: containerScratch,
    }
    const outside = prepareStickyScratchDir(env, resolveRunScratchRoot(dataDir, RUN_C, {})!)
    assert.equal(outside.persistent, false)
    assert.ok(outside.scratchDir.startsWith(containerScratch))
    outside.cleanup()
    const inside = prepareStickyScratchDir(env, join(containerScratch, RUN_C))
    assert.equal(inside.persistent, true)
    writeFileSync(join(inside.scratchDir, 'outputs', 'kept.txt'), 'kept\n')
    inside.cleanup()
    assert.equal(statSync(join(inside.scratchDir, 'outputs', 'kept.txt')).size, 5)
  })

  test('host-only worker scratch (no workspace) spills under the run root and is kept', async () => {
    const BIG = `HEAD-MARK\n${'x'.repeat(100_000)}\nTAIL-MARK`
    let calls = 0
    const resp = (text: string, command?: string): SwarmLlmResponse => ({
      text,
      toolCalls: command
        ? [
            {
              id: `c${calls}`,
              type: 'function',
              function: { name: 'bash', arguments: JSON.stringify({ command }) },
            },
          ]
        : [],
      finishReason: command ? 'tool_calls' : 'stop',
      usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
      model: 'mock',
    })
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => calls,
      spendUsd: () => 0,
      async complete(req) {
        calls += 1
        const replied = req.messages.some(m => m.role === 'tool')
        if (!replied) return resp('read', 'cat svc/big.txt')
        // The Universal Root Agent ends only via finish_scan (repeated past any one raw-fact reflection).
        const finish = { disposition: 'inconclusive', summary: 'done' }
        const call = { name: 'finish_scan', arguments: JSON.stringify(finish) }
        return {
          ...resp('done'),
          toolCalls: [{ id: `c${calls}`, type: 'function', function: call }],
          finishReason: 'tool_calls',
        }
      },
    }
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      runId: RUN_C,
      runScratchDir: resolveRunScratchRoot(dataDir, RUN_C, {}),
      allowedOrigins: ['http://app.test'],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: testKernelPort({
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: {
        rootDir: '/repo',
        readSlice: async (_p, s, e) =>
          BIG.split('\n')
            .slice(s - 1, e)
            .join('\n'),
        listFiles: async () => ['svc/big.txt'],
      },
      transcript: { recordTurn: () => undefined, flush: async () => undefined },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => undefined,
        spendUsd: () => 0,
        mainPartMoney: () => moneyLeft(1, 0),
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    // One operator-pinned slot: the Root alone spills, then ends via finish_scan.
    await withEnv({ KOVO_WORKER_CONCURRENCY: '1' }, () =>
      codingSwarmEngine.run(rt, {
        target: 'http://app.test',
        budgetUsd: 1,
        signal: AbortSignal.timeout(RUN_DEADLINE_MS),
        deadlineMs: undefined,
      }),
    )
    assert.ok(calls >= 2, 'the worker ran a spilling command')

    const top = list('')
    assert.equal(top.rootExists, true)
    const laneDir = top.entries.find(e => e.kind === 'dir')
    assert.ok(laneDir?.path, 'engine lane scratch kept under the run root')
    const workers = list(laneDir.path).entries.filter(e => e.kind === 'dir')
    assert.ok(workers.length >= 1)
    const outputs = list(`${workers[0]!.path}/outputs`).entries.filter(e => e.kind === 'file')
    assert.ok(outputs.length >= 1, 'spill file listed')
    const slice = read(outputs[0]!.path!)
    assert.ok(slice.text.startsWith('HEAD-MARK') && slice.totalBytes === BIG.length)
  })
})
