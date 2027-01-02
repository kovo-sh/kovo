/**
 * Tests-only machines in a merge gate (scripts/lib/tests-only-gate.mts), over the real gate engine, placement, lease
 * ledger, `remote-gate` and batch delivery with a scripted ssh (helpers/mac-gate-rig.ts). A file such a machine proved
 * runs nowhere else; every other file it was handed is decided by a pool node; nothing it does fails a gate.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { appendFileSync, existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { createBatchDispatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { gateLogHostRuns } from '../scripts/lib/gate-worker-health-evidence.mts'
import { harvestShardFlakeRows } from '../scripts/lib/flake-ledger-sink.mts'
import { failingTestFilesFromGateLog } from '../scripts/lib/merge-batch-main-red.mts'
import {
  openFiles,
  recordSecondRun,
  type SuiteCases,
  testsOnlyRules,
} from '../scripts/lib/tests-only-failures.mts'
import { RESULT_MARKER } from '../scripts/lib/tests-only-trust.mts'
import { gateWaits, holdMachine, NO_POLL, refusals } from './helpers/held-machine.ts'
import {
  BATCHES,
  type GateNodeScript,
  HEADS,
  MAC_HEAD,
  macGateRig,
  SECONDS,
} from './helpers/mac-gate-rig.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { MAC2, onMacs, rigFor as checkRig, TESTS } from './helpers/placed-check-rig.ts'
import {
  FILES,
  fanoutRig,
  LINUX,
  MAC,
  MAC_ENTRY,
  type NodeScript,
  PRIMARY,
  ranOn,
  type RigRun,
} from './helpers/tests-only-fanout-rig.ts'

type Rig = ReturnType<typeof macGateRig>
type Gate = Awaited<ReturnType<Rig['gate']>>
type Script = NodeScript | GateNodeScript

const [M0 = '', M1 = ''] = MAC_HEAD
/** Both pool nodes ask for their first batch once `when`, so the machine is sure to get its share. */
const pool = (when: GateNodeScript['pullAfter'], more: GateNodeScript = {}) => ({
  [PRIMARY]: { pullAfter: when, ...more },
  [LINUX]: { pullAfter: when, ...more },
})
/** A gate that turns red stops its other shard, and a run can be stopped only as a process. */
const STOPPED = { ownProcess: true } as const
/** The queue told both pool nodes END, and they run on until the machine is done. */
const ENDED = [`${PRIMARY}:queue`, `${LINUX}:queue`]
const LASTS = { outlastsMac: true } as const
const onPool = (runs: readonly RigRun[]) => [...ranOn(runs, PRIMARY), ...ranOn(runs, LINUX)]
const share = (g: Gate) => {
  const m = /^MAC_SHARES node=(\S+) handed=(\d+) proven=(\d+) open=(\d+)$/m.exec(g.log)
  assert.ok(m, g.log)
  return { node: m[1], handed: Number(m[2]), proven: Number(m[3]), open: Number(m[4]) }
}
const provenIn = (g: Gate): string[] => {
  const runs = [...g.log.matchAll(/^MAC_PROVEN node=\S+ files=(\S+)$/gm)]
  return runs.flatMap(([, files = '-']) => (files === '-' ? [] : files.split(',')))
}
const green = (g: Gate) => {
  assert.deepEqual([g.r.ok, g.r.unavailable], [true, false], `${g.log}\n${g.stderr}`)
  // Every selected file is proven there or passed on a pool node, exactly once.
  assert.deepEqual([...provenIn(g), ...onPool(g.runs)].sort(), FILES)
}
/** Nothing in the gate log reads as a run, a failure or a flake of the machine. */
const noTrace = (rig: Rig, g: Gate) => {
  const runs = gateLogHostRuns(g.log, g.r.host, 'a'.repeat(40))
  assert.ok(runs.length > 0 && runs.every(r => r.node !== MAC))
  assert.deepEqual(harvestShardFlakeRows(g.log), { rows: [], malformed: 0, noHost: 0 })
  const state = [String(rig.env.KOVO_STATE_DIR), String(rig.env.KOVO_GATE_STATE_DIR)]
  for (const dir of state) assert.ok(!existsSync(join(dir, 'flake-ledger.jsonl')))
}
/** The machine's health rows (its remote runs that passed or never gave a verdict; never a failed test file). */
const healthRows = (rig: Rig): string[] => {
  const path = join(String(rig.env.KOVO_GATE_STATE_DIR), 'gate-worker-health.jsonl')
  if (!existsSync(path)) return []
  return readFileSync(path, 'utf8')
    .split('\n')
    .filter(l => l.includes(MAC))
}

describe('a gate with a tests-only machine', { concurrency: 4 }, () => {
  test('it proves its batches, the longest it can take first: they run nowhere else and the gate passes', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate(pool('mac-started'))
    green(g)
    const mac = ranOn(g.runs, MAC)
    assert.deepEqual(mac.slice(0, 2), MAC_HEAD, 'the longest files that pay are its first')
    assert.deepEqual([...provenIn(g)].sort(), [...mac].sort())
    assert.deepEqual(share(g), { node: MAC, handed: mac.length, proven: mac.length, open: 0 })
    assert.equal(g.r.host, `sharded:${PRIMARY}+${LINUX}`, 'it is no shard of the gate')
    assert.match(g.log, / K=2 weights=rig-primary:1.00,rig-linux:1.00 /)
    assert.match(g.log, /\[sharded-gate\] PASS/)
    noTrace(rig, g)
    assert.deepEqual(rig.record(), [])
  })

  test('it fails a file while pool nodes still pull: the file goes back in the queue, passes, and is kept off', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate({ ...pool('mac-gone'), [MAC]: { fail: [M0] } })
    green(g)
    assert.equal(share(g).open, 1)
    assert.ok(onPool(g.runs).includes(M0))
    assert.doesNotMatch(g.log, /SHARD_GATE_OPEN_FILES/)
    assert.match(g.log, new RegExp(`^MAC_OPEN node=${MAC} red=${M0} skipped=- unrun=- log=`, 'm'))
    assert.deepEqual(failingTestFilesFromGateLog(g.log), [])
    noTrace(rig, g)
    assert.deepEqual(healthRows(rig), [])
    const rows = rig.record().map(r => [r.file, r.why, r.first.node, r.first.os, r.second.os])
    assert.deepEqual(rows, [[M0, 'failed', MAC, 'darwin', 'linux']])

    // Its content is the same in the next gate: the machine gets the other file of that batch only.
    const again = await rig.gate({ ...pool('mac-gone'), [MAC]: { fail: [M0] } })
    green(again)
    assert.equal(ranOn(again.runs, MAC)[0], M1)
    assert.ok(!ranOn(again.runs, MAC).includes(M0))
    assert.equal(share(again).open, 0)
  })

  test('every pool shard got END while it still held files: a new shard on a pool node runs the open one', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate({
      ...pool('mac-started', LASTS),
      [MAC]: { skip: [M0], holdEnd: ENDED },
    })
    green(g)
    assert.match(g.log, /SHARD_GATE_OPEN_FILES shard=3\/3@\S+ after=rig-mac files=1/)
    const last = g.runs.filter(r => r.kind === 'gate' && r.phase === 'start').at(-1)
    assert.deepEqual(last?.files, [M0], 'exactly the open file')
    assert.deepEqual(
      rig.record().map(r => [r.file, r.why]),
      [[M0, 'skipped']],
    )
    noTrace(rig, g)
  })

  test('the file fails on the pool node too: the gate is red with that output', async t => {
    const rig = macGateRig(t)
    const fail = { fail: [M0] }
    const red = { ...fail, ...STOPPED }
    for (const script of [
      { ...pool('mac-gone', red), [MAC]: fail },
      { ...pool('mac-started', { ...red, ...LASTS }), [MAC]: { ...fail, holdEnd: ENDED } },
    ] satisfies Record<string, Script>[]) {
      const g = await rig.gate(script)
      assert.deepEqual([g.r.ok, g.r.unavailable], [false, false], g.log)
      assert.deepEqual(failingTestFilesFromGateLog(g.log), [M0])
      assert.match(g.log, /AssertionError on rig-(primary|linux)/)
      assert.doesNotMatch(g.log, /boom on rig-mac/)
      assert.ok(gateLogHostRuns(g.log, '', 'a').every(r => r.node !== MAC))
    }
    assert.deepEqual(rig.record(), [], 'a failure on both is the branch’s')
  })

  test('it is lost in the middle: every file it was handed runs on the pool', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate({ ...pool('mac-gone'), [MAC]: { die: true } })
    green(g)
    const { handed, proven, open } = share(g)
    assert.ok(handed > MAC_HEAD.length, 'it had pulled a batch')
    assert.deepEqual([proven, open], [0, handed])
    assert.deepEqual(onPool(g.runs).sort(), FILES)
    assert.deepEqual(rig.record(), [], 'no result says nothing about a file')
    noTrace(rig, g)
  })

  test('it hangs: once no pool shard runs it is stopped, and a pool node runs every file it held', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate({
      ...pool('mac-started'),
      [MAC]: { holdEnd: ['nobody:gate'], ...STOPPED },
    })
    green(g)
    const { handed, proven, open } = share(g)
    assert.deepEqual([proven, open], [0, handed])
    assert.match(g.stderr, /TESTS_ONLY_STOPPED node=rig-mac reason=no_pool_shard_runs/)
    assert.equal(g.stderr.match(/TESTS_ONLY_STOPPED/g)?.length, 1)
    assert.match(
      g.log,
      new RegExp(`SHARD_GATE_OPEN_FILES shard=3/3@\\S+ after=rig-mac files=${handed}`),
    )
    assert.deepEqual(rig.record(), [], 'a stopped run says nothing about a file')
    noTrace(rig, g)
  })

  const row = (file: string, over: Partial<SuiteCases> = {}): SuiteCases => ({
    ...{ file, ok: true, tests: 2, pass: 2, skipped: 0, todo: 0, skippedNames: null, reason: '' },
    ...over,
  })
  const forged: Readonly<Record<string, NodeScript>> = {
    'two result lines': { prints: { stdout: `${RESULT_MARKER}{"ok":true}\n` } },
    'a file it was not handed': { rows: { [M1]: row(FILES[0]!) } },
    'one file twice, red and then green': {
      fail: [M0],
      rows: { [M0]: row(M0, { ok: false, pass: 1 }), [M1]: row(M0) },
    },
    'more passes than cases': { rows: { [M1]: row(M1, { pass: 3 }) } },
  }
  for (const [what, mac] of Object.entries(forged))
    test(`its receipt names ${what}: it proves nothing`, async t => {
      const rig = macGateRig(t)
      const g = await rig.gate({ ...pool('mac-gone'), [MAC]: mac })
      green(g)
      assert.equal(share(g).proven, 0, g.log)
    })

  test('no pool node can run the open file: no verdict, never green', async t => {
    const rig = macGateRig(t)
    const mac = { fail: [M0], holdEnd: ENDED }
    const g = await rig.gate({ ...pool('mac-started', { ...LASTS, loseOpen: 1 }), [MAC]: mac })
    assert.deepEqual([g.r.ok, g.r.unavailable], [false, true], g.log)
    assert.match(g.log, /INCONCLUSIVE/)
    // Both pool nodes are gone altogether when it is their turn: no verdict either, and no single machine runs it all.
    const gone = await rig.gate({ ...pool('mac-started', { ...LASTS, loseOpen: 255 }), [MAC]: mac })
    assert.deepEqual([gone.result?.ok, gone.result?.unavailable], [false, true], gone.log)
    assert.equal(gone.log.match(/SHARD_GATE_LOST shard=3\/3@/g)?.length, 2, gone.log)
    assert.deepEqual(rig.record(), [])
  })

  test('the only pool shard is the coordinator’s own worktree: it runs the open file after its shard', async t => {
    const rig = macGateRig(t, { probes: { [PRIMARY]: null, [LINUX]: null } })
    const mac = { fail: [M0], holdEnd: ['local:queue'] }
    const script = { local: { pullAfter: 'mac-started', ...LASTS }, [MAC]: mac } as const
    const g = await rig.gate(script, { local: rig.local })
    assert.deepEqual([g.r.ok, g.r.unavailable], [true, false], `${g.log}\n${g.stderr}`)
    assert.deepEqual([...provenIn(g), ...ranOn(g.runs, 'local')].sort(), FILES)
    assert.equal(ranOn(g.runs, 'local').at(-1), M0)
  })

  test('a pool shard fails while the machine runs: it is stopped, and the log shows the unfinished work', async t => {
    const rig = macGateRig(t)
    const holdEnd = ['nobody:gate']
    const fail = { headAfterMac: true, fail: HEADS[0]! }
    const g = await rig.gate({
      ...pool('mac-gone', STOPPED),
      [PRIMARY]: fail,
      [MAC]: { holdEnd, ...STOPPED },
    })
    assert.deepEqual([g.r.ok, g.r.unavailable], [false, false], g.log)
    assert.deepEqual(failingTestFilesFromGateLog(g.log), HEADS[0])
    assert.equal(share(g).proven, 0)
    const [, done, planned] = /batches=(\d+)\/(\d+)/.exec(g.log) ?? []
    assert.ok(Number(done) < Number(planned), 'no reader takes this gate for a full run')
  })
})

describe('who joins', { concurrency: 4 }, () => {
  const alone = (g: Gate) => {
    assert.deepEqual([g.r.ok, g.r.unavailable], [true, false], `${g.log}\n${g.stderr}`)
    assert.deepEqual(onPool(g.runs).sort(), FILES)
    assert.deepEqual(ranOn(g.runs, MAC), [])
    assert.doesNotMatch(g.log, /MAC_/)
  }

  test('a batch that touches the kernel: a kernel test goes there, and a pool node decides what fails or skips', async t => {
    const rig = macGateRig(t)
    const file = 'src/server/kernel/a.ts'
    const kernelTest = `import { a } from '../${file}'\nexport const b = [a, 'tests/parity/corpus']\n`
    rig.batch({ [file]: 'export const a = 1\n', [M0]: kernelTest, [M1]: kernelTest })
    const proven = await rig.gate(pool('mac-started'))
    green(proven)
    for (const f of MAC_HEAD) assert.ok(provenIn(proven).includes(f), f)

    const red = await rig.gate({
      ...pool('mac-gone', { fail: [M0], ...STOPPED }),
      [MAC]: { fail: [M0] },
    })
    assert.deepEqual([red.r.ok, red.r.unavailable], [false, false], red.log)
    assert.deepEqual(failingTestFilesFromGateLog(red.log), [M0])

    const open = await rig.gate({ ...pool('mac-gone'), [MAC]: { fail: [M0], skip: [M1] } })
    green(open)
    for (const f of MAC_HEAD) {
      assert.ok(ranOn(open.runs, MAC).includes(f), f)
      assert.ok(onPool(open.runs).includes(f), f)
    }
  })

  test('a file with the same skips on Linux by record is proven there; with another skip a pool node decides', async t => {
    const rig = macGateRig(t)
    const names = ['test: needs a browser']
    const row = (skippedNames: string[]): SuiteCases => ({
      ...{ file: M0, ok: true, tests: 2, pass: 1, skipped: 1, todo: 0, skippedNames, reason: '' },
    })
    recordSecondRun({
      ...{ repo: rig.local, tip: rig.tip(), merged: rig.tip(), env: rig.env, say: () => {} },
      first: { node: MAC, os: 'darwin' },
      second: { node: LINUX, os: 'linux' },
      open: openFiles({ ok: true, suites: [row(names)] }, [M0], new Map()),
      suites: [row(names)],
    })
    const same = await rig.gate({ ...pool('mac-gone'), [MAC]: { rows: { [M0]: row(names) } } })
    green(same)
    assert.ok(provenIn(same).includes(M0), same.log)
    assert.equal(rig.record().length, 1)

    const other = { rows: { [M0]: row(['test: another']) } }
    const open = await rig.gate({ ...pool('mac-gone'), [MAC]: other })
    green(open)
    assert.ok(onPool(open.runs).includes(M0), open.log)
    const [, added] = rig.record()
    assert.deepEqual([added?.file, added?.second.skipped, added?.names], [M0, null, undefined])
    const off = await rig.gate(pool('mac-gone'))
    green(off)
    assert.ok(!ranOn(off.runs, MAC).includes(M0), 'a row without names keeps it off')
  })

  test('files that name Docker or KVM never go there', async t => {
    const rig = macGateRig(t)
    rig.batch({
      [FILES[9]!]: '// KOVO_REQUIRE_DOCKER_TESTS\n',
      [FILES[7]!]: "readFileSync('/dev/kvm')\n",
    })
    const g = await rig.gate(pool('mac-gone'))
    green(g)
    const mac = ranOn(g.runs, MAC)
    assert.deepEqual(mac.slice(0, 2), [FILES[8], FILES[6]], 'the rest of a batch still goes there')
    for (const i of [7, 9]) assert.ok(!mac.includes(FILES[i]!))
  })

  // No machine has Docker here, so the file skips cases wherever it runs. The check asks for its worker when it needs one.
  const skipsEverywhere = async (t: TestContext, text: string) => {
    const [, file = ''] = TESTS
    const rig = checkRig(t, { quickCleanUp: true, taken: false, change: { [file]: text } })
    const skips = { skip: [file] }
    const script = {
      [MAC]: skips,
      [MAC2]: skips,
      [PRIMARY]: skips,
      checksInTurn: ['pass'],
    } as const
    return { file, ...(await rig.check(script)) }
  }

  test('a pre-queue check of a new Docker test: only its worker runs the file, and there is a verdict', async t => {
    const { file, result, runs, stderr } = await skipsEverywhere(
      t,
      '// @landing-docker-images alpine\n// KOVO_REQUIRE_DOCKER_TESTS\n',
    )
    assert.ok(result.ok && !result.skipped, stderr)
    assert.deepEqual(ranOn(runs, PRIMARY), [file])
    assert.deepEqual(onMacs(runs).sort(), TESTS.filter(f => f !== file).sort())
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
    assert.doesNotMatch(stderr, /PRE_ENQUEUE_SECOND_RUN/)
  })

  test('a pre-queue check of an ordinary file that skips cases on both: its worker settles it', async t => {
    const { file, result, runs, stderr } = await skipsEverywhere(t, '// ordinary\n')
    assert.ok(result.ok && !result.skipped, stderr)
    assert.ok(onMacs(runs).includes(file) && ranOn(runs, PRIMARY).includes(file))
    assert.deepEqual([...(result.ran ?? [])].sort(), [...TESTS].sort())
    assert.match(stderr, /PRE_ENQUEUE_SECOND_RUN .*files=1 verdict=pass/)
  })

  test('gateDisabled keeps the machine out of gates, silently, and in the pre-queue check', async t => {
    const off = (rig: Pick<Rig, 'env'>) => {
      const { nodes } = JSON.parse(String(rig.env.KOVO_COMPUTE_POOL)) as {
        nodes: { name: string }[]
      }
      const marked = nodes.map(n => (n.name === MAC_ENTRY.name ? { ...n, gateDisabled: true } : n))
      rig.env.KOVO_COMPUTE_POOL = JSON.stringify({ nodes: marked })
    }
    const rig = macGateRig(t)
    off(rig)
    const g = await rig.gate({})
    alone(g)
    assert.doesNotMatch(g.stderr, /TESTS_ONLY|tests-only|MAC_/)
    const check = fanoutRig(t, { quickCleanUp: true })
    off(check)
    const { out, runs, stderr } = await check.fanoutHere({})
    assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
    assert.ok(ranOn(runs, MAC).length > 0, stderr)
  })

  test('only the machine is free: the gate has no node, and nothing runs there', async t => {
    const rig = macGateRig(t, { probes: { [PRIMARY]: null, [LINUX]: null } })
    const g = await rig.gate({})
    assert.deepEqual([g.r.ok, g.r.unavailable], [false, true])
    assert.deepEqual(g.runs, [])
  })

  test('a gate that waits for a second pool node still gets the machine', async t => {
    // Online and admitted, but without memory for a shard: the gate records its demand and starts on one node.
    const full = '0.00 0.00 64 268435456 2097152 1 1 1 0'
    const rig = macGateRig(t, { probes: { [LINUX]: full } })
    const g = await rig.gate(pool('mac-gone'))
    assert.match(g.log, /SHARD_GATE_DEMAND nodes=1/)
    green(g)
    assert.ok(share(g).proven > 0)
  })

  test('a machine is given back while a gate and a session wait on a long timer: the gate has it at once', async t => {
    const rig = macGateRig(t)
    Object.assign(rig.env, NO_POLL)
    const until = async (what: string, ready: () => boolean) => {
      for (; !ready(); await delay(20)) assert.ok(!t.signal.aborted, `gave up waiting for ${what}`)
    }
    const giveBack = holdMachine(rig.env, MAC)
    const broker = new URL('../scripts/lib/session-tests-broker.mts', import.meta.url)
    const session = startForTest(t, process.execPath, [fileURLToPath(broker)], {
      ...{ cwd: rig.local, env: rig.env, stdin: 'pipe' },
    })
    const ended = once(session.child, 'close')
    const request = { id: 'a'.repeat(24), sha: rig.tip(), base: rig.main, files: [FILES[0]] }
    const job = { repo: rig.local, host: null, worktree: rig.local, request }
    session.child.stdin?.write(`${JSON.stringify(job)}\n`)
    await until('a look of the session', () => refusals(rig.dir) > 0)
    // The pool nodes pull nothing before the machine has started, and it ends nothing before the session is gone.
    const gate = rig.gate({ ...pool('mac-started'), [MAC]: { holdFor: 'session:over' } })
    await until('the gate', () => gateWaits(rig.dir))
    giveBack()
    await until('the machine', () => readFileSync(rig.runsLog, 'utf8').includes(`"${MAC}"`))
    session.child.stdin?.end()
    assert.deepEqual(await ended, [0, null], session.output())
    assert.match(session.output(), /withdrawn before a machine was free/)
    const over = { kind: 'over', node: 'session', files: [], phase: 'end' }
    appendFileSync(rig.runsLog, `${JSON.stringify(over)}\n`)
    const g = await gate
    green(g)
    const [first] = g.runs.filter(r => r.node === MAC && r.phase === 'start')
    assert.deepEqual(first?.files, MAC_HEAD)
  })

  test('while a machine runs for it, the gate says when it will be free, and takes that back at the end', async t => {
    const rig = macGateRig(t)
    const board = join(rig.dir, 'pool-tests-only-gates')
    const since = Date.now()
    const gate = rig.gate({ ...pool('mac-started'), [MAC]: { holdFor: 'other:looked' } })
    const frees = () =>
      (existsSync(board) ? readdirSync(board) : [])
        .filter(n => n.endsWith('.json'))
        .flatMap(n => {
          const { frees } = JSON.parse(readFileSync(join(board, n), 'utf8')) as {
            frees: { node: string; slots: number; at: number }[]
          }
          return frees
        })
    let seen = frees()
    for (; seen.length === 0; seen = frees()) {
      assert.ok(!t.signal.aborted)
      await Promise.race([delay(20), gate])
    }
    const looked = { kind: 'looked', node: 'other', files: [], phase: 'start' }
    appendFileSync(rig.runsLog, `${JSON.stringify(looked)}\n`)
    assert.deepEqual(
      seen.map(f => f.node),
      [MAC],
    )
    assert.ok(seen[0]!.slots > 0)
    const headMs = Math.max(...MAC_HEAD.map(f => SECONDS[f] ?? 0)) * 1000
    assert.ok(seen[0]!.at >= since + headMs, 'no sooner than its first files take')
    green(await gate)
    assert.deepEqual(readdirSync(board), [])
  })

  const macRuns = (g: Gate) =>
    g.runs.filter(r => r.node === MAC && r.phase === 'start').map(r => r.files)

  const [H0 = '', H1 = '', TOO_LONG = '', LONG = '', , , SHORT = ''] = FILES
  /** The machine's first run gets `LONG` and nothing after it: a pool shard has taken `TOO_LONG`. Short files still pay. */
  const longFirst = (t: TestContext, then: 'mac-away' | 'mac-back', mac: NodeScript = {}) => {
    const seconds = Object.fromEntries(FILES.map((f, i) => [f, i === 4 || i === 5 ? 20 : 1]))
    return macGateRig(t).gate(
      {
        [PRIMARY]: { pullAfter: 'mac-started', thenAfter: then },
        [LINUX]: { pullAfter: then },
        [MAC]: { ...mac, holdFor: `${PRIMARY}:batch` },
      },
      {
        heads: [[H0], [H1]],
        batches: [[TOO_LONG], [LONG], ...FILES.slice(4).map(f => [f])],
        seconds: { ...seconds, [TOO_LONG]: 1000, [LONG]: 450 },
      },
    )
  }

  test('its run ended after a long file: it comes back for the short ones while they still pay', async t => {
    const g = await longFirst(t, 'mac-back')
    green(g)
    assert.deepEqual(macRuns(g).slice(0, 2), [[LONG], [SHORT]])
    for (const f of [LONG, SHORT]) assert.ok(provenIn(g).includes(f), f)
  })

  test('its run left a file open, or was lost: it does not come back, though short files still pay', async t => {
    const red = await longFirst(t, 'mac-away', { fail: [LONG] })
    const lost = await macGateRig(t).gate({ ...pool('mac-away'), [MAC]: { die: true } })
    for (const g of [red, lost]) {
      green(g)
      assert.equal(macRuns(g).length, 1)
      assert.equal(g.stderr.match(/TESTS_ONLY_JOIN/g)?.length, 1)
    }
  })

  test('a nearly drained queue: it takes none', async t => {
    const rig = macGateRig(t)
    const g = await rig.gate(
      {},
      {
        heads: [FILES.slice(0, 4), FILES.slice(4, 8)],
        batches: [FILES.slice(8)],
      },
    )
    alone(g)
  })
})

test('the queue: the longest goes out without barred files, and what comes back is next', async () => {
  const d = createBatchDispatch([], BATCHES, async () => true)
  const may = (f: string) => ![FILES[9], FILES[7], FILES[2], FILES[3]].includes(f)
  const msOf = (f: string) => SECONDS[f] ?? 0
  assert.equal(
    d.takeLongest(may, () => false, msOf),
    null,
  )
  assert.deepEqual(
    d.takeLongest(may, () => true, msOf),
    [FILES[8]],
  )
  assert.deepEqual(d.pending().at(-1), [FILES[9]], 'the barred file stays queued')
  assert.equal(d.sideBatches(), 0)
  assert.deepEqual(
    d.takeLongest(may, () => true, msOf),
    [FILES[6]],
  )
  assert.equal(d.sideBatches(), -1)
  d.giveBack([[FILES[6]!]])
  assert.equal(d.sideBatches(), 0)
  assert.deepEqual(d.pending()[0], [FILES[6]])
  d.stop()
  assert.equal(
    d.takeLongest(may, () => true, msOf),
    null,
  )
})

test('openFiles: two rows for one file prove nothing', () => {
  const counts = { tests: 1, pass: 1, skipped: 0, todo: 0, skippedNames: [] }
  const ok = { file: 'a', ok: true, ...counts, reason: '' }
  const usual = new Map()
  assert.deepEqual(openFiles({ ok: true, suites: [ok] }, ['a'], usual), [])
  assert.equal(openFiles({ ok: true, suites: [ok, ok] }, ['a'], usual)[0]?.why, 'unrun')
})

test('testsOnlyRules: keeps off files that name Docker or KVM, of the asked ones only; a git error throws', t => {
  const rig = fanoutRig(t)
  const [ordinary = '', docker = '', header = '', kvm = '', other = ''] = FILES
  const before = rig.tip()
  rig.change({
    [docker]: "const on = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'\n",
    [header]: '/** @landing-docker-images alpine */\n',
    [kvm]: "existsSync('/dev/kvm')\n",
    [other]: '// KOVO_REQUIRE_DOCKER_TESTS\n',
  })
  const at = { repo: rig.local, commit: rig.tip(), env: rig.env, say: assert.fail }
  const asked = [ordinary, docker, header, kvm]
  assert.deepEqual([...testsOnlyRules(at, asked).keptOff].sort(), [docker, header, kvm])
  assert.deepEqual(
    [...testsOnlyRules({ ...at, commit: before }, asked).keptOff],
    [],
    'the checked commit counts',
  )
  assert.throws(
    () => testsOnlyRules({ ...at, commit: 'f'.repeat(40) }, asked),
    /git grep f{40}: \S/,
  )
  assert.throws(() => testsOnlyRules({ ...at, repo: rig.dir }, asked), /git grep/)
})
