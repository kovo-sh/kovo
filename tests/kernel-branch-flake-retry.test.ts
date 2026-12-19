/**
 * A kernel branch whose merge gate failed only on non-kernel test files that each passed a cross-host retry re-enqueues
 * the same head ONCE (AUTO_REPAIR_KERNEL_FLAKE_RETRY) instead of AUTO_REPAIR_STOP reason=kernel-review; a kernel /
 * parity / fuzzer / static-kernel failure, a missing or failed-again cross-host retry, or a second flake on the same
 * head stops as today. Hermetic: a mini-repo for the kernel-test graph, scripted repair deps, a tmp queue file (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { T, write } from './helpers/test-impact-fixture.ts'
import { kernelTestVerdicts } from '../scripts/lib/test-impact-kernel-tests.mts'
import {
  crossHostClearedFailures,
  kernelBranchFlakeRetry,
  kernelFlakeRetryIo,
  type KernelFlakeRetry,
} from '../scripts/lib/kernel-branch-flake-retry.mts'
import { markFailed, readQueue } from '../scripts/lib/merge-train-queue.mjs'
import {
  FLAKE_RETRY_REARM,
  MAIN_MOVED_REARM,
  rearmRefusal,
} from '../scripts/lib/merge-train-head-refusal.mts'

type Rec = Record<string, any>
// Untyped .mjs surfaces (no declaration for the DAG runner; enqueueBranch is not in merge-train-queue.d.mts).
const load = async (rel: string) => (await import(new URL(rel, import.meta.url).href)) as Rec
const { runAutoRepair } = await load('../scripts/lib/kovo-dispatch-dag.mjs')
const { enqueueBranch } = await load('../scripts/lib/merge-train-queue.mjs')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-kernel-flake-'))
  roots.push(d)
  return d
}

/** Mini-repo: one kernel file, the manifest, a corpus case, and one suite per kernel-test shape. */
function kernelRepo(): string {
  const root = tmp()
  write(
    root,
    'scripts/kernel-manifest.json',
    JSON.stringify({ files: ['src/server/kernel/core.ts'] }),
  )
  write(root, 'src/server/kernel/core.ts', 'export const k = 1\n')
  write(
    root,
    'src/lib/uses-kernel.ts',
    "import { k } from '../server/kernel/core.ts'\nexport const u = k\n",
  )
  write(root, 'src/lib/plain.ts', 'export const p = 1\n')
  write(root, 'tests/parity/corpus/case-1.json', '{}\n')
  write(
    root,
    'scripts/check-kernel-thing.ts',
    "const DIR = 'src/server/kernel'\nconsole.log(DIR)\n",
  )
  write(root, 'scripts/lib/tooling.ts', "export const MANIFEST = 'scripts/kernel-manifest.json'\n")
  write(root, 'tests/plain.test.ts', T("import { p } from '../src/lib/plain.ts'\nvoid p"))
  write(
    root,
    'tests/tooling.test.ts',
    T("import { MANIFEST } from '../scripts/lib/tooling.ts'\nvoid MANIFEST"),
  )
  write(
    root,
    'tests/imports-kernel.test.ts',
    T("import { u } from '../src/lib/uses-kernel.ts'\nvoid u"),
  )
  write(root, 'tests/parity-walk.test.ts', T("const CORPUS = 'tests/parity/corpus'\nvoid CORPUS"))
  write(
    root,
    'tests/fuzz-cases.test.ts',
    T("const CASE = 'tests/parity/corpus/case-1.json'\nvoid CASE"),
  )
  write(
    root,
    'tests/check-kernel-thing.test.ts',
    T("const BIN = 'scripts/check-kernel-thing.ts'\nvoid BIN"),
  )
  write(
    root,
    'tests/manifest-reader.test.ts',
    T("const M = 'scripts/kernel-manifest.json'\nvoid M"),
  )
  write(root, 'tests/opaque.test.ts', T('const spec = process.env.X ?? ""\nawait import(spec)'))
  return root
}

const PHASE = 'fast behavioral suites (shard 5/5)'
const failedShard = (files: string[], phase = PHASE) =>
  [
    '==== shard 5/5 @ kovo-worker-4 (exit 1)',
    `GATE_FILE_MS ${JSON.stringify(Object.fromEntries(files.map(f => [f, 5000])))}`,
    ...files.map(f => `  FAIL ${f} (1 unlisted / 2 cases, 5000ms) — timed out`),
    '== phase summary',
    `  FAIL        12.0s  ${phase}`,
    `worker-gate: FAILED_PHASES=${phase}`,
    'worker-gate: FAIL (12s)',
  ].join('\n')
const retry = (
  files: string[],
  o: { again?: number; exit?: number; lost?: boolean; to?: string } = {},
) => {
  const to = o.to ?? 'kovo-worker-3'
  const again = o.again ?? 0
  return [
    `==== shard 5/5 @ ${to} (exit ${o.exit ?? 0}, cross-host retry of kovo-worker-4)`,
    `[sharded-gate] GATE_CROSS_HOST_RETRY shard=5/5 from=kovo-worker-4 to=${to} exit=${o.exit ?? 0} ` +
      `files=${files.length} passed=${files.length - again} failed_again=${again} overloaded=0 decides=fail_stands` +
      (o.lost ? ' lost="lease lost"' : ''),
    `GATE_FILE_MS ${JSON.stringify(Object.fromEntries(files.map(f => [f, 900])))}`,
    ...files.slice(0, again).map(f => `  FAIL ${f} (1 unlisted / 2 cases, 9ms) — assertion`),
    again ? 'worker-gate: FAIL (3s)' : 'worker-gate: PASS (3s)',
  ].join('\n')
}
const passingShard =
  '==== shard 4/5 @ kovo-worker-5 (exit 0)\nGATE_FILE_MS {"tests/a.test.ts":5}\nworker-gate: PASS (9s)'
const gateLog = (...sections: string[]) =>
  ['GATE_PLACEMENT node=sharded:kovo-worker-4+kovo-worker-5', passingShard, ...sections].join(
    '\n',
  ) + '\n'

/** A train GATE_FAILED outcome whose summary trips the kernel-review hard stop (as in the Dec 17 bounce). */
function bounceWith(log: string): Rec {
  const logPath = join(tmp(), 'merge-batch-1.log')
  writeFileSync(logPath, log)
  const line = 'merge-train: GATE_FAILED agents/k — R3-05 kernel branch: merge gate failed'
  const merge = { exit: 1, status: 'GATE_FAILED', line, logPath, summary: line }
  return { stream: 'k', branch: 'agents/k', exit: 1, detail: 'merge-failed', merge }
}

describe('kernel tests are derived from the import graph and the kernel manifest', () => {
  it('kernel import / corpus / fuzzer / static-kernel / manifest / opaque / unknown are kernel; the rest is not', () => {
    const root = kernelRepo()
    const kinds = Object.fromEntries(
      [
        ...kernelTestVerdicts(root, [
          'tests/plain.test.ts',
          'tests/tooling.test.ts',
          'tests/imports-kernel.test.ts',
          'tests/parity-walk.test.ts',
          'tests/fuzz-cases.test.ts',
          'tests/check-kernel-thing.test.ts',
          'tests/manifest-reader.test.ts',
          'tests/opaque.test.ts',
          'tests/not-there.test.ts',
        ]),
      ].map(([t, v]) => [t, v.kind]),
    )
    assert.deepEqual(kinds, {
      'tests/plain.test.ts': 'non-kernel',
      'tests/tooling.test.ts': 'non-kernel', // library code naming the manifest is not a kernel reader
      'tests/imports-kernel.test.ts': 'kernel',
      'tests/parity-walk.test.ts': 'kernel',
      'tests/fuzz-cases.test.ts': 'kernel',
      'tests/check-kernel-thing.test.ts': 'kernel',
      'tests/manifest-reader.test.ts': 'kernel',
      'tests/opaque.test.ts': 'kernel',
      'tests/not-there.test.ts': 'kernel',
    })
  })
})

describe('cross-host retry evidence (fail closed)', () => {
  const F = 'tests/plain.test.ts'
  it('a failing file that passed a clean cross-host retry is cleared', () => {
    assert.deepEqual(crossHostClearedFailures(gateLog(failedShard([F]), retry([F]))), {
      kind: 'cleared',
      tests: [F],
    })
  })
  const notCleared: Array<[string, string]> = [
    ['no cross-host retry', gateLog(failedShard([F]))],
    [
      'retry skipped',
      gateLog(
        failedShard([F]),
        '[sharded-gate] GATE_CROSS_HOST_RETRY_SKIPPED shard=5/5@kovo-worker-4 reason=no_free_host',
      ),
    ],
    ['failed_again > 0', gateLog(failedShard([F]), retry([F], { again: 1, exit: 1 }))],
    ['retry lost', gateLog(failedShard([F]), retry([F], { lost: true }))],
    ['retry on the failing host', gateLog(failedShard([F]), retry([F], { to: 'kovo-worker-4' }))],
    ['a typecheck phase failed', gateLog(failedShard([F], 'typecheck (tsc)'), retry([F]))],
    [
      'no FAILED_PHASES',
      gateLog(failedShard([F]).replace(/^worker-gate: FAILED_PHASES=.*$/m, ''), retry([F])),
    ],
    [
      'retry covers only one of two failures',
      gateLog(failedShard([F, 'tests/b.test.ts']), retry([F])),
    ],
  ]
  for (const [name, log] of notCleared)
    it(`${name} -> not cleared`, () =>
      assert.equal(crossHostClearedFailures(log).kind, 'not-cleared'))
})

describe('runAutoRepair: kernel-branch flake retry', () => {
  const F = 'tests/plain.test.ts'
  function harness(start: Rec, remerges: Rec[], decide: (cur: Rec) => KernelFlakeRetry) {
    const said: string[] = []
    const calls = { remerge: [] as Rec[], redispatch: 0 }
    const run = () =>
      runAutoRepair(start, {
        attempts: 2,
        kernelScope: { touchesKernel: true },
        branchFiles: () => ({ kind: 'known', files: ['src/server/kernel/core.ts'] }),
        mainRedLocked: () => false,
        rebase: async () => assert.fail('a flake retry never rebases'),
        remerge: async (_r: Rec, opts: Rec = {}) => (
          calls.remerge.push(opts),
          remerges[calls.remerge.length - 1] ?? assert.fail('unexpected remerge')
        ),
        redispatch: async () => (
          calls.redispatch++,
          assert.fail('a kernel-review stop never redispatches')
        ),
        reformat: async () => assert.fail('no format repair expected'),
        kernelFlakeRetry: decide,
        say: (l: string) => said.push(l),
      })
    return { said, calls, run }
  }
  const realDecide = (root: string) => (cur: Rec) =>
    kernelBranchFlakeRetry(cur?.merge, kernelFlakeRetryIo(root))

  it('(a) only a non-kernel failure that passed cross-host -> the same head re-enqueued once, then lands', async () => {
    const root = kernelRepo()
    const h = harness(
      bounceWith(gateLog(failedShard([F]), retry([F]))),
      [{ exit: 0, detail: null }],
      realDecide(root),
    )
    const out = await h.run()
    assert.equal(out.exit, 0)
    assert.deepEqual(h.calls.remerge, [{ flakeRetry: true }])
    assert.equal(h.calls.redispatch, 0)
    assert.ok(
      h.said.some(l => l.includes(`AUTO_REPAIR_KERNEL_FLAKE_RETRY job=k tests=${F}`)),
      h.said.join('\n'),
    )
  })

  for (const kernelTest of [
    'tests/imports-kernel.test.ts',
    'tests/parity-walk.test.ts',
    'tests/fuzz-cases.test.ts',
    'tests/check-kernel-thing.test.ts',
  ]) {
    it(`(b) ${kernelTest} failing (even with a clean cross-host pass) -> AUTO_REPAIR_STOP reason=kernel-review`, async () => {
      const root = kernelRepo()
      const log = gateLog(failedShard([F, kernelTest]), retry([F, kernelTest]))
      const h = harness(bounceWith(log), [], realDecide(root))
      await h.run()
      assert.equal(h.calls.remerge.length, 0)
      const stop = h.said.find(l => l.includes('AUTO_REPAIR_STOP job=k reason=kernel-review'))
      assert.ok(stop?.includes(`kernel test failed: ${kernelTest}`), h.said.join('\n'))
    })
  }

  it('(c) cross-host retry missing or failed_again>0 -> AUTO_REPAIR_STOP reason=kernel-review', async () => {
    const root = kernelRepo()
    for (const log of [
      gateLog(failedShard([F])),
      gateLog(failedShard([F]), retry([F], { again: 1, exit: 1 })),
    ]) {
      const h = harness(bounceWith(log), [], realDecide(root))
      await h.run()
      assert.equal(h.calls.remerge.length, 0)
      assert.ok(
        h.said.some(l =>
          /AUTO_REPAIR_STOP job=k reason=kernel-review .*no clean cross-host retry pass/.test(l),
        ),
      )
    }
  })

  it('a kernel-review block (not GATE_FAILED) never retries', async () => {
    const start = bounceWith(gateLog(failedShard([F]), retry([F])))
    start.merge.status = 'BLOCKED_KERNEL_REVIEW'
    const h = harness(start, [], realDecide(kernelRepo()))
    await h.run()
    assert.equal(h.calls.remerge.length, 0)
    assert.ok(h.said.some(l => l.includes('is not GATE_FAILED')))
  })

  it('(d) a second flake on the same head -> AUTO_REPAIR_STOP, one re-enqueue in total', async () => {
    const root = kernelRepo()
    const again = bounceWith(gateLog(failedShard([F]), retry([F])))
    const h = harness(again, [again], realDecide(root))
    const out = await h.run()
    assert.equal(out.exit, 1)
    assert.equal(h.calls.remerge.length, 1)
    assert.ok(
      h.said.some(l => l.includes('AUTO_REPAIR_STOP job=k reason=kernel_branch_flake_retry')),
    )
  })
})

describe('queue: one flake re-arm per head despite an unmoved main', () => {
  const branch = 'agents/k'
  const sha = 'a'.repeat(40)
  const main = 'c'.repeat(40)
  it('main-moved no-ops, flake-retry re-arms once and records it; a second flake-retry no-ops', () => {
    const file = join(tmp(), 'queue.json')
    enqueueBranch({ branch, sha, mainSha: main }, { file })
    assert.ok(markFailed(branch, sha, { file, status: 'GATE_FAILED', mainSha: main }))
    const failed = readQueue(file).entries.find(e => e.branch === branch) as Rec
    assert.equal(rearmRefusal(failed as never, sha, main, MAIN_MOVED_REARM).kind, 'refused')
    assert.equal(rearmRefusal(failed as never, sha, main, FLAKE_RETRY_REARM).kind, 'admitted')
    assert.equal(enqueueBranch({ branch, sha, mainSha: main }, { file }).enqueued, false)
    const rearmed = enqueueBranch(
      { branch, sha, mainSha: main, rearm: FLAKE_RETRY_REARM },
      { file },
    )
    assert.equal(rearmed.enqueued, true)
    assert.equal(rearmed.state, 'queued')
    assert.ok(markFailed(branch, sha, { file, status: 'GATE_FAILED', mainSha: main }))
    const spent = readQueue(file).entries.find(e => e.branch === branch) as Rec
    assert.equal(spent.flakeRearmSha, sha)
    assert.equal(rearmRefusal(spent as never, sha, main, FLAKE_RETRY_REARM).kind, 'refused')
    const second = enqueueBranch({ branch, sha, mainSha: main, rearm: FLAKE_RETRY_REARM }, { file })
    assert.deepEqual([second.enqueued, second.state], [false, 'failed'])
    const next = 'b'.repeat(40) // a new head has its own flake re-arm
    const fresh = enqueueBranch({ branch, sha: next, mainSha: main }, { file })
    assert.deepEqual([fresh.enqueued, fresh.flakeRearmSha], [true, null])
  })
})
