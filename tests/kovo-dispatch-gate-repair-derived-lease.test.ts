/**
 * An unleased branch whose merge bounce the gate classifier calls `auto_repair` gets its bounded round under the lease
 * the ONE shared rule derives from its own branch diff (`deriveBranchLease`, the orphan sweep's `scopeOrphanTicket`
 * rule: changed paths + same-stem tests, minus train-regenerated artifacts), instead of escalating `unleased_branch`.
 * Real git repo -> `runAutoRepair` -> `unclassifiedBounceRepair` -> `renderBoundedRepairBrief`; redispatch argv captured.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { unclassifiedBounceRepair } from '../scripts/lib/kovo-dispatch-gate-repair.mts'
import {
  deriveBranchLease,
  scopeOrphanTicket,
} from '../scripts/lib/merge-train-orphan-derived-lease.mts'
import type { QueueEntry } from '../scripts/lib/merge-train-orphan-sweep.mts'

type RunAutoRepair = (row: object, deps: Record<string, unknown>) => Promise<Record<string, any>>
const { runAutoRepair } = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
)) as { runAutoRepair: RunAutoRepair }

const FAILING = 'tests/widget-shape.test.ts'
const GATE_LOG = [
  'GATE_FILE_MS tests/a.test.ts=12',
  'Fast-test summary (x): 9/10 files passed, 1 failed',
  `  FAIL ${FAILING} (1 unlisted / 0 listed)`,
  '    - [unlisted] shape keeps ids',
].join('\n')

function bouncedRow(t: TestContext) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-derived-repair-lease-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const logPath = join(dir, 'gate.log')
  writeFileSync(logPath, GATE_LOG)
  return {
    stream: 'hand-fix',
    mode: 'implement',
    model: 'opus',
    branch: 'agents/hand-fix',
    exit: 1,
    detail: 'merge-failed',
    merge: {
      exit: 1,
      status: 'GATE_FAILED',
      line: 'merge-train: GATE_FAILED agents/hand-fix',
      logPath,
    },
  }
}

/** A repo with `main` and an unleased `agents/hand-fix` branch changing `files` (a same-stem test exists on main). */
function repoWith(t: TestContext, files: readonly string[]) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-derived-repair-repo-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
      encoding: 'utf8',
    }).trim()
  const put = (f: string, body: string) => {
    mkdirSync(join(dir, f, '..'), { recursive: true })
    writeFileSync(join(dir, f), body)
  }
  git('init', '-q', '-b', 'main')
  put('tests/shape.test.ts', 'base\n')
  put('README.md', 'base\n')
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'agents/hand-fix')
  for (const f of files) put(f, 'changed\n')
  git('add', '-A')
  git('commit', '-qm', 'fix')
  return { dir, sha: git('rev-parse', 'HEAD') }
}

async function repair(t: TestContext, files: readonly string[]) {
  const { dir } = repoWith(t, files)
  const said: string[] = []
  const argv: unknown[][] = []
  await runAutoRepair(bouncedRow(t), {
    attempts: 1,
    rebase: async () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
    remerge: async () => assert.fail('a bounded round redispatches, never re-merges'),
    redispatch: async (...args: unknown[]) => {
      argv.push(args)
      return { exit: 0, detail: 'merged' }
    },
    reformat: async () => null,
    kernelScope: { touchesKernel: false },
    branchFiles: () => ({ kind: 'known', files }),
    deriveLease: () => deriveBranchLease(dir, 'main', 'agents/hand-fix'),
    leaseHolders: async () => null, // unreadable holds: never salvaged, so the bounded round decides
    mainRedLocked: () => false,
    say: (l: string) => said.push(l),
  })
  return { said, argv }
}

describe('unleased bounded repair: lease derived from the branch diff', () => {
  it('dispatches the bounded round under the shared derived lease (same-stem tests in, regenerated out)', async t => {
    const files = ['src/widget/shape.ts', FAILING, 'scripts/kernel-manifest.json']
    const { said, argv } = await repair(t, files)
    assert.ok(
      said.includes('merge-train: REPAIR_LEASE_DERIVED branch=agents/hand-fix files=3'),
      said.join('\n'),
    )
    assert.ok(!said.some(l => l.includes('unleased_branch')), said.join('\n'))
    assert.equal(argv.length, 1, said.join('\n'))
    const [row, brief, attempt, tier] = argv[0] as [{ stream: string }, string, number, object]
    assert.equal(row.stream, 'hand-fix')
    assert.equal(attempt, 1)
    assert.deepEqual(tier, { model: 'opus', effort: null })
    assert.match(brief, /- `src\/widget\/shape\.ts`/)
    assert.match(brief, /- `tests\/widget-shape\.test\.ts`/)
    assert.match(brief, /- `tests\/shape\.test\.ts`/, 'the same-stem test joins the lease')
    assert.doesNotMatch(
      brief,
      /kernel-manifest\.json/,
      'train-regenerated artifacts are never leased',
    )
  })

  it('kovo-dispatch and the orphan sweep derive the identical lease for the same branch (one rule)', t => {
    const { dir, sha } = repoWith(t, [
      'src/server/kernel/x.ts',
      'src/widget/shape.ts',
      'scripts/kernel-manifest.json',
    ])
    const dispatch = deriveBranchLease(dir, 'main', 'agents/hand-fix')
    const entry = { branch: 'agents/hand-fix', sha, lease: null } as unknown as QueueEntry
    const orphan = scopeOrphanTicket(dir, entry)
    assert.equal(dispatch.kind, 'derived')
    assert.equal(orphan.kind, 'derived')
    const globs = dispatch.kind === 'derived' ? dispatch.globs : []
    assert.deepEqual(orphan.kind === 'derived' && orphan.lease.globs, [...globs])
    assert.deepEqual(globs, [
      'src/server/kernel/x.ts',
      'src/widget/shape.ts',
      'tests/shape.test.ts',
    ])
  })

  it('a branch naming only train-regenerated artifacts escalates unleased_branch (fail closed)', t => {
    const { dir } = repoWith(t, ['scripts/kernel-manifest.json'])
    const d = deriveBranchLease(dir, 'main', 'agents/hand-fix')
    assert.equal(d.kind === 'escalate' && d.reason, 'unleased_branch')
    const missing = deriveBranchLease(dir, 'main', 'agents/no-such-branch')
    assert.equal(missing.kind === 'escalate' && missing.reason, 'unleased_branch')
  })

  it('a failed derivation escalates; a declared lease is never re-derived', t => {
    const { merge } = bouncedRow(t)
    const base = {
      stream: 'hand-fix',
      branch: 'agents/hand-fix',
      merge,
      isRedLock: false,
      touchesKernel: false,
      priorRepairRounds: 0,
      say: () => assert.fail('no derivation is logged'),
    }
    const unknown = unclassifiedBounceRepair({
      ...base,
      lease: null,
      deriveLease: () => ({
        kind: 'escalate',
        reason: 'unleased_branch',
        detail: 'diff unreadable',
      }),
      say: () => {},
    })
    assert.equal(unknown.kind, 'escalate')
    assert.equal(unknown.kind === 'escalate' && unknown.reason, 'unleased_branch')
    const leased = unclassifiedBounceRepair({
      ...base,
      lease: ['src/a.ts'],
      deriveLease: () => assert.fail('a declared lease never reads the branch diff'),
    })
    assert.equal(leased.kind, 'bounded_repair')
  })
})
