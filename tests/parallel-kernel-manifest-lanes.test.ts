// Parallel disjoint R3-05 kernel lanes: the merge-regenerated shared manifests (`scripts/kernel-manifest.json`,
// `scripts/unwired-baseline.json`, `scripts/bl-heuristic-baseline.json`) are never leased (a literal lease entry is
// refused at DAG validation), a clean ENQUEUE_AUTOFIX regeneration of them is no DAG_LEASE_VIOLATION, and every
// kernel-lane source file keeps the `--allow-kernel` + R3-05 rule.

import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import {
  ENQUEUE_AUTOFIX_AUTHOR,
  ENQUEUE_AUTOFIX_SUBJECT,
} from '../scripts/lib/dispatch-lease-rules.mts'

type Lines = { out: { exit: number; detail?: string }; landed: boolean; lines: string[] }
type Verdict = {
  ok: boolean
  note: string | null
  outOfLease: string[]
  regenerated?: string[]
  bookkeeping?: string[]
}
type Gate = Record<string, unknown>
const lease = (await import(
  new URL('../scripts/lib/kovo-dispatch-dag-lease.mjs', import.meta.url).href
)) as {
  orderConcurrentLeases(
    nodes: unknown[],
    err: ErrorConstructor,
    ctx: Gate,
  ): { leaseWait?: string[] }[]
  branchLeaseVerdict(policy: Gate, where: Gate): Verdict
  landWithLeaseGate(
    row: Gate,
    job: Gate,
    plan: Gate,
    gate: Gate,
    land: () => Gate,
  ): Promise<Lines['out']>
  landingOverrun(opts: Gate): Gate
}
const { orderConcurrentLeases, branchLeaseVerdict, landWithLeaseGate, landingOverrun } = lease

const ORACLE_A = 'src/server/kernel/oracles/a.ts'
const INVARIANT_B = 'src/server/kernel/invariants/b.ts'
const MANIFEST = 'scripts/kernel-manifest.json'
const UNWIRED = 'scripts/unwired-baseline.json'
const BRANCH = 'agents/lane-a'

const dirs: string[] = []
after(() => dirs.forEach(d => rmSync(d, { recursive: true, force: true })))
const scratch = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `kovo-parallel-lanes-${tag}-`))
  dirs.push(d)
  return d
}

const node = (id: string, lease: string[]) => ({
  id,
  dependsOn: [],
  lease,
  job: { stream: id, mode: 'implement' },
})

/** Fixture repo: main carries the two kernel files, the manifest naming them, and the unwired baseline. */
function fixture() {
  const dir = scratch('repo')
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=w', '-c', 'user.email=w@w', ...a], {
      encoding: 'utf8',
    }).trim()
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true })
    writeFileSync(join(dir, file), text)
  }
  const commit = (files: Record<string, string>, msg: string, bot = false) => {
    for (const [f, t] of Object.entries(files)) write(f, t)
    git('add', '-A')
    const { name, email } = bot ? ENQUEUE_AUTOFIX_AUTHOR : { name: 'w', email: 'w@w' }
    const ident = ['-c', `user.name=${name}`, '-c', `user.email=${email}`]
    execFileSync('git', ['-C', dir, ...ident, 'commit', '-q', '-m', msg])
  }
  git('init', '-q', '-b', 'main')
  commit(
    {
      [ORACLE_A]: 'export const a = 1\n',
      [INVARIANT_B]: 'export const b = 1\n',
      [MANIFEST]: `${JSON.stringify({ files: [ORACLE_A, INVARIANT_B] })}\n`,
      [UNWIRED]: '{"exports":[]}\n',
    },
    'init',
  )
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', BRANCH)
  return { dir, base, git, commit }
}

const AUTOFIX_MSG = `${ENQUEUE_AUTOFIX_SUBJECT}: oxfmt 0 file(s), regen 2 generated JSON before enqueue`
const regen = { [MANIFEST]: '{"files":["x"]}\n', [UNWIRED]: '{"exports":["y"]}\n' }

function landingGate(
  f: ReturnType<typeof fixture>,
  planJob: Record<string, unknown>,
  dag: unknown[] | null,
) {
  const lines: string[] = []
  const state = scratch('state')
  const plan = { repoRoot: f.dir, baseSha: f.base }
  const env = { ...process.env, KOVO_STATE_DIR: state }
  const overrun = dag ? landingOverrun({ dag, noPreEnqueueCheck: false }) : null
  const gate = { say: (l: string) => lines.push(l), env, overrun }
  let landed = false
  const row = { stream: 'lane-a', branch: BRANCH }
  const job = { mode: 'implement', ...planJob }
  return landWithLeaseGate(row, job, plan, gate, () => {
    landed = true
    return { ...row, exit: 0 }
  }).then((out): Lines => ({ out, landed, lines }))
}

describe('cross-stream lease serialization', () => {
  const ctx = () => ({ repoRoot: scratch('empty'), env: { NODE_TEST_CONTEXT: '1' }, say: () => {} })

  it('a lease naming a merge-regenerated manifest literally is refused (the autofix owns it)', () => {
    for (const named of [MANIFEST, UNWIRED, './scripts/bl-heuristic-baseline.json']) {
      const nodes = [node('c78', [ORACLE_A, named]), node('c60', [INVARIANT_B])]
      assert.throws(
        () => orderConcurrentLeases(nodes, Error, ctx()),
        /--dag: job c78 leases .*: ENQUEUE_AUTOFIX \(scripts\/lib\/enqueue-autofix\.mts\)/,
      )
    }
  })

  it('two disjoint kernel streams (manifests left to the autofix) do not serialize', () => {
    const nodes = [node('c78', [ORACLE_A]), node('c60', [INVARIANT_B, 'tests/c60-lane.test.ts'])]
    assert.doesNotThrow(() => orderConcurrentLeases(nodes, Error, ctx()))
  })

  it('two kernel streams sharing the SAME kernel file launch together (soft hint) unless one is exclusive', () => {
    const nodes = [node('c78', [ORACLE_A]), node('c84', [ORACLE_A, 'tests/c84.test.ts'])]
    assert.equal(orderConcurrentLeases(nodes, Error, ctx())[1].leaseWait, undefined)
    const excl = [nodes[0], { ...nodes[1], exclusive: true }]
    assert.deepEqual(orderConcurrentLeases(excl, Error, ctx())[1].leaseWait, ['c78'])
  })

  it('a glob overlap never blocks a plain pair', () => {
    const nodes = [node('c78', ['scripts/lib/*.mts']), node('c84', ['scripts/lib/x.mts'])]
    assert.equal(orderConcurrentLeases(nodes, Error, ctx())[1].leaseWait, undefined)
  })
})

describe('ENQUEUE_AUTOFIX regenerated manifests', () => {
  const kernelPolicy = { lease: [ORACLE_A], allowLedgers: true, kernelOptIn: true }

  it('a clean autofix regeneration of both manifests is no lease violation for a kernel lane', () => {
    const f = fixture()
    f.commit({ [ORACLE_A]: 'export const a = 2\n' }, 'feat(kernel): tighten a')
    f.commit(regen, AUTOFIX_MSG, true)
    const v = branchLeaseVerdict(kernelPolicy, { repoRoot: f.dir, baseSha: f.base, branch: BRANCH })
    assert.equal(v.ok, true, v.note ?? '')
    assert.deepEqual(v.regenerated, [MANIFEST, UNWIRED])
  })

  it('a non-kernel job never gets the kernel manifest exemption (unwired baseline only)', () => {
    const f = fixture()
    f.commit({ 'src/server/plain.ts': 'export {}\n' }, 'feat: plain')
    f.commit(regen, AUTOFIX_MSG, true)
    const policy = { lease: ['src/server/plain.ts'], allowLedgers: true, kernelOptIn: false }
    const v = branchLeaseVerdict(policy, { repoRoot: f.dir, baseSha: f.base, branch: BRANCH })
    assert.equal(v.ok, false)
    assert.deepEqual(v.outOfLease, [MANIFEST])
    assert.deepEqual(v.regenerated, [UNWIRED])
  })

  it('a worker-authored baseline edit is bookkeeping (not regenerated); lease-bound / forged kernel edits get nothing', () => {
    const f = fixture()
    f.commit({ [UNWIRED]: '{"exports":["hand"]}\n' }, 'chore: hand-edit baseline')
    f.commit({ ...regen, [INVARIANT_B]: 'export const b = 2\n' }, AUTOFIX_MSG, true)
    const where = { repoRoot: f.dir, baseSha: f.base, branch: BRANCH, targetRef: 'main' }
    const bound = branchLeaseVerdict({ ...kernelPolicy, allowLedgers: false }, where)
    assert.deepEqual(bound.outOfLease, [MANIFEST, UNWIRED, INVARIANT_B])
    assert.equal(bound.regenerated, undefined)
    assert.equal(bound.bookkeeping, undefined)
    const v = branchLeaseVerdict(kernelPolicy, where)
    assert.deepEqual(v.outOfLease, [INVARIANT_B])
    assert.deepEqual(v.regenerated, [MANIFEST])
    assert.deepEqual(v.bookkeeping, [UNWIRED])
  })

  it('an autofix regeneration lands at a DAG-unknown (strict) landing site with telemetry', async () => {
    const f = fixture()
    f.commit({ [ORACLE_A]: 'export const a = 2\n' }, 'feat(kernel): tighten a')
    f.commit(regen, AUTOFIX_MSG, true)
    const r = await landingGate(
      f,
      { lease: [ORACLE_A], allowKernel: true, kernelReview: true },
      null,
    )
    assert.equal(r.landed, true, r.lines.join('\n'))
    assert.ok(
      r.lines.some(l => l.includes('ENQUEUE_AUTOFIX_REGEN_LEASE_ADMITTED') && l.includes(UNWIRED)),
    )
  })
})

describe('kernel lane enforcement is unchanged', () => {
  it('a sibling lease naming the unwired baseline is a soft hint: bookkeeping admits it', async () => {
    const f = fixture()
    f.commit(
      { [ORACLE_A]: 'export const a = 2\n', [UNWIRED]: '{"exports":["a"]}\n' },
      'feat(kernel): a',
    )
    const dag = [node('lane-a', [ORACLE_A]), node('lane-b', [INVARIANT_B, UNWIRED])]
    const r = await landingGate(
      f,
      { lease: [ORACLE_A], allowKernel: true, kernelReview: true },
      dag,
    )
    assert.equal(r.landed, true, r.lines.join('\n'))
    assert.ok(
      r.lines.some(l => l.includes('BOOKKEEPING_BASELINE_LEASE_ADMITTED') && l.includes(UNWIRED)),
    )
  })

  it('a sibling whose glob covers the unwired baseline is no claim (soft-hint baseline)', async () => {
    const f = fixture()
    f.commit(
      { [ORACLE_A]: 'export const a = 2\n', [UNWIRED]: '{"exports":["a"]}\n' },
      'feat(kernel): a',
    )
    const dag = [node('lane-a', [ORACLE_A]), node('lane-b', [INVARIANT_B, 'scripts/*.json'])]
    const r = await landingGate(
      f,
      { lease: [ORACLE_A], allowKernel: true, kernelReview: true },
      dag,
    )
    assert.equal(r.landed, true, r.lines.join('\n'))
    const admitted = (l: string) => l.includes('BOOKKEEPING_BASELINE_LEASE_ADMITTED')
    assert.ok(r.lines.some(l => admitted(l) && l.includes(UNWIRED)))
  })

  it('a non-kernel job touching a kernel file (even via a forged autofix commit) is refused', async () => {
    const f = fixture()
    f.commit({ 'src/server/plain.ts': 'export {}\n' }, 'feat: plain')
    f.commit({ ...regen, [INVARIANT_B]: 'export const b = 2\n' }, AUTOFIX_MSG, true)
    const dag = [node('lane-a', ['src/server/plain.ts'])]
    const r = await landingGate(f, { lease: ['src/server/plain.ts'] }, dag)
    assert.equal(r.landed, false)
    assert.equal(r.out.exit, 1)
    assert.match(r.out.detail ?? '', /reason=kernel_boundary/)
    assert.ok(r.lines.some(l => l.includes('KERNEL_BOUNDARY_VIOLATION')))
    assert.ok(r.lines.some(l => l.includes('DAG_LEASE_VIOLATION')))
  })

  it("an --allow-kernel job passes the lease fence on an out-of-lease kernel file (R3-05 is the kernel guard's)", async () => {
    const f = fixture()
    f.commit(
      { [ORACLE_A]: 'export const a = 2\n', [INVARIANT_B]: 'export const b = 2\n' },
      'feat(kernel): ab',
    )
    const dag = [node('lane-a', [ORACLE_A])]
    const r = await landingGate(f, { lease: [ORACLE_A], allowKernel: true }, dag)
    assert.equal(r.landed, true, r.lines.join('\n'))
    assert.ok(r.lines.some(l => /SOFT_LEASE_WIDENED job=\S+ files=1 \(src\/server\/kernel/.test(l)))
  })
})
