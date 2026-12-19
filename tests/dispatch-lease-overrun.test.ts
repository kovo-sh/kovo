// OPTIMISTIC-GIT-CONCURRENCY: every DAG landing (main train, --target-branch, repair) admits out-of-lease files as
// SOFT_LEASE_WIDENED; only the kernel boundary, train-owned generated JSON and a lease-bound admission refuse.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createDagLeaseLedger } from '../scripts/lib/dispatch-lease-overrun.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kd = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')).href
)) as Rec
const leaseLib = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'kovo-dispatch-dag-lease.mjs')).href
)) as Rec

const tmp = mkdtempSync(join(tmpdir(), 'kovo-lease-overrun-test-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0

const LEASES: Record<string, string[]> = { fx: ['src/mine/**'], sb: ['src/sib/**'] }
/** Per-stream DAG node overrides (model / opt-ins / lease) layered over the LEASES nodes. */
type NodeOverrides = Record<string, Rec>
const MANIFEST = { version: 1, files: ['src/server/core/listed.ts'] }

/** Two-node leased DAG (fx, sb) in a temp git repo with a kernel manifest; returns the dag json path. */
function fixture(overrides: NodeOverrides = {}) {
  const dir = join(tmp, `r${seq++}`)
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify(MANIFEST))
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  for (const s of Object.keys(LEASES)) git('branch', `agents/${s}`)
  const brief = `${dir}-brief.md`
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const dag = `${dir}-dag.json`
  const nodes = Object.entries(LEASES).map(([stream, lease]) => ({
    stream,
    promptFile: brief,
    lease,
    ...overrides[stream],
  }))
  writeFileSync(dag, JSON.stringify(nodes))
  return { dir, dag }
}

/** Run the DAG: stub workers go green with a pending merge; `touched[stream]` is that branch's own diff. */
async function run(
  touched: Record<string, string[]>,
  argv: string[] = [],
  overrides: NodeOverrides = {},
) {
  const f = fixture(overrides)
  const enqueued: string[] = []
  const mergeTrain = {
    async enqueue(branch: string) {
      enqueued.push(branch)
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
    },
    resume: () => null,
  }
  const runBatch = async (opts: { onJobDone: string; jobs: Array<{ name: string }> }) => {
    const ctx = JSON.parse(readFileSync(/--ctx '([^']+)'/.exec(opts.onJobDone)![1]!, 'utf8'))
    for (const { name } of opts.jobs) {
      const done = {
        schema: 'kovo.job-done/v1',
        stream: name,
        node: 'local',
        exit: 0,
        detail: null,
      }
      const rest = { out: null, merge: null, worktree: null, handoffPath: null, mergePending: true }
      writeFileSync(join(ctx.resultsDir, `${name}.json`), JSON.stringify({ ...done, ...rest }))
    }
    return {
      jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(f.dir, 'job.log') })),
    }
  }
  let err = ''
  const state = join(f.dir, '.state')
  const code = await kd.runKovoDispatch(['--dag', f.dag, ...argv], {
    env: {
      ...process.env,
      KOVO_POOL_OFF: '1',
      CI: '',
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
    },
    cwd: f.dir,
    runBatch,
    mergeTrain,
    leaseTouchedFiles: (q: Rec) => touched[String(q.branch).replace('agents/', '')] ?? [],
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, enqueued: enqueued.sort() }
}

const VIOLATION = (reason: string) =>
  new RegExp(
    `DAG_LEASE_VIOLATION job=fx branch=agents/fx \\(preserved; not landed\\) reason=${reason} lease-violation`,
  )

describe('DAG lease overrun auto-enqueue (kovo-dispatch)', () => {
  it('(a) extra helper / test files are auto-enqueued as one SOFT_LEASE_WIDENED line; the node stays green', async () => {
    const extra = ['tests/mine-helper.test.ts', 'scripts/lib/mine-helper.mts']
    const h = await run({ fx: ['src/mine/a.ts', ...extra], sb: ['src/sib/b.ts'] })
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.match(
      h.err,
      /SOFT_LEASE_WIDENED job=fx files=2 \(scripts\/lib\/mine-helper\.mts,tests\/mine-helper\.test\.ts\)\n/,
    )
    assert.doesNotMatch(
      h.err,
      /DAG_LEASE_VIOLATION/,
      'the post-run audit honors the accepted overrun',
    )
  })

  it('(b) an extra file inside a sibling lease is a soft hint: both nodes land', async () => {
    const h = await run({ fx: ['src/mine/a.ts', 'src/sib/shared.ts'], sb: ['src/sib/b.ts'] })
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.match(h.err, /SOFT_LEASE_WIDENED job=fx files=1 \(src\/sib\/shared\.ts\)/)
  })

  it('(b2) two nodes overrunning the same file both land: the merge train settles real conflicts', async () => {
    const h = await run({
      fx: ['src/mine/a.ts', 'src/util/h.ts'],
      sb: ['src/sib/b.ts', 'src/util/h.ts'],
    })
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.equal((h.err.match(/SOFT_LEASE_WIDENED/g) ?? []).length, 2)
  })

  it('(c) an extra kernel-manifest / kernel-dir file fails closed with reason=kernel_boundary', async () => {
    for (const k of [
      'src/server/core/listed.ts',
      'src/server/kernel/k.ts',
      'scripts/kernel-manifest.json',
    ]) {
      const h = await run({ fx: ['src/mine/a.ts', k], sb: [] })
      assert.notEqual(h.code, 0, k)
      assert.deepEqual(h.enqueued, ['agents/sb'], k)
      assert.match(h.err, VIOLATION('kernel_boundary'), k)
      assert.match(
        h.err,
        /KERNEL_BOUNDARY_VIOLATION job=fx branch=agents\/fx reason=kernel_boundary/,
        k,
      )
    }
  })

  it('(d) an extra .agents/** file widens the hint (Neon-only authorship stays the merge gate check)', async () => {
    const h = await run({ fx: ['src/mine/a.ts', '.agents/rules/x.md'], sb: [] })
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.match(h.err, /SOFT_LEASE_WIDENED job=fx files=1 \(\.agents\/rules\/x\.md\)/)
  })

  it('a skipped PRE_ENQUEUE_CHECK still admits a kernel-clean, non-colliding overrun', async () => {
    const h = await run({ fx: ['src/mine/a.ts', 'scripts/lib/x.mts'], sb: [] }, [
      '--no-pre-enqueue-check',
    ])
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.match(h.err, /SOFT_LEASE_WIDENED job=fx files=1 \(scripts\/lib\/x\.mts\)/)
    assert.doesNotMatch(h.err, /DAG_LEASE_VIOLATION/)
  })
})

describe('lease-bound admission never widens its lease (docs-only Gemini implement)', () => {
  const DOCS = ['AGENTS.md', '.agents/**']
  const neonDocs = { fx: { model: 'neon', allowGeminiImplement: true, lease: DOCS } }

  it('a docs-only Gemini node whose branch also touches source is refused, not enqueued', async () => {
    const h = await run(
      { fx: ['AGENTS.md', 'src/server/x.ts'], sb: ['src/sib/b.ts'] },
      [],
      neonDocs,
    )
    assert.notEqual(h.code, 0)
    assert.deepEqual(h.enqueued, ['agents/sb'], h.err)
    assert.match(h.err, /DAG_LEASE_OVERRUN_REFUSED job=fx reason=admission_bound_lease extra=1/)
    assert.match(h.err, VIOLATION('admission_bound_lease'))
    assert.doesNotMatch(h.err, /SOFT_LEASE_WIDENED/)
  })

  it('the same source overrun on an Opus node is advisory on first landing', async () => {
    const opus = { fx: { model: 'opus' } }
    const h = await run(
      { fx: ['src/mine/a.ts', 'src/server/x.ts'], sb: ['src/sib/b.ts'] },
      [],
      opus,
    )
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.match(h.err, /SOFT_LEASE_WIDENED job=fx files=1 \(src\/server\/x\.ts\)/)
    assert.doesNotMatch(h.err, /DAG_LEASE_OVERRUN_REFUSED|DAG_LEASE_VIOLATION/)
  })

  it('a docs-only Gemini node that stays within its lease lands normally', async () => {
    const h = await run(
      { fx: ['AGENTS.md', '.agents/rules/x.md'], sb: ['src/sib/b.ts'] },
      [],
      neonDocs,
    )
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.doesNotMatch(h.err, /DAG_LEASE_OVERRUN_REFUSED|DAG_LEASE_VIOLATION/)
  })

  it('--target-branch and the post-run audit apply the same rule', async () => {
    const planJob = {
      ...{ stream: 'fx', branch: 'agents/fx', mode: 'implement', model: 'neon' },
      ...{ allowGeminiImplement: true, lease: DOCS },
    }
    const touched = () => ['AGENTS.md', 'src/server/x.ts']
    const plan = { repoRoot: tmp, baseSha: 'b', targetBranch: { ref: 'int/x' }, jobs: [planJob] }
    const lines: string[] = []
    const row = { stream: 'fx', branch: 'agents/fx', exit: 0 }
    const gate = { say: (l: string) => lines.push(l), touchedFiles: touched }
    const refused = await leaseLib.landWithLeaseGate(row, planJob, plan, gate, () =>
      assert.fail('an out-of-lease branch never reaches its landing primitive'),
    )
    assert.equal(refused.exit, 1)
    assert.match(lines.join('\n'), /DAG_LEASE_OVERRUN_REFUSED job=fx reason=admission_bound_lease/)
    const ledger = createDagLeaseLedger()
    ledger.accept('fx', ['src/server/x.ts']) // a stale/forged acceptance is never honored for a bound node
    const node = { lease: DOCS, job: planJob }
    const auditGate = { overrun: { dag: null, ledger }, say: (l: string) => lines.push(l) }
    assert.equal(leaseLib.auditNodeLease(node, plan, touched, auditGate).ok, false)
    const opusNode = { lease: DOCS, job: { ...planJob, model: 'opus' } }
    assert.equal(leaseLib.auditNodeLease(opusNode, plan, touched, auditGate).ok, true)
  })
})
