// Every landing path of a leased DAG node passes the one pre-landing lease gate (landWithLeaseGate): the
// opus-review auto-repair remerge (merge-batch.mjs), the blocked-red-main re-merge, and the main merge train.
// A lease-bound admission (docs-only Gemini implement) also gets no auto-maintained ledger exemption.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const kd = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const leaseLib = await load('scripts/lib/kovo-dispatch-dag-lease.mjs')

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))
const tmp = () => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-repair-lease-test-')))
  roots.push(d)
  return d
}

const DOCS = ['AGENTS.md', '.agents/**']
const NEON_DOCS = { model: 'neon', allowGeminiImplement: true, lease: DOCS }
const OPUS_LINE = 'merge-batch: BLOCKED_OPUS_REVIEW agents/s 1234abcd — opus P0: R1 AGENTS.md:3'
const FINDING = {
  severity: 'P0',
  ruleId: 'R1',
  file: 'AGENTS.md',
  line: 3,
  proof: 'stale pointer',
  edge: '',
}

describe('opus-review auto-repair lands only through the lease gate', () => {
  const blocked = () => ({
    stream: 's',
    branch: 'agents/s',
    model: 'neon',
    exit: 1,
    detail: 'merge-failed',
    merge: { exit: 1, line: OPUS_LINE, summary: OPUS_LINE, opusFindings: [FINDING] },
  })

  /** One opus-review repair round: the worker advances the tip, then the repaired branch tries to land. */
  async function repair(job: Rec, touched: string[]) {
    const dir = tmp()
    const plan = {
      repoRoot: dir,
      baseSha: 'a'.repeat(40),
      mergeLock: join(dir, 'lock'),
      timeoutSec: null,
      pool: 'local',
      jobs: [
        {
          stream: 's',
          mode: 'implement',
          branch: 'agents/s',
          local: { worktree: join(dir, 'wt') },
          ...job,
        },
      ],
    }
    const tips = ['b'.repeat(40), 'c'.repeat(40)]
    const spawned: string[][] = []
    const say: string[] = []
    const out = await dag.repairMergeFailedRow(blocked(), {
      plan,
      attempts: 1,
      env: { KOVO_TMPDIR: join(dir, 'kt'), KOVO_GATE_STATE_DIR: join(dir, 'gate') },
      say: (l: string) => say.push(l),
      git: () => ({ code: 0, stdout: tips.shift() ?? 'f'.repeat(40) }),
      rebaseStream: () => ({ ok: true, conflict: false, note: 'rebased onto main' }),
      landingGate: { touchedFiles: () => touched, overrun: null },
      mergeDeps: {
        exists: () => true,
        spawn: (cmd: string, args: string[]) => {
          spawned.push([cmd, ...args])
          const summary = {
            results: [{ branch: 'agents/s', status: 'MERGED', sha: 'c'.repeat(40) }],
          }
          return { status: 0, stdout: JSON.stringify(summary), stderr: '' }
        },
      },
      dispatchRepair: async () => ({ rows: [{ stream: 's', exit: 0, detail: null, merge: null }] }),
    })
    return { out, spawned, said: say.join('\n') }
  }

  it('a docs-only Gemini repair that commits source is refused before merge-batch.mjs runs', async () => {
    const h = await repair(NEON_DOCS, ['AGENTS.md', 'src/server/x.ts'])
    assert.deepEqual(h.spawned, [], 'merge-batch.mjs never runs for an out-of-lease repair')
    assert.equal(h.out.exit, 1)
    assert.ok(String(h.out.detail).includes('lease-violation'), h.out.detail)
    assert.ok(
      h.said.includes('DAG_LEASE_OVERRUN_REFUSED job=s reason=admission_bound_lease extra=1'),
    )
    assert.ok(h.said.includes('DAG_LEASE_VIOLATION job=s branch=agents/s (preserved; not landed)'))
  })

  it('clean twin: an in-lease docs-only repair still lands through merge-batch.mjs', async () => {
    const h = await repair(NEON_DOCS, ['AGENTS.md', '.agents/rules/x.md'])
    assert.equal(h.out.exit, 0, h.said)
    assert.equal(h.spawned.length, 1)
    assert.ok(h.spawned[0].some(a => a.endsWith('merge-batch.mjs')))
  })

  it('an unleased repair is not gated (no lease, no verdict)', async () => {
    const h = await repair({}, ['src/server/x.ts'])
    assert.equal(h.out.exit, 0, h.said)
    assert.equal(h.spawned.length, 1)
  })
})

/** Two-node DAG (fx, sb) in a temp repo; stub workers go green with a pending merge. */
async function runDag(
  touched: (stream: string, call: number) => string[],
  overrides: Record<string, Rec> = {},
  enqueueStatus = 'LANDED',
) {
  const dir = tmp()
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  writeFileSync(
    join(dir, 'scripts', 'kernel-manifest.json'),
    JSON.stringify({ version: 1, files: [] }),
  )
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const leases: Record<string, string[]> = { fx: ['src/mine/**'], sb: ['src/sib/**'] }
  for (const s of Object.keys(leases)) git('branch', `agents/${s}`)
  const brief = join(dir, 'brief.md')
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const dagFile = join(dir, 'dag.json')
  const nodes = Object.entries(leases).map(([stream, lease]) => ({
    stream,
    promptFile: brief,
    lease,
    ...overrides[stream],
  }))
  writeFileSync(dagFile, JSON.stringify(nodes))
  const landed: string[] = []
  const remerged: string[] = []
  const mergeTrain = {
    async enqueue(branch: string) {
      if (enqueueStatus !== 'LANDED')
        return { exit: 1, status: enqueueStatus, line: `merge-train: ${enqueueStatus} ${branch}` }
      landed.push(branch)
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
    },
    remerge: async (branch: string) => {
      remerged.push(branch)
      return { exit: 0, status: 'LANDED', line: `merge-train: LANDED ${branch}` }
    },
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
    return { jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(dir, 'job.log') })) }
  }
  const calls = new Map<string, number>()
  let err = ''
  const state = join(dir, '.state')
  const code = await kd.runKovoDispatch(['--dag', dagFile], {
    env: {
      ...process.env,
      KOVO_POOL_OFF: '1',
      CI: '',
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
    },
    cwd: dir,
    runBatch,
    mergeTrain,
    redLockFile: join(dir, 'absent-red.lock'),
    leaseTouchedFiles: (q: Rec) => {
      const stream = String(q.branch).replace('agents/', '')
      const n = calls.get(stream) ?? 0
      calls.set(stream, n + 1)
      return touched(stream, n)
    },
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, landed: landed.sort(), remerged: remerged.sort() }
}

describe('blocked-red-main re-merge re-checks the lease', () => {
  it('a branch that left its lease after the first gate is not re-merged', async () => {
    // fx: in lease at the first (enqueue) gate; out of lease once main clears and the re-merge is attempted.
    const touched = (s: string, n: number) =>
      s === 'fx'
        ? n === 0
          ? ['src/mine/a.ts']
          : ['src/mine/a.ts', 'src/server/k.ts']
        : ['src/sib/b.ts']
    const h = await runDag(touched, {}, 'BLOCKED_RED_MAIN')
    assert.notEqual(h.code, 0)
    assert.ok(!h.remerged.includes('agents/fx'), h.err)
    assert.ok(
      h.err.includes('DAG_LEASE_VIOLATION job=fx branch=agents/fx (preserved; not landed)'),
      h.err,
    )
  })

  it('clean twin: an in-lease red-main bounce is re-merged once main clears', async () => {
    const touched = (s: string) => (s === 'fx' ? ['src/mine/a.ts'] : ['src/sib/b.ts'])
    const h = await runDag(touched, {}, 'BLOCKED_RED_MAIN')
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.remerged, ['agents/fx', 'agents/sb'])
  })
})

describe('lease-bound admissions get no ledger exemption', () => {
  const LEDGER = 'scripts/strict-scope-baseline.json'
  const neon = { fx: { ...NEON_DOCS } }

  it('a docs-only Gemini node that rewrites a ratchet ledger is refused at landing', async () => {
    const h = await runDag(s => (s === 'fx' ? ['AGENTS.md', LEDGER] : ['src/sib/b.ts']), neon)
    assert.notEqual(h.code, 0)
    assert.deepEqual(h.landed, ['agents/sb'], h.err)
    assert.ok(
      h.err.includes('DAG_LEASE_OVERRUN_REFUSED job=fx reason=admission_bound_lease extra=1'),
      h.err,
    )
  })

  it('the post-run audit applies the same rule to a lease-bound node', () => {
    const job = { stream: 'fx', mode: 'implement', ...NEON_DOCS }
    const plan = { repoRoot: tmp(), baseSha: 'b', jobs: [{ branch: 'agents/fx' }] }
    const audit = leaseLib.auditNodeLease({ lease: DOCS, job }, plan, () => ['AGENTS.md', LEDGER])
    assert.equal(audit.ok, false)
    assert.deepEqual(audit.outOfLease, [LEDGER])
  })

  it('clean twin: an Opus node keeps the auto-maintained ledger exemption', async () => {
    const h = await runDag(s => (s === 'fx' ? ['src/mine/a.ts', LEDGER] : ['src/sib/b.ts']))
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.landed, ['agents/fx', 'agents/sb'])
    assert.ok(!h.err.includes('DAG_LEASE_'), h.err)
  })
})
