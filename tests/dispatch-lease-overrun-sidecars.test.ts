// Additive-sidecar DAG lease overruns (COORD-NOISE d): a green, PRE_ENQUEUE_CHECK-passed leased node that ADDS
// per-ID sidecars (parity corpus / pin signatures, plans/*.md, *.test.ts) outside its lease auto-enqueues even when
// a sibling's lease globs the shared sidecar directory; exact collisions, kernel, agent-doc and bench-ledger
// overruns stay fail-closed DAG_LEASE_VIOLATION.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  classifyLeaseOverrun,
  createDagLeaseLedger,
  isPerIdSidecarPath,
} from '../scripts/lib/dispatch-lease-overrun.mts'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const kd = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')).href
)) as Rec

const tmp = mkdtempSync(join(tmpdir(), 'kovo-lease-sidecar-test-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0

/** A shared census-style test present at base (fixture name: real repo path literals are impact-graph edges). */
const CENSUS = 'tests/fixture-shared-site-census.test.ts'
const UNWIRED = 'scripts/unwired-baseline.json'
/** Files present at the plan base (everything else a branch touches is added by it). */
const BASE_FILES: Record<string, string> = {
  'scripts/kernel-manifest.json': JSON.stringify({ version: 1, files: ['src/server/core/k.ts'] }),
  [CENSUS]: '// census\n',
  [UNWIRED]: '{}\n',
}
const KERNEL_LANE = { allowKernel: true, kernelReview: true }

/** Two-node leased DAG (fx, sb) in a temp git repo; `nodes[stream]` is that node's lease + opt-ins. */
function fixture(nodes: Record<string, Rec>) {
  const dir = join(tmp, `r${seq++}`)
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  mkdirSync(dir, { recursive: true })
  git('init', '-q', '-b', 'main')
  for (const [rel, body] of Object.entries(BASE_FILES)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  const brief = `${dir}-brief.md`
  writeFileSync(brief, 'Wire the option through the parser and cover it with a test.\n')
  const dag = `${dir}-dag.json`
  const json = Object.entries(nodes).map(([stream, n]) => ({ stream, promptFile: brief, ...n }))
  for (const stream of Object.keys(nodes)) git('branch', `agents/${stream}`)
  writeFileSync(dag, JSON.stringify(json))
  return { dir, dag }
}

/** Run the DAG: stub workers go green with a pending merge; `touched[stream]` is that branch's own diff. */
async function run(nodes: Record<string, Rec>, touched: Record<string, string[]>) {
  const f = fixture(nodes)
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
  const code = await kd.runKovoDispatch(['--dag', f.dag], {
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

const AUTO = (files: string[]) =>
  `DAG_LEASE_OVERRUN_AUTO_ENQUEUED job=fx extra=${files.length} files=${[...files].sort().join(',')}`
const VIOLATION = (reason: string) =>
  new RegExp(
    `DAG_LEASE_VIOLATION job=fx branch=agents/fx \\(preserved; not landed\\) reason=${reason}`,
  )

function assertLanded(h: Awaited<ReturnType<typeof run>>, extra: string[]) {
  assert.equal(h.code, 0, h.err)
  assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'], h.err)
  assert.ok(h.err.includes(AUTO(extra)), h.err)
  assert.doesNotMatch(
    h.err,
    /DAG_LEASE_VIOLATION/,
    'the post-run audit honors the accepted overrun',
  )
}

function assertRefused(h: Awaited<ReturnType<typeof run>>, reason: string) {
  assert.notEqual(h.code, 0, h.err)
  assert.deepEqual(h.enqueued, ['agents/sb'], h.err)
  assert.match(h.err, VIOLATION(reason))
  assert.doesNotMatch(h.err, /DAG_LEASE_OVERRUN_AUTO_ENQUEUED job=fx/)
}

describe('additive sidecar overruns auto-enqueue (kovo-dispatch --dag)', () => {
  it('a kernel branch whose reviewer added parity pins + a plan lands despite sibling dir globs', async () => {
    const extra = [
      'tests/parity/corpus/r305-foo-fp.json',
      'tests/parity/pin-signatures/r305-foo-fp.json',
      'plans/FOO.md',
    ]
    const h = await run(
      {
        fx: { lease: ['src/server/kernel/oracle.ts'], ...KERNEL_LANE },
        sb: { lease: ['src/sib/**', 'tests/parity/**', 'plans/**'] },
      },
      { fx: ['src/server/kernel/oracle.ts', ...extra], sb: ['src/sib/b.ts'] },
    )
    assertLanded(h, extra)
  })

  it('a new test + a non-colliding shared census edit land; a sibling-globbed census edit does not', async () => {
    const extra = ['tests/foo.test.ts', CENSUS]
    const fx = { lease: ['src/mine/**'] }
    const clean = await run(
      { fx, sb: { lease: ['src/sib/**', 'tests/sib-*.test.ts'] } },
      { fx: ['src/mine/a.ts', ...extra], sb: ['src/sib/b.ts'] },
    )
    assertLanded(clean, extra)
    const globbed = { fx, sb: { lease: ['src/sib/**', 'tests/**'] } }
    const newOnly = await run(globbed, { fx: ['src/mine/a.ts', 'tests/foo.test.ts'], sb: [] })
    assertLanded(newOnly, ['tests/foo.test.ts'])
    const census = await run(globbed, { fx: ['src/mine/a.ts', ...extra], sb: [] })
    assertRefused(census, 'sibling_collision')
  })

  it('an additive unwired-baseline update lands unless a sibling leases or touched it', async () => {
    const fx = { lease: ['src/mine/**'] }
    const sb = { lease: ['src/sib/**'] }
    assertLanded(await run({ fx, sb }, { fx: ['src/mine/a.ts', UNWIRED], sb: [] }), [UNWIRED])
    const leased = { fx, sb: { lease: ['src/sib/**', 'scripts/*.json'] } }
    assertRefused(
      await run(leased, { fx: ['src/mine/a.ts', UNWIRED], sb: [] }),
      'sibling_collision',
    )
  })
})

describe('sidecar overruns stay fail-closed on real conflicts', () => {
  it('two nodes adding the same pin: exactly one lands, the other is a sibling_collision', async () => {
    const pin = 'tests/parity/corpus/r305-same.json'
    const h = await run(
      { fx: { lease: ['src/mine/**'] }, sb: { lease: ['src/sib/**'] } },
      { fx: ['src/mine/a.ts', pin], sb: ['src/sib/b.ts', pin] },
    )
    assert.notEqual(h.code, 0)
    assert.equal(h.enqueued.length, 1, h.err)
    assert.equal((h.err.match(/DAG_LEASE_OVERRUN_AUTO_ENQUEUED/g) ?? []).length, 1)
    assert.match(h.err, /DAG_LEASE_VIOLATION job=(fx|sb) .*reason=sibling_collision/)
  })

  it('a sibling lease naming the exact added sidecar path is a sibling_collision', async () => {
    const pin = 'tests/parity/pin-signatures/r305-foo-fp.json'
    const h = await run(
      { fx: { lease: ['src/mine/**'] }, sb: { lease: ['src/sib/**', pin] } },
      { fx: ['src/mine/a.ts', pin], sb: [] },
    )
    assertRefused(h, 'sibling_collision')
  })

  it('unleased .agents/**, kernel oracle and bench-ledger edits fail closed', async () => {
    const nodes = { fx: { lease: ['src/mine/**'] }, sb: { lease: ['src/sib/**'] } }
    const cases: Array<[string, string]> = [
      ['.agents/rules/x.md', 'agent_docs_file'],
      ['src/server/kernel/oracle.ts', 'kernel_file'],
      ['src/server/core/k.ts', 'kernel_file'],
      ['benchmarks/results/kovo-bench-ledger.jsonl', 'bench_ledger_file'],
    ]
    for (const [file, reason] of cases) {
      const h = await run(nodes, { fx: ['src/mine/a.ts', 'plans/FOO.md', file], sb: [] })
      assertRefused(h, reason)
    }
  })
})

describe('classifyLeaseOverrun additive-sidecar rule', () => {
  const inLease = (f: string, lease: readonly string[]) =>
    lease.some(g => f.startsWith(g.replace('**', '')))
  const base = {
    stream: 'a',
    siblings: [{ stream: 'b', lease: ['tests/**', 'plans/**'] }],
    kernelFiles: [],
    kernelCleared: false,
    inLease,
  }

  it('only files ADDED at base and of the per-ID sidecar class escape a sibling glob', () => {
    const files = ['tests/parity/corpus/x.json', 'plans/X.md', 'tests/a/b.test.mts']
    for (const f of files) assert.ok(isPerIdSidecarPath(f), f)
    const ledger = createDagLeaseLedger()
    const added = new Set(files)
    assert.deepEqual(classifyLeaseOverrun({ ...base, ledger, outOfLease: files, added }), {
      ok: true,
      files,
    })
    const modified = classifyLeaseOverrun({ ...base, ledger, outOfLease: files, added: new Set() })
    assert.deepEqual(modified, { ok: false, reasons: ['sibling_collision'] })
    const notSidecar = ['tests/fixtures/x.json']
    assert.equal(isPerIdSidecarPath(notSidecar[0]!), false)
    const r = classifyLeaseOverrun({
      ...base,
      ledger,
      outOfLease: notSidecar,
      added: new Set(notSidecar),
    })
    assert.deepEqual(r, { ok: false, reasons: ['sibling_collision'] })
  })
})
