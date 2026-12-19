// REDUCE-COORD-DAG-NOISE (a): merge-train-reconciled shared bookkeeping (generated kernel JSONs + the parity-pin
// registry; the autofix-owned kernel manifest is touched, never leased) may be leased / touched by concurrent jobs of ONE `--dag` run — the pre-launch overlap validator and the
// post-job sibling-collision rule both skip it — while any concurrent `src/**`, script or ordinary test overlap stays
// fail-closed.

import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

type Rec = Record<string, any> // eslint-disable-line @typescript-eslint/no-explicit-any
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const kd = await load('scripts/kovo-dispatch.mjs')
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const overrun = await load('scripts/lib/dispatch-lease-overrun.mts')
const { fileInLease } = await load('scripts/lib/kovo-dispatch-greening.mjs')

const tmp = mkdtempSync(join(tmpdir(), 'kovo-dag-shared-json-'))
after(() => rmSync(tmp, { recursive: true, force: true }))
let seq = 0

const SHARED = [
  'scripts/evidence-view-pending.json',
  'scripts/kernel-manifest.json',
  'tests/kernel-parity-pin.test.ts',
]
/** What a lease may name: the kernel manifest is ENQUEUE_AUTOFIX-owned, so a literal lease entry is refused. */
const LEASED_SHARED = SHARED.filter(f => f !== 'scripts/kernel-manifest.json')
const KERNEL_JOB = { allowKernel: true, kernelReview: true }
const job = (id: string, extra: Rec = {}) => ({ stream: id, promptFile: `${id}.md`, ...extra })
const parse = (list: Rec[]) =>
  dag.parseDagManifest(list, { baseDir: tmp, normalizeJob: kd.normalizeJob })

describe('pre-launch --dag overlap validation', () => {
  it('admits two concurrent C60 jobs sharing the reconciled JSONs + parity-pin registry', () => {
    const nodes = parse([
      job('c60a', { ...KERNEL_JOB, lease: ['src/server/kernel/oracles/a/**', ...LEASED_SHARED] }),
      job('c60b', { ...KERNEL_JOB, lease: ['src/server/kernel/oracles/b/**', ...LEASED_SHARED] }),
    ])
    assert.deepEqual(
      nodes.map((n: Rec) => n.id),
      ['c60a', 'c60b'],
    )
  })

  it('refuses a literal autofix-owned manifest; admits disjoint-prefix r305 pins', () => {
    assert.throws(
      () =>
        parse([
          job('a', { lease: ['scripts/**'] }),
          job('b', { lease: ['./scripts/kernel-manifest.json'] }),
        ]),
      /--dag: job b leases "\.\/scripts\/kernel-manifest\.json": ENQUEUE_AUTOFIX/,
    )
    parse([
      job('a', {
        lease: ['tests/parity/corpus/r305-c60a-*', 'tests/parity/pin-signatures/r305-c60a-*'],
      }),
      job('b', {
        lease: ['tests/parity/corpus/r305-c60b-*', 'tests/parity/pin-signatures/r305-c60b-*'],
      }),
    ])
  })

  it('concurrent src / script / fence-reaching test / pin overlaps launch together; an exclusive side chains them', () => {
    const cases: Array<[string[], string[]]> = [
      [
        ['src/server/kernel/oracles/foo.ts', ...LEASED_SHARED],
        ['src/server/kernel/oracles/foo.ts', ...LEASED_SHARED],
      ],
      [['scripts/**'], ['scripts/*.mts']],
      [['scripts/gen-kernel-manifest.ts'], ['scripts/gen-kernel-manifest.ts']],
      [['tests/*.test.ts'], ['tests/*.test.ts']],
      [['tests/parity/corpus/r305-*'], ['tests/parity/corpus/r305-*']],
      [['scripts/{kernel-manifest.json,x.ts}'], ['scripts/*']],
    ]
    for (const [a, b] of cases) {
      const soft = parse([
        job('a', { ...KERNEL_JOB, lease: a }),
        job('b', { ...KERNEL_JOB, lease: b }),
      ])
      assert.equal(soft[1].leaseWait, undefined, `${a} ~ ${b}: soft hint, no serialization`)
      const excl = [
        job('a', { ...KERNEL_JOB, lease: a }),
        job('b', { ...KERNEL_JOB, lease: b, exclusive: true }),
      ]
      assert.deepEqual(parse(excl)[1].leaseWait, ['a'], `${a} ~ ${b}: exclusive chains`)
    }
  })

  it('the real CLI plans a src overlap into one wave (SOFT_LEASE_OVERLAP_HINT, no worker launched)', () => {
    const dir = join(tmp, `cli${seq++}`)
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'brief.md'), 'Do it.\n')
    const lease = ['src/server/kernel/oracles/foo.ts', ...LEASED_SHARED]
    const list = ['a', 'b'].map(s => ({ stream: s, promptFile: 'brief.md', ...KERNEL_JOB, lease }))
    writeFileSync(join(dir, 'dag.json'), JSON.stringify(list))
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs'),
        '--dag',
        join(dir, 'dag.json'),
        '--dry-run',
      ],
      { cwd: dir, encoding: 'utf8', timeout: 4_000, env: { ...process.env, KOVO_POOL_OFF: '1' } },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /SOFT_LEASE_OVERLAP_HINT jobs=a,b globs="src\/server\/kernel/)
    assert.doesNotMatch(r.stdout, /lease-wait/)
  })
})

/** Two-job DAG run through `runKovoDispatch` with green stub workers; `touched[stream]` is that branch's own diff. */
async function runDag(nodes: Record<string, Rec>, touched: Record<string, string[]>) {
  const dir = join(tmp, `r${seq++}`)
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const git = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
  git('init', '-q', '-b', 'main')
  const manifest = { version: 1, files: ['src/server/kernel/oracles/a/k.ts'] }
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify(manifest))
  git('add', '-A')
  git('commit', '-q', '-m', 'init')
  for (const s of Object.keys(nodes)) git('branch', `agents/${s}`)
  writeFileSync(`${dir}-brief.md`, 'Wire the option through the parser and cover it with a test.\n')
  const list = Object.entries(nodes).map(([stream, n]) => ({
    stream,
    promptFile: `${dir}-brief.md`,
    ...n,
  }))
  writeFileSync(`${dir}-dag.json`, JSON.stringify(list))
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
      const pending = ctx.jobs[name].deferMerge ? { mergePending: true } : {}
      const done = {
        schema: 'kovo.job-done/v1',
        stream: name,
        node: 'local',
        exit: 0,
        detail: null,
      }
      const rest = { out: null, merge: null, worktree: null, handoffPath: null, ...pending }
      writeFileSync(join(ctx.resultsDir, `${name}.json`), JSON.stringify({ ...done, ...rest }))
    }
    return { jobs: opts.jobs.map(j => ({ name: j.name, exit: 0, logPath: join(dir, 'job.log') })) }
  }
  let err = ''
  const state = join(dir, '.state')
  const code = await kd.runKovoDispatch(['--dag', `${dir}-dag.json`], {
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
    leaseTouchedFiles: (q: Rec) => touched[String(q.branch).replace('agents/', '')] ?? [],
    stdout: { write: () => true },
    stderr: { write: (c: string) => ((err += c), true) },
  })
  return { code, err, enqueued: enqueued.sort() }
}

describe('a two-job --dag sharing reconciled files lands both nodes', () => {
  it('concurrent jobs touching the shared files land without sibling_collision', async () => {
    const h = await runDag(
      {
        // The manifest is never leased: the kernel opt-in admits the regenerated copy as a companion.
        c60a: { lease: ['src/server/kernel/oracles/a/**', ...LEASED_SHARED], allowKernel: true },
        c60b: { lease: ['src/server/kernel/oracles/b/**', ...LEASED_SHARED], allowKernel: true },
      },
      {
        c60a: ['src/server/kernel/oracles/a/k.ts', ...SHARED],
        c60b: ['src/server/kernel/oracles/b/k.ts', ...SHARED],
      },
    )
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/c60a', 'agents/c60b'])
    assert.doesNotMatch(h.err, /DAG_LEASE_VIOLATION|sibling_collision/)
  })

  it('a kernel opt-in job overrunning into its sibling-leased parity-pin registry still lands', async () => {
    const h = await runDag(
      {
        fx: { lease: ['src/mine/**'], allowKernel: true },
        sb: { lease: ['src/sib/**', 'tests/kernel-parity-pin.test.ts'] },
      },
      {
        fx: ['src/mine/a.ts', 'tests/kernel-parity-pin.test.ts'],
        sb: ['src/sib/b.ts', 'tests/kernel-parity-pin.test.ts'],
      },
    )
    assert.equal(h.code, 0, h.err)
    assert.deepEqual(h.enqueued, ['agents/fx', 'agents/sb'])
    assert.doesNotMatch(h.err, /sibling_collision/)
  })
})
