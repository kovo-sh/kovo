/**
 * Async R3-05 kernel lane admission + hook-less recovery gates + bounded cassette-sync transport:
 *  - `admitKernelLaneHead`: a tip past the attested head only by `Post-review: pending <id>` bookkeeping (identical
 *    tree) enqueues; a code edit after attestation, a merge, an untrailered commit, or no attestation fails closed;
 *  - real `runKovoDispatch` hook-less recovery of a kernel-lane tip re-runs the post-merge lane and enqueues the
 *    stamped head (never `attested=null`), while a code edit after that lane's head is MERGE_REFUSED_UNATTESTED;
 *  - `recoveredHookGuard` runs the Proof-GT enqueue gates (prove-flip + cutover deferral) on recovered tips;
 *  - `pool-cassette-sync` passes bounded ssh / rsync timeouts and reports a killed transport as exit=timeout.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { syncProofGtCassettesForJobs } from '../scripts/lib/pool-cassette-sync.mts'

type Rec = Record<string, any>
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(ROOT, rel)).href)) as Rec
const { admitKernelLaneHead, recoveredHookGuard } = await load(
  'scripts/lib/kovo-dispatch-recovered-attest.mts',
)
const { defaultGit } = await load('scripts/lib/kovo-dispatch-results.mjs')
const cli = (await import(pathToFileURL(join(ROOT, 'scripts/kovo-dispatch.mjs')).href)) as Rec
const SYNC_CLI = join(ROOT, 'scripts/lib/pool-cassette-sync.mts')
const STAMP = 'chore(r305): stamp\n\nPost-review: pending r305-rec-0123456789ab\n'

function repo(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'async-attest-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'repo')
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  const g = (...a: string[]) =>
    execFileSync('git', ['-C', dir, '-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      encoding: 'utf8',
    }).trim()
  g('init', '-q', '-b', 'main')
  writeFileSync(join(dir, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  const kernel = 'src/server/kernel/oracle.ts'
  writeFileSync(join(dir, 'scripts', 'kernel-manifest.json'), JSON.stringify({ files: [kernel] }))
  mkdirSync(join(dir, dirname(kernel)), { recursive: true })
  writeFileSync(join(dir, kernel), 'export const verdict = 0\n')
  g('add', '-A')
  g('commit', '-q', '-m', 'init')
  g('branch', 'agents/rec')
  const edit = (file: string, body: string, msg = 'edit') => {
    mkdirSync(join(dir, dirname(file)), { recursive: true })
    writeFileSync(join(dir, file), body)
    g('add', '-A')
    g('commit', '-q', '-m', msg)
    return g('rev-parse', 'HEAD')
  }
  return { root, dir, g, edit }
}

test('admitKernelLaneHead: Post-review bookkeeping carries the attestation; any code byte fails closed', t => {
  const r = repo(t)
  const deps = { repoRoot: r.dir, git: defaultGit }
  const attested = r.edit('src/a.ts', 'export const a = 1\n')
  assert.deepEqual(admitKernelLaneHead({ attestedHead: attested, sha: attested }, deps), {
    ok: true,
    carried: [],
  })
  assert.equal(admitKernelLaneHead({ attestedHead: null, sha: attested }, deps).ok, false)
  r.g('commit', '-q', '--allow-empty', '-m', STAMP)
  const stamped = r.g('rev-parse', 'HEAD')
  assert.deepEqual(admitKernelLaneHead({ attestedHead: attested, sha: stamped }, deps), {
    ok: true,
    carried: [stamped],
  })
  // A real code edit after attestation never rides the carry (tree changed), even with the trailer.
  const smuggled = r.edit('src/a.ts', 'export const a = 2\n', STAMP)
  const refused = admitKernelLaneHead({ attestedHead: attested, sha: smuggled }, deps)
  assert.equal(refused.ok, false)
  assert.match((refused as Rec).reason, /tree changed/)
  // An empty commit without a concrete Post-review trailer is not bookkeeping.
  r.g('reset', '-q', '--hard', attested)
  r.g('commit', '-q', '--allow-empty', '-m', 'chore: empty\n\nPost-review: pending tbd\n')
  const bad = admitKernelLaneHead({ attestedHead: attested, sha: r.g('rev-parse', 'HEAD') }, deps)
  assert.match((bad as Rec).reason, /non-bookkeeping commit/)
  // A tip that does not descend from the attested head never carries.
  const off = admitKernelLaneHead(
    { attestedHead: attested, sha: r.g('rev-parse', `${attested}^`) },
    deps,
  )
  assert.match((off as Rec).reason, /does not descend/)
})

async function dispatchHookless(r: ReturnType<typeof repo>, args: string[], gates: Rec) {
  const brief = join(r.root, 'brief.md')
  writeFileSync(brief, 'do the thing\n')
  const state = join(r.root, 'state')
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const enqueued: string[] = []
  let err = ''
  const code = await cli.runKovoDispatch(
    ['--stream', 'rec', '--prompt-file', brief, '--auto-merge', '--pool', 'local', ...args],
    {
      cwd: r.dir,
      env,
      loadPoolConfig: () => [],
      recoveryGates: gates,
      // The worker's commit lands on agents/rec; its job-done hook died without a result file.
      runBatch: async (opts: Rec) => {
        r.g('checkout', '-q', 'agents/rec')
        r.edit('src/feature.ts', 'export const f = 1\n', 'worker edit')
        return {
          jobs: opts.jobs.map((j: Rec) => ({
            name: j.name,
            exit: 0,
            node: 'kovo-worker-3',
            logPath: join(r.root, 'none.log'),
            endedAt: 1,
          })),
        }
      },
      mergeTrain: {
        enqueue: async (branch: string) => (
          enqueued.push(branch),
          { exit: 0, status: 'MERGED', line: `merge-train: MERGED ${branch}` }
        ),
        resume: () => null,
      },
      stdout: { write: () => true },
      stderr: { write: (c: string) => ((err += c), true) },
    },
  )
  return { code, err, enqueued }
}

test('hook-less kernel-lane tip: the re-run post-merge lane stamps and enqueues (never attested=null)', async t => {
  const r = repo(t)
  const lanes: Rec[] = []
  const postMergeLane = (job: Rec) => {
    lanes.push(job)
    r.g('commit', '-q', '--allow-empty', '-m', STAMP) // the lane's own bookkeeping commit
    return { ok: true, head: r.g('rev-parse', 'HEAD'), kernelFiles: [], postReviewId: 'x' }
  }
  const out = await dispatchHookless(r, ['--kernel-review'], { postMergeLane })
  assert.equal(lanes.length, 1, out.err)
  assert.equal(lanes[0]!.kernelLane, true)
  assert.doesNotMatch(out.err, /MERGE_REFUSED_UNATTESTED/)
  assert.deepEqual(out.enqueued, ['agents/rec'], out.err)
  assert.equal(out.code, 0, out.err)
})

test('hook-less kernel-lane tip: a code edit past the lane head stays MERGE_REFUSED_UNATTESTED', async t => {
  const r = repo(t)
  const postMergeLane = () => {
    const head = r.g('rev-parse', 'HEAD')
    r.edit('src/feature.ts', 'export const f = 2 // after attestation\n', STAMP)
    return { ok: true, head, kernelFiles: [], postReviewId: null }
  }
  const out = await dispatchHookless(r, ['--kernel-review'], { postMergeLane })
  assert.match(out.err, /MERGE_REFUSED_UNATTESTED job=rec .*reason="tree changed/)
  assert.deepEqual(out.enqueued, [])
  assert.equal(out.code, 1)
})

test('hook-less recovery runs the Proof-GT gates: a prove-flip tip that fails is refused', async t => {
  const r = repo(t)
  const seen: Rec[] = []
  const proofGtGates = (job: Rec) => (
    seen.push(job),
    { ok: false, reason: 'prove-flip-not-met', detail: 'not met' }
  )
  const out = await dispatchHookless(r, ['--prove-flip', 'a-vuln-1'], { proofGtGates })
  assert.deepEqual(seen[0]?.proveFlip, ['a-vuln-1'], out.err)
  assert.match(
    out.err,
    /JOB_DONE_HOOK_RECOVERY_REFUSED job=rec branch=agents\/rec detail=PRE_ENQUEUE_FAIL reason=prove-flip-not-met/,
  )
  assert.deepEqual(out.enqueued, [])
  assert.equal(out.code, 1)
})

test('recoveredHookGuard: the real cutover-deferral guard refuses a recovered plans/*.md deferral', t => {
  const r = repo(t)
  r.g('checkout', '-q', '-b', 'agents/pgt-x', 'main')
  r.edit('plans/deferred.md', '# later\n', 'defer')
  r.g('checkout', '-q', 'main')
  const lines: string[] = []
  const rec = { stream: 'pgt-x', branch: 'agents/pgt-x', autoMerge: true, mode: 'implement' }
  const deps = { repoRoot: r.dir, say: (l: string) => lines.push(l), env: {}, git: defaultGit }
  const out = recoveredHookGuard(rec, deps)
  assert.equal(out.exit, 1, lines.join('\n'))
  assert.equal(out.detail, 'PRE_ENQUEUE_FAIL reason=cutover-deferral')
  assert.equal(out.attestedHead, null)
  const allowed = recoveredHookGuard({ ...rec, allowPlanDoc: true }, deps)
  assert.equal(allowed.exit, 0, lines.join('\n'))
})

test('pool-cassette-sync: real CLI passes bounded ssh / rsync timeouts', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cassette-timeout-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = join(dir, 'bin')
  const log = join(dir, 'calls.log')
  mkdirSync(bin)
  // ssh fails the probe at once (no network); the argv it got is the contract under test.
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\necho "ssh $*" >> '${log}'\nexit 255\n`, {
    mode: 0o755,
  })
  const bundle = join(dir, 'latest.jsonl.gz')
  writeFileSync(bundle, 'x')
  const pool = join(dir, 'compute-pool.json')
  writeFileSync(pool, JSON.stringify([{ name: 'local' }, { name: 'w1', host: 'w1' }]))
  const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, KOVO_POOL_CONFIG: pool }
  delete (env as Rec).KOVO_SSH_CONNECT_TIMEOUT
  delete (env as Rec).KOVO_SSH_BIN
  const res = spawnSync(process.execPath, [SYNC_CLI, bundle], { cwd: ROOT, env, encoding: 'utf8' })
  assert.equal(res.status, 1, res.stdout + res.stderr)
  assert.match(res.stdout, /^SYNC_FAIL w1 step=probe exit=255$/m)
  const ssh = readFileSync(log, 'utf8')
  for (const opt of ['ConnectTimeout=10', 'ServerAliveInterval=15', 'ServerAliveCountMax=2'])
    assert.ok(ssh.includes(`-o ${opt}`), `${opt} in ${ssh}`)
})

test('pool-cassette-sync: every transport child is wall-bounded; a killed one is exit=timeout', async t => {
  const home = mkdtempSync(join(tmpdir(), 'cassette-wall-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const bundles = join(home, '.cache/kovo/proof-gt-cassettes')
  mkdirSync(bundles, { recursive: true })
  writeFileSync(join(bundles, 'latest.jsonl.gz'), 'x')
  const calls: { cmd: string; args: readonly string[]; timeoutMs: number }[] = []
  const lines: string[] = []
  const run = async (cmd: string, args: readonly string[], timeoutMs: number) => {
    calls.push({ cmd, args, timeoutMs })
    return cmd === 'rsync'
      ? { exit: 'timeout', stdout: '', stderr: '' }
      : { exit: '0', stdout: '', stderr: '' }
  }
  const jobs = [{ stream: 'a', proveFlip: ['a-vuln-1'] }]
  const out = await syncProofGtCassettesForJobs(jobs, () => true, {
    env: { HOME: home },
    say: l => lines.push(l),
    run,
    hosts: ['w1'],
  })
  assert.deepEqual(
    out?.map(o => [o.kind, 'step' in o ? o.step : '', 'exit' in o ? o.exit : '']),
    [['failed', 'rsync', 'timeout']],
  )
  assert.match(lines.join('\n'), /PROOF_GT_CASSETTE_SYNC_FAIL w1 step=rsync exit=timeout/)
  const [probe, rsync] = calls
  assert.equal(probe!.timeoutMs, 60_000)
  assert.ok(rsync!.args.includes('--timeout=30'), rsync!.args.join(' '))
  assert.ok(rsync!.timeoutMs > 0 && Number.isFinite(rsync!.timeoutMs))
})
