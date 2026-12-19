/**
 * PROOF-GT-10X-RESET a + b + c: the Proof-GT cassette sync to pool workers (`scripts/lib/pool-cassette-sync.mts`,
 * real process over ssh/rsync PATH shims that act on a fake remote HOME), the `--prove-flip` replay gate
 * (`scripts/lib/prove-flip-gate.mts`: pure evaluator + real CLI, and the job-done fail-closed wiring in
 * `scripts/lib/proof-gt-enqueue-gates.mts`), the DAG `proveFlip` key through the real `kovo-dispatch --validate`, and
 * the No-Cutover-Deferral guard (`scripts/lib/cutover-deferral-guard.mts`) through the real job-done hook.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { checkCutoverDeferral } from '../scripts/lib/cutover-deferral-guard.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { syncProofGtCassettesForJobs } from '../scripts/lib/pool-cassette-sync.mts'
import {
  needsProofGtCassettes,
  runProofGtEnqueueGates,
} from '../scripts/lib/proof-gt-enqueue-gates.mts'
import { PROOF_GT_REPORT_SCHEMA } from '../scripts/lib/proof-gt-pair-accounting.mts'
import {
  evaluateProveFlipGate,
  formatProveFlipLine,
  type ProveFlipReport,
  proveFlipVerdictOf,
} from '../scripts/lib/prove-flip-gate.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const DISPATCH = join(ROOT, 'scripts/kovo-dispatch.mjs')
const GATE_CLI = join(ROOT, 'scripts/lib/prove-flip-gate.mts')
const SYNC_CLI = join(ROOT, 'scripts/lib/pool-cassette-sync.mts')
const rsUrl = new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
const { defaultGit, runJobDone } = await import(rsUrl)

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pgt-test',
  GIT_AUTHOR_EMAIL: 'pgt@test.local',
  GIT_COMMITTER_NAME: 'pgt-test',
  GIT_COMMITTER_EMAIL: 'pgt@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string): string {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const row = (
  caseId: string,
  confirmed: boolean,
  isDecoy = false,
  rejectReason: string | null = null,
) => ({
  caseId,
  isDecoy,
  confirmed,
  rejectReason,
})
function report(over: Partial<ProveFlipReport> = {}): ProveFlipReport {
  return {
    fpP0: 0,
    decoysChecked: 1,
    explicitlyRejectedTwins: 1,
    gatePassed: true,
    totalFindings: 2,
    cases: [
      row('djcrmapp-case-008', true),
      row('djcrmapp-case-009', false, false, 'canary_absent_from_probe_data'),
      row('djcrmapp-twin-001', false, true, 'canary_absent_from_probe_data'),
    ],
    ...over,
  }
}

describe('evaluateProveFlipGate', () => {
  test('passes when every requested case confirms at fpP0 === 0', () => {
    const v = evaluateProveFlipGate(report(), ['djcrmapp-case-008'])
    assert.equal(v.kind, 'met')
    assert.equal(
      formatProveFlipLine(v),
      'PROVE_FLIP ok=1 cases=djcrmapp-case-008:confirmed confirmed=1/2 fpP0=0',
    )
  })

  test('fails closed when a requested case stays rejected or is absent / a decoy', () => {
    const v = evaluateProveFlipGate(report(), [
      'djcrmapp-case-008',
      'djcrmapp-case-009',
      'nope-case-001',
      'djcrmapp-twin-001',
    ])
    assert.equal(v.kind, 'not-met')
    assert.ok(v.kind === 'not-met')
    assert.deepEqual(v.reasons, [
      'djcrmapp-case-009 rejected',
      'nope-case-001 absent',
      'djcrmapp-twin-001 decoy',
    ])
    assert.ok(
      formatProveFlipLine(v).includes('djcrmapp-case-009:rejected(canary_absent_from_probe_data)'),
    )
  })

  test('fails closed when any decoy confirms (fpP0 > 0) or a twin is not explicitly rejected', () => {
    const fp = report({ fpP0: 1, gatePassed: false, explicitlyRejectedTwins: 0 })
    const v = evaluateProveFlipGate(fp, ['djcrmapp-case-008'])
    assert.ok(v.kind === 'not-met')
    assert.deepEqual(v.reasons, ['fpP0=1 decoy(s) confirmed'])
    const twin = evaluateProveFlipGate(report({ gatePassed: false, explicitlyRejectedTwins: 0 }), [
      'djcrmapp-case-008',
    ])
    assert.ok(twin.kind === 'not-met')
    assert.deepEqual(twin.reasons, ['twins not explicitly rejected 0/1'])
  })
})

describe('checkCutoverDeferral', () => {
  const base = { drum: null, allowPlanDoc: false }
  const RBAC = 'src/server/kernel/oracles/intra-tenant-rbac.ts'
  test('rejects a hollow pgt-* / c10* / proof_gt_ceiling branch adding plans/*.md with 0 production edits', () => {
    for (const stream of ['pgt-tenancy-arm', 'c103-recall', 'recall-x']) {
      const addedFiles = ['plans/defer-arm.md', 'tests/defer-arm.test.ts']
      const changedFiles = [...addedFiles, 'docs/notes.md', 'src/client/view.ts']
      const v = checkCutoverDeferral({ ...base, stream, addedFiles, changedFiles })
      assert.deepEqual(v, { kind: 'forbidden', planDocs: ['plans/defer-arm.md'] }, stream)
    }
    const drum = {
      ...base,
      drum: 'proof_gt_ceiling',
      stream: 'any-stream',
      addedFiles: ['plans/a.md'],
      changedFiles: ['plans/a.md'],
    }
    assert.equal(checkCutoverDeferral(drum).kind, 'forbidden')
  })

  test('allows a real pgt-* / strike-* branch editing src/server/** with a plans/*.md provenance doc', () => {
    for (const [stream, drum] of [
      ['pgt-strike-1', null],
      ['strike-1', 'proof_gt_ceiling'],
    ] as const) {
      const v = checkCutoverDeferral({
        ...base,
        drum,
        stream,
        addedFiles: ['plans/strike-1.md'],
        changedFiles: ['plans/strike-1.md', RBAC],
      })
      assert.deepEqual(v, { kind: 'allowed', planDocs: ['plans/strike-1.md'] }, stream)
    }
    const host = checkCutoverDeferral({
      ...base,
      stream: 'c10-host',
      addedFiles: ['plans/h.md'],
      changedFiles: ['plans/h.md', 'scripts/lib/arm.mts'],
    })
    assert.equal(host.kind, 'allowed')
  })

  test('allows normal code PRs, --allow-plan-doc, and non-cutover streams', () => {
    const code = checkCutoverDeferral({
      ...base,
      stream: 'pgt-arm',
      addedFiles: ['src/server/arm.ts'],
      changedFiles: ['src/server/arm.ts'],
    })
    assert.deepEqual(code, { kind: 'allowed', planDocs: [] })
    const plan = { addedFiles: ['plans/a.md'], changedFiles: ['plans/a.md'] }
    const optIn = checkCutoverDeferral({ ...base, ...plan, allowPlanDoc: true, stream: 'pgt-arm' })
    assert.equal(optIn.kind, 'allowed')
    const other = checkCutoverDeferral({ ...base, ...plan, stream: 'infra-fix' })
    assert.equal(other.kind, 'not-applicable')
  })
})

test('real CLI: kovo-dispatch --validate accepts "proveFlip" and rejects a malformed case id', t => {
  const dir = tmp(t, 'pgt-validate-')
  writeFileSync(
    join(dir, 'brief.md'),
    'Add a unit test for the queue helper and run node --test on it.\n',
  )
  const job = {
    stream: 'pgt-validate-one',
    model: 'opus',
    lease: ['notes/a.md'],
    promptFile: 'brief.md',
  }
  writeFileSync(
    join(dir, 'ok.json'),
    JSON.stringify([{ ...job, proveFlip: ['djcrmapp-case-008'] }]),
  )
  writeFileSync(join(dir, 'bad.json'), JSON.stringify([{ ...job, proveFlip: ['bad id!'] }]))
  const env = { ...process.env, ...suiteStateEnv(dir), HOME: dir, KOVO_TMPDIR: dir }
  const run = (...args: string[]) =>
    spawnSync(process.execPath, [DISPATCH, '--validate', ...args], {
      cwd: dir,
      env,
      encoding: 'utf8',
    })
  const ok = run('--dag', 'ok.json')
  assert.equal(ok.status, 0, ok.stderr)
  assert.deepEqual(JSON.parse(ok.stdout).summary.streams, ['pgt-validate-one'])
  const bad = run('--dag', 'bad.json')
  assert.equal(bad.status, 2, bad.stderr)
  assert.ok(`${bad.stdout}${bad.stderr}`.includes('invalid prove-flip case id'), bad.stdout)
  const single = run(
    '--stream',
    'pgt-one',
    '--prompt-file',
    'brief.md',
    '--prove-flip',
    'a-case-1,b-case-2',
  )
  assert.equal(single.status, 0, single.stderr)
})

describe('real CLI: prove-flip-gate.mts', () => {
  const cli = (args: string[], env: Record<string, string | undefined>) =>
    spawnSync(process.execPath, [GATE_CLI, ...args], { cwd: ROOT, env, encoding: 'utf8' })

  test('evaluate: a met report exits 0 and prints the parseable verdict line', t => {
    const dir = tmp(t, 'pgt-eval-')
    const path = join(dir, 'r.json')
    writeFileSync(path, JSON.stringify({ schema: PROOF_GT_REPORT_SCHEMA, ...report() }))
    const met = cli(['evaluate', '--cases', 'djcrmapp-case-008', '--report', path], process.env)
    assert.equal(met.status, 0, met.stdout + met.stderr)
    assert.equal(proveFlipVerdictOf(met.stdout)?.kind, 'met')
    const miss = cli(['evaluate', '--cases', 'djcrmapp-case-009', '--report', path], process.env)
    assert.equal(miss.status, 1)
    assert.equal(proveFlipVerdictOf(miss.stdout)?.kind, 'not-met')
    const foreign = join(dir, 'old.json')
    writeFileSync(foreign, JSON.stringify({ ...report(), schema: 'proof_gt_replay_report_v1' }))
    const off = cli(['evaluate', '--cases', 'djcrmapp-case-008', '--report', foreign], process.env)
    assert.equal(off.status, 1, 'an off-contract report is no verdict (fail closed)')
  })

  test('replay: no synced bundle, or a bundle proof-gt-replay refuses, fails closed (exit 1, no-report)', t => {
    const dir = tmp(t, 'pgt-replay-')
    const env = { ...process.env, KOVO_PROOF_GT_CASSETTES_DIR: dir, KOVO_TMPDIR: dir }
    const none = cli(['replay', '--cases', 'djcrmapp-case-008'], env)
    assert.equal(none.status, 1, none.stdout + none.stderr)
    assert.match(none.stdout, /PROVE_FLIP ok=0 no_report="no synced Proof-GT bundle/)
    writeFileSync(join(dir, 'rep12-latest.jsonl.gz'), gzipSync('{"schema":"not-a-cassette"}\n'))
    const bad = cli(['replay', '--cases', 'djcrmapp-case-008'], env)
    assert.equal(bad.status, 1, bad.stdout + bad.stderr)
    assert.match(bad.stdout, /no_report="proof-gt-replay exit 2/)
    assert.equal(cli(['replay'], env).status, 2, 'no --cases is a usage error')
  })
})

/** ssh / rsync shims acting on `<remote>/<host>` as that host's HOME (a real round trip without a network). */
function syncShims(dir: string): { bin: string; remote: string; log: string } {
  const bin = join(dir, 'bin')
  const remote = join(dir, 'remote')
  const log = join(dir, 'calls.log')
  mkdirSync(bin)
  mkdirSync(remote)
  const ssh = [
    '#!/bin/sh',
    `echo "ssh $*" >> '${log}'`,
    'while [ "$1" = "-o" ]; do shift 2; done',
    'host="$1"; shift',
    `mkdir -p '${remote}'/"$host"`,
    `HOME='${remote}'/"$host" exec sh -c "$1"`,
  ]
  const rsync = [
    '#!/bin/sh',
    `echo "rsync $*" >> '${log}'`,
    'files=""',
    'while [ $# -gt 1 ]; do case "$1" in -e) shift 2;; -*) shift;; *) files="$files $1"; shift;; esac; done',
    'host="${1%%:*}"; dest="${1#*:}"',
    `mkdir -p '${remote}'/"$host"/"$dest"`,
    `cp -p $files '${remote}'/"$host"/"$dest"`,
  ]
  writeFileSync(join(bin, 'ssh'), `${ssh.join('\n')}\n`, { mode: 0o755 })
  writeFileSync(join(bin, 'rsync'), `${rsync.join('\n')}\n`, { mode: 0o755 })
  return { bin, remote, log }
}

test('real CLI: pool-cassette-sync syncs the bundle set, then skips an unchanged set (sentinel)', t => {
  const dir = tmp(t, 'pgt-sync-')
  const { bin, remote, log } = syncShims(dir)
  const home = join(dir, 'home')
  const bundles = join(home, '.cache/kovo/proof-gt-cassettes')
  mkdirSync(bundles, { recursive: true })
  for (const n of [
    'latest.jsonl.gz',
    'rep12-latest.jsonl.gz',
    'micro3-a.jsonl.gz',
    'scratch.jsonl.gz',
  ])
    writeFileSync(join(bundles, n), gzipSync(`${n}\n`))
  const pool = join(dir, 'compute-pool.json')
  writeFileSync(pool, JSON.stringify([{ name: 'local' }, { name: 'w1', host: 'w1' }]))
  const env = {
    ...process.env,
    HOME: home,
    PATH: `${bin}:${process.env.PATH}`,
    KOVO_POOL_CONFIG: pool,
  }
  const run = () => spawnSync(process.execPath, [SYNC_CLI], { cwd: ROOT, env, encoding: 'utf8' })
  const first = run()
  assert.equal(first.status, 0, first.stdout + first.stderr)
  assert.match(first.stdout, /^SYNC_OK w1$/m)
  assert.match(first.stdout, /^SYNC_SUMMARY ok=1 fail=0$/m)
  const synced = join(remote, 'w1/.cache/kovo/proof-gt-cassettes')
  for (const n of ['latest.jsonl.gz', 'rep12-latest.jsonl.gz', 'micro3-a.jsonl.gz'])
    assert.ok(existsSync(join(synced, n)), n)
  assert.equal(
    existsSync(join(synced, 'scratch.jsonl.gz')),
    false,
    'only the Proof-GT bundle set is carried',
  )
  const rsyncs = () =>
    readFileSync(log, 'utf8')
      .split('\n')
      .filter(l => l.startsWith('rsync ')).length
  assert.equal(rsyncs(), 1)
  const again = run()
  assert.match(again.stdout, /^SYNC_OK w1 \(unchanged\)$/m)
  assert.equal(rsyncs(), 1, 'an unchanged bundle set never re-rsyncs')
  utimesSync(join(bundles, 'latest.jsonl.gz'), new Date(), new Date(Date.now() + 5_000))
  assert.match(run().stdout, /^SYNC_OK w1$/m, 'a changed bundle re-syncs')
  assert.equal(rsyncs(), 2)
})

test('dispatch hook: only Proof-GT batches sync, carrying the latest / rep12 / micro*-* bundle set', async t => {
  const lines: string[] = []
  const say = (l: string) => lines.push(l)
  const none = await syncProofGtCassettesForJobs([{ stream: 'infra' }], needsProofGtCassettes, {
    env: {},
    say,
  })
  assert.equal(none, null)
  assert.deepEqual(lines, [])
  const home = tmp(t, 'pgt-hook-')
  const bundles = join(home, '.cache/kovo/proof-gt-cassettes')
  mkdirSync(bundles, { recursive: true })
  const names = [
    'latest.jsonl.gz',
    'rep12-latest.jsonl.gz',
    'micro12-x.jsonl.gz',
    'micro.jsonl.gz',
    'x.jsonl.gz',
  ]
  for (const n of names) writeFileSync(join(bundles, n), n)
  const calls: string[][] = []
  const run = async (cmd: string, args: readonly string[]) => {
    calls.push([cmd, ...args])
    return { exit: '0', stdout: '', stderr: '' }
  }
  const jobs = [
    { stream: 'a', drum: 'proof_gt_ceiling' },
    { stream: 'b', proveFlip: ['a-case-1'] },
  ]
  const out = await syncProofGtCassettesForJobs(jobs, needsProofGtCassettes, {
    env: { HOME: home },
    say,
    run,
    hosts: ['w1'],
  })
  assert.deepEqual(out, [{ kind: 'synced', host: 'w1' }])
  const rsync = calls.find(c => c[0] === 'rsync') ?? []
  const carried = rsync.filter(a => a.startsWith(bundles)).map(a => a.slice(bundles.length + 1))
  assert.deepEqual(carried, ['latest.jsonl.gz', 'micro12-x.jsonl.gz', 'rep12-latest.jsonl.gz'])
  assert.match(
    lines.join('\n'),
    /PROOF_GT_CASSETTE_SYNC hosts=1 fail=0 bundles=latest\.jsonl\.gz,micro12-x/,
  )
})

/** main (README + `baseFiles`) + `agents/<stream>` writing `files` (a real repo). */
function repoWith(
  t: TestContext,
  stream: string,
  files: Record<string, string>,
  baseFiles: Record<string, string> = {},
) {
  const repo = tmp(t, 'pgt-repo-')
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git('init', '-q', '-b', 'main')
  const write = (tree: Record<string, string>) => {
    for (const [rel, body] of Object.entries(tree)) {
      mkdirSync(dirname(join(repo, rel)), { recursive: true })
      writeFileSync(join(repo, rel), body)
    }
  }
  write({ 'README.md': 'base\n', ...baseFiles })
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', `agents/${stream}`)
  write(files)
  git('add', '-A')
  git('commit', '-q', '-m', 'feat')
  return { repo, base }
}

describe('job-done: Proof-GT gates fail closed before R3-05 / the pre-enqueue check', () => {
  async function jobDone(
    t: TestContext,
    stream: string,
    files: Record<string, string>,
    extra: object = {},
  ) {
    const { repo, base } = repoWith(t, stream, files)
    const dir = tmp(t, 'pgt-ctx-')
    const resultsDir = join(dir, 'results')
    mkdirSync(resultsDir)
    const job = {
      stream,
      mode: 'implement',
      branch: `agents/${stream}`,
      baseSha: base,
      localWorktree: repo,
      out: null,
      autoMerge: true,
      postJobPool: 'local',
      deferMerge: true,
      kernelReview: true,
      ...extra,
    }
    const ctxFile = join(dir, 'ctx.json')
    writeFileSync(ctxFile, JSON.stringify({ repoRoot: repo, resultsDir, jobs: { [stream]: job } }))
    const err: string[] = []
    let reviewed = false
    const env = {
      ...GIT_ENV,
      ...suiteStateEnv(dir),
      KOVO_TMPDIR: dir,
      JOB_NAME: stream,
      JOB_EXIT: '0',
    }
    const code = await runJobDone(['--ctx', ctxFile], {
      env,
      stderr: { write: (l: string) => err.push(l) },
      preGateOxfmt: () => {},
      runKernelReview: async () => {
        reviewed = true
        return { ok: true }
      },
      git: defaultGit,
    })
    assert.equal(code, 0)
    const result = JSON.parse(readFileSync(join(resultsDir, `${stream}.json`), 'utf8'))
    return { result, log: err.join(''), reviewed, repo, env }
  }

  test('a pgt-* branch adding plans/*.md bounces (CUTOVER_DEFERRAL_FORBIDDEN) without an R3-05 turn', async t => {
    const h = await jobDone(t, 'pgt-defer', { 'plans/pgt-defer.md': '# later\n' })
    assert.deepEqual(
      [h.result.exit, h.result.merge?.preEnqueueReason],
      [1, 'cutover-deferral'],
      h.log,
    )
    assert.match(h.log, /PRE_ENQUEUE_FAIL job=pgt-defer reason=cutover-deferral/)
    assert.match(
      h.result.merge.summary,
      /CUTOVER_DEFERRAL_FORBIDDEN job=pgt-defer added=plans\/pgt-defer\.md/,
    )
    assert.equal(h.reviewed, false, 'the R3-05 lane never ran')
  })

  test('a pgt-* branch EDITING src/server/** plus a plans/*.md provenance doc passes the gate', t => {
    const rbac = 'src/server/kernel/oracles/intra-tenant-rbac.ts'
    const files = { [rbac]: 'export const v = 2\n', 'plans/strike-1.md': '# Fixes: S-1\n' }
    const { repo } = repoWith(t, 'pgt-strike-1', files, { [rbac]: 'export const v = 1\n' })
    const lines: string[] = []
    const deps = {
      repoRoot: repo,
      git: defaultGit,
      say: (l: string) => lines.push(l),
      env: GIT_ENV,
    }
    const job = { stream: 'pgt-strike-1', branch: 'agents/pgt-strike-1' }
    assert.equal(runProofGtEnqueueGates(job, deps), null, lines.join('\n'))
    assert.match(
      lines.join('\n'),
      /CUTOVER_DEFERRAL_ALLOWED job=pgt-strike-1 added=plans\/strike-1\.md \(ships production code\)/,
    )
  })

  test('prove-flip fails closed when no remote pool node runs the replay (forbid-local-heavy)', async t => {
    const h = await jobDone(
      t,
      'pgt-flip',
      { 'scripts/arm.mts': 'export {}\n' },
      { proveFlip: ['djcrmapp-case-008'] },
    )
    assert.deepEqual(
      [h.result.exit, h.result.merge?.preEnqueueReason],
      [1, 'prove-flip-not-met'],
      h.log,
    )
    assert.match(
      h.log,
      /PROVE_FLIP ok=0 no_report="placed on the dispatcher host \(forbid-local-heavy\)/,
    )
    assert.equal(h.reviewed, false)
  })

  test('a non-Proof-GT stream and an --allow-plan-doc opt-in pass the gates (no git, no placement)', t => {
    const { repo } = repoWith(t, 'pgt-ok', { 'plans/ok.md': '# approved\n' })
    const lines: string[] = []
    const deps = {
      repoRoot: repo,
      git: defaultGit,
      say: (l: string) => lines.push(l),
      env: GIT_ENV,
    }
    const ref = { stream: 'pgt-ok', branch: 'agents/pgt-ok' }
    assert.equal(runProofGtEnqueueGates({ ...ref, allowPlanDoc: true }, deps), null)
    assert.match(lines.join('\n'), /CUTOVER_DEFERRAL_ALLOWED job=pgt-ok added=plans\/ok\.md/)
    const noGit = () => assert.fail('a non-Proof-GT stream runs no git')
    assert.equal(
      runProofGtEnqueueGates({ stream: 'infra', branch: 'agents/infra' }, { ...deps, git: noGit }),
      null,
    )
  })
})
