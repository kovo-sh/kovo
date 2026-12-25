/**
 * QA bug hunt 76b419362 (P2): the Prove-a-Flip enqueue gate turned a run that named no verdict (an unplaced / local
 * placement, a remote gate lost to ssh or exiting 75, a `no-report`, an unresolvable branch) into
 * `PRE_ENQUEUE_FAIL reason=prove-flip-not-met`, which job-done wrote as a MERGE_FAILED row (auto-repair re-dispatched
 * the branch for a fault of the pool). Now such a run is a typed `fault`: never prove-flip-not-met, never a
 * MERGE_FAILED row, never landed. A real prove-flip miss (exit 1 with a `not-met` result) still fails; a `met` passes.
 *
 * Real git (a scratch repo sharing this checkout's objects, so the pool serves it) + a pool-scheduler spawn shim at
 * the `pick` / `remote-gate` wire; the job-done half drives the real runJobDone with the gate outcome injected.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  PROVE_FLIP_INFRA_FAULT,
  type ProofGtGateOutcome,
  runProofGtEnqueueGates,
} from '../scripts/lib/proof-gt-enqueue-gates.mts'
import { proveFlipVerdictOf, type ProveFlipVerdict } from '../scripts/lib/prove-flip-gate.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dir = mkdtempSync(join(tmpdir(), 'prove-flip-infra-fault-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const plainEnv = Object.fromEntries(
  Object.entries(process.env).filter(
    ([k]) => !k.startsWith('GIT_') && !/^_?KOVO_/.test(k) && k !== 'CI',
  ),
)
const gitIn = (cwd: string, args: string[], env: Record<string, string | undefined> = plainEnv) =>
  spawnSync('git', args, { cwd, encoding: 'utf8', env })

// A repo sharing this checkout's objects with main at its HEAD and a one-file branch commit on top (plumbing only).
const repo = join(dir, 'repo')
mkdirSync(repo)
const must = (r: SpawnSyncReturns<string>, what: string) => {
  assert.equal(r.status, 0, `${what}: ${r.stderr}`)
  return r.stdout.trim()
}
const commonDir = resolve(ROOT, must(gitIn(ROOT, ['rev-parse', '--git-common-dir']), 'common dir'))
const head = must(gitIn(ROOT, ['rev-parse', 'HEAD']), 'HEAD')
must(gitIn(repo, ['init', '-q', '-b', 'scratch']), 'init')
writeFileSync(join(repo, '.git/objects/info/alternates'), `${join(commonDir, 'objects')}\n`)
must(gitIn(repo, ['update-ref', 'refs/heads/main', head]), 'main')
const idx = { ...plainEnv, GIT_INDEX_FILE: join(dir, 'index') }
must(gitIn(repo, ['read-tree', 'main'], idx), 'read-tree')
const blob = must(
  spawnSync('git', ['hash-object', '-w', '--stdin'], { cwd: repo, encoding: 'utf8', input: 'x\n' }),
  'blob',
)
must(
  gitIn(
    repo,
    ['update-index', '--add', '--cacheinfo', `100644,${blob},docs/prove-flip-fixture.md`],
    idx,
  ),
  'idx',
)
const tree = must(gitIn(repo, ['write-tree'], idx), 'write-tree')
const author = {
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@t',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@t',
}
const tip = must(
  gitIn(repo, ['commit-tree', tree, '-p', 'main', '-m', 'fixture'], { ...plainEnv, ...author }),
  'tip',
)
must(gitIn(repo, ['update-ref', 'refs/heads/agents/s1', tip]), 'branch')

const git = (cwd: string, args: string[]) => {
  const r = gitIn(cwd, args)
  return { code: r.status ?? 128, stdout: r.stdout.trim(), stderr: r.stderr }
}
const state = join(dir, 'state')
mkdirSync(state)
const env = {
  ...plainEnv,
  KOVO_STATE_DIR: state,
  KOVO_GATE_STATE_DIR: state,
  KOVO_TMPDIR: join(dir, 'tmp'),
  KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
  // A pick that never places ends unplaced at once (no multi-second remote wait).
  KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
}

const reply = (stdout: string, status: number | null = 0) =>
  ({ status, stdout, stderr: '', pid: 1, output: [], signal: null }) as SpawnSyncReturns<string>
/** The `PROVE_FLIP_RESULT` line runProveFlipCli prints (round-tripped through the real consumer below). */
const resultLine = (v: ProveFlipVerdict) => `PROVE_FLIP_RESULT ${JSON.stringify(v)}\n`
const NOT_MET: ProveFlipVerdict = {
  kind: 'not-met',
  reasons: ['case-a: rejected (no differential)'],
  cases: [{ caseId: 'case-a', status: 'rejected', rejectReason: 'no differential' }],
  confirmedTotal: 0,
  totalFindings: 1,
  fpP0: 0,
}
const MET: ProveFlipVerdict = {
  kind: 'met',
  cases: [{ caseId: 'case-a', status: 'confirmed', rejectReason: null }],
  confirmedTotal: 1,
  totalFindings: 1,
  fpP0: 0,
}

/** One prove-flip gate run whose remote gate replies `remote` (null: the pool places nothing). */
function gate(remote: SpawnSyncReturns<string> | null, job: Record<string, unknown> = {}) {
  const said: string[] = []
  const calls: string[] = []
  const spawn = (cmd: string, args: string[], opts: Record<string, unknown>) => {
    if (cmd === 'git' || cmd.endsWith('/git'))
      return spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
    const sub = args[1] ?? ''
    calls.push(sub)
    if (sub === 'pick')
      return reply(
        remote
          ? `${JSON.stringify({ action: 'place', node: 'node-a', host: 'node-a', leaseId: 'L1' })}\n`
          : `${JSON.stringify({ action: 'wait', reason: 'pool_unreachable' })}\n`,
      )
    if (sub === 'remote-gate') return remote ?? reply('', 75)
    return reply('{}\n')
  }
  const out = runProofGtEnqueueGates(
    { stream: 's1', branch: 'agents/s1', proveFlip: ['case-a'], ...job },
    { repoRoot: repo, git, say: l => said.push(l), env, spawnSync: spawn, now: () => 0 },
  )
  return { out, said: said.join('\n'), calls }
}

const assertFault = (r: ReturnType<typeof gate>, why: RegExp) => {
  assert.equal(r.out.kind, 'fault', JSON.stringify(r.out))
  assert.match(r.out.kind === 'fault' ? r.out.detail : '', why)
  assert.doesNotMatch(r.said, /PRE_ENQUEUE_FAIL|prove-flip-not-met/)
  assert.match(r.said, /PROVE_FLIP_INFRA_FAULT job=s1 /)
}

test('the result-line fixtures parse through the real prove-flip consumer', () => {
  assert.equal(proveFlipVerdictOf(resultLine(NOT_MET))?.kind, 'not-met')
  assert.equal(proveFlipVerdictOf(resultLine(MET))?.kind, 'met')
})

test('a remote gate that exits 75 (node unreachable / ungraded base) is a fault, never prove-flip-not-met', () => {
  const r = gate(reply('remote-gate: no verdict reason=ssh_lost\n', 75))
  assert.deepEqual(
    r.calls.filter(c => c === 'remote-gate'),
    ['remote-gate'],
  )
  assertFault(r, /^prove-flip: no replay verdict \(remote prove-flip gate on node-a: exit 75/)
})

test('a no-report result (exit 1, no synced bundle) and an off-contract exit 2 are faults', () => {
  const noReport = resultLine({ kind: 'no-report', why: 'no synced bundle' })
  assertFault(gate(reply(noReport, 1)), /exited 1 without a verdict/)
  assertFault(gate(reply(resultLine(NOT_MET), 2)), /exited 2, not a verdict exit/)
})

test('an unplaced pool node, a local placement and an unresolvable branch are faults', () => {
  assertFault(gate(null), /no pool node placed/)
  assertFault(gate(reply('', 0), { postJobPool: 'local' }), /forbid-local-heavy/)
  assertFault(gate(reply('', 0), { branch: 'agents/missing' }), /cannot resolve/)
})

test('a real prove-flip miss still fails prove-flip-not-met; a met run passes', () => {
  const miss = gate(reply(resultLine(NOT_MET), 1))
  assert.equal(miss.out.kind, 'fail', JSON.stringify(miss.out))
  assert.equal(miss.out.kind === 'fail' ? miss.out.failure.reason : '', 'prove-flip-not-met')
  assert.match(miss.said, /PRE_ENQUEUE_FAIL job=s1 reason=prove-flip-not-met/)
  assert.equal(gate(reply(resultLine(MET), 0)).out.kind, 'pass')
})

/** runJobDone on the branch with the Proof-GT outcome injected: the row it writes. */
async function jobDone(outcome: ProofGtGateOutcome) {
  const resultsDir = join(dir, `results-${outcome.kind}`)
  mkdirSync(resultsDir, { recursive: true })
  const ctxFile = join(resultsDir, 'ctx.json')
  const job = {
    stream: 's1',
    mode: 'implement',
    branch: 'agents/s1',
    baseSha: head,
    autoMerge: true,
    deferMerge: true,
    proveFlip: ['case-a'],
  }
  writeFileSync(ctxFile, JSON.stringify({ repoRoot: repo, resultsDir, jobs: { s1: job } }))
  const logFile = join(resultsDir, 'job.log')
  writeFileSync(logFile, '[kovo-dispatch] DONE status=clean exit=0 stream=s1\n')
  const lines: string[] = []
  // kovo-dispatch-results.mjs ships no declarations: the real job-done entry, loaded untyped.
  const results = (await import(
    new URL('../scripts/lib/kovo-dispatch-results.mjs', import.meta.url).href
  )) as {
    runJobDone: (argv: string[], deps: Record<string, unknown>) => Promise<number>
  }
  await results.runJobDone(['--ctx', ctxFile], {
    env: { ...env, JOB_NAME: 's1', JOB_EXIT: '0', JOB_LOG: logFile, JOB_NODE: 'node-a' },
    stderr: { write: (s: string) => void lines.push(s) },
    hostDeliverableGate: () => ({ ok: true }),
    proofGtEnqueueGates: () => outcome,
  })
  return JSON.parse(readFileSync(join(resultsDir, 's1.json'), 'utf8')) as {
    exit: number
    detail: string | null
    merge: unknown
    mergePending?: boolean
  }
}

test('job-done: a prove-flip fault writes no MERGE_FAILED row and never lands', async () => {
  const row = await jobDone({ kind: 'fault', detail: 'prove-flip: no replay verdict (exit 75)' })
  assert.equal(row.exit, 1)
  assert.equal(row.detail, PROVE_FLIP_INFRA_FAULT)
  assert.equal(row.merge, null)
  assert.equal(row.mergePending, undefined)
})

test('job-done: a real prove-flip miss is still the merge-failed row auto-repair routes', async () => {
  const miss = gate(reply(resultLine(NOT_MET), 1)).out
  assert.equal(miss.kind, 'fail')
  const row = await jobDone(miss)
  assert.equal(row.exit, 1)
  assert.equal(row.detail, 'merge-failed')
  assert.match(JSON.stringify(row.merge), /prove-flip-not-met/)
})
