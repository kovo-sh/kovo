import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { once } from 'node:events'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { watch } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { gzipSync } from 'node:zlib'
import { ORACLE_LANES, groupRejectedFindings } from '../scripts/proof-gt-cassette-climb.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { REMOTE_JOB_STARTED_MARKER } from '../scripts/lib/remote-job-launch.mts'
import { evaluateIntraTenantRbac } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  captureIntraTenantRbacSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { cassette, MEMBER_FP, OWNER_FP, rbacInput } from './helpers/proof-gt-rbac-cassette.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const CLIMB = 'scripts/proof-gt-cassette-climb.mts'

test('every oracle file and reject bucket belongs to exactly one lane', () => {
  const files = ORACLE_LANES.flatMap(lane => [...lane.oracleFiles])
  const buckets = ORACLE_LANES.flatMap(lane => [...lane.buckets])
  assert.equal(new Set(files).size, files.length)
  assert.equal(new Set(buckets).size, buckets.length)
  for (const file of files) assert.ok(existsSync(join(ROOT, file)), file)
  assert.deepEqual(
    ORACLE_LANES.map(lane => lane.id),
    ['tenancy', 'rbac', 'browser', 'redirect', 'oob', 'protocol'],
  )
  assert.equal(files.length, 7)
  assert.equal(buckets.length, 20)
})

const rejected = (caseId: string, rejectReason: string, isDecoy = false) => ({
  app: 'fixture',
  findingId: `finding-${caseId}`,
  caseId,
  isDecoy,
  verdictKind: 'rejected' as const,
  rejectReason,
})

test('groups current rejected findings by exact reason and ranks lanes by count, then id', () => {
  const browser = rejected('b1', 'xss_no_sink_witness')
  const tenancy = [
    rejected('t1', 'intervening_share_or_grant'),
    rejected('t2', 'baseline_id_invalid'),
  ]
  const rbac = rejected('r1', 'missing_role_restriction_premise')
  const unknown = rejected('unknown', 'unmapped_bucket')
  const rows = [
    rbac,
    tenancy[0]!,
    rejected('decoy', 'missing_role_restriction_premise', true),
    { ...rbac, caseId: 'confirmed', verdictKind: 'confirmed', rejectReason: null } as const,
    {
      ...rbac,
      caseId: 'unreplayable',
      verdictKind: 'unreplayable',
      rejectReason: 'unreplayable:rbac',
    } as const,
    browser,
    unknown,
    tenancy[1]!,
  ]
  const { lanes, unassigned } = groupRejectedFindings(rows, 1)
  const identity = ({ app, findingId, caseId, rejectReason }: ReturnType<typeof rejected>) => ({
    app,
    findingId,
    caseId,
    rejectReason,
  })
  assert.deepEqual(
    lanes.map(({ id, cases }) => [id, cases]),
    [
      ['tenancy', tenancy.map(identity)],
      ['browser', [identity(browser)]],
      ['rbac', [identity(rbac)]],
    ],
  )
  assert.deepEqual(unassigned, [identity(unknown)])
  assert.deepEqual(
    groupRejectedFindings(rows, 2).lanes.map(lane => lane.id),
    ['tenancy'],
  )
  assert.deepEqual(groupRejectedFindings(rows, 3).lanes, [])
})

function loopback(t: TestContext) {
  const scratch = mkdtempSync(join(resolveKovoTmpDir(), 'test-proof-gt-climb-'))
  t.after(() => rmSync(scratch, { recursive: true, force: true }))
  const remoteHome = join(scratch, 'remote-home')
  const remoteTmp = join(remoteHome, 'tmp')
  const ssh = join(scratch, 'ssh')
  mkdirSync(remoteTmp, { recursive: true })
  // Stub SSH at the transport. Run the scheduler's preflight and shipped command using the remote home and
  // scratch, with the existing checkout in place of the remote isolated worktree. No model or target runs.
  writeFileSync(
    ssh,
    `#!/usr/bin/env bash
set -eu
last="\${@: -1}"
export HOME="$TEST_REMOTE_HOME" KOVO_TMPDIR="$TEST_REMOTE_TMP" KOVO_POOL_REMOTE=1
case "$last" in
  *'__KOVO_PREFLIGHT__='*) exec bash -c "$last" ;;
  *'kovo-rescue: no remote CMD_PID'*) exec bash -c "$last" ;;
  *'/job.sh'*)
    source=$(cat)
    cmd=$(awk '/^printf / && index($0, "( set -eu") {emit=1} emit {print} emit && index($0, "/job-cmd.sh") {exit}' <<< "$source")
    test -n "$cmd"
    eval "$cmd"
    file=$(find "$KOVO_TMPDIR" -name job-cmd.sh -print -quit)
    printf '\\n%s1\\n' '${REMOTE_JOB_STARTED_MARKER}' >&2
    cd "$TEST_REPO_ROOT"
    if [ "\${TEST_PAUSE_REPLAY:-0}" = 1 ]; then
      setsid sleep 2 &
      cmd_pid=$!
      echo "$cmd_pid" > "$(dirname "$file")/cmd.pid"
      touch "$KOVO_STATE_DIR/replay-started"
      wait "$cmd_pid" || true
    else
      bash "$file"
    fi
    rm -rf -- "$(dirname "$file")" ;;
  *) echo '0 0 32 137438953472 128849018880 1 1 0 0 536870912000 0 0 0 -1 -1 0 0' ;;
esac
`,
    { mode: 0o700 },
  )
  const env = {
    ...process.env,
    KOVO_STATE_DIR: scratch,
    KOVO_TMPDIR: scratch,
    KOVO_COMPUTE_POOL: JSON.stringify([
      { name: 'cassette-worker', host: 'cassette-worker', layout: { repo: ROOT } },
    ]),
    KOVO_POOL_OFF: '',
    KOVO_POOL_LEASES_OFF: '',
    KOVO_POOL_LEASES_PATH: join(scratch, 'leases.json'),
    KOVO_POOL_EVENTS_PATH: join(scratch, 'pool-events.jsonl'),
    KOVO_SSH_BIN: ssh,
    TEST_REMOTE_HOME: remoteHome,
    TEST_REMOTE_TMP: remoteTmp,
    TEST_REPO_ROOT: ROOT,
  }
  const caller = (args: string[]) =>
    spawnAsync(t, process.execPath, args, { cwd: ROOT, env, signal: t.signal })
  return { caller, env, scratch, remoteHome, remoteTmp }
}

function rejectedRbacBundle(): string {
  const finding = cassette('rbac-miss', false, OWNER_FP)
  const input = { ...rbacInput(), premise: null }
  const snapshot = sanitizeKernelInputSnapshot(
    captureIntraTenantRbacSnapshot(input, evaluateIntraTenantRbac(input)),
  )
  return [{ ...finding, snapshot }, cassette('rbac-twin', true, MEMBER_FP)]
    .map(row => JSON.stringify(row))
    .join('\n')
}

test('remote replay produces a reusable DAG and a brief that pass the real dispatcher validator', async t => {
  const { caller, scratch, remoteHome, remoteTmp } = loopback(t)
  const bundle = join(remoteHome, '.cache/kovo/proof-gt-cassettes/rep12-latest.jsonl.gz')
  const bytes = gzipSync(rejectedRbacBundle())
  mkdirSync(dirname(bundle), { recursive: true })
  writeFileSync(bundle, bytes)
  const dagPath = join(scratch, 'dag.json')
  const planResult = await caller([CLIMB, '--dag', dagPath])
  assert.equal(planResult.status, 0, planResult.stderr)
  const plan = JSON.parse(planResult.stdout)
  assert.equal(plan.node, 'cassette-worker')
  assert.equal(plan.bundle.path, '~/.cache/kovo/proof-gt-cassettes/rep12-latest.jsonl.gz')
  assert.equal(plan.bundle.sha256, createHash('sha256').update(bytes).digest('hex'))
  assert.deepEqual(
    plan.lanes.map(({ id }: { id: string }) => id),
    ['rbac'],
  )
  assert.deepEqual(plan.lanes[0].cases, [
    {
      app: 'app-alpha',
      findingId: 'finding-1',
      caseId: 'rbac-miss',
      rejectReason: 'missing_role_restriction_premise',
    },
  ])
  const dag = JSON.parse(readFileSync(dagPath, 'utf8'))
  assert.deepEqual(dag, plan.dag)
  assert.equal(dag.length, 1)
  const [job] = dag
  assert.equal(job.kernelReview, true)
  assert.equal(job.syncKernelReview, false)
  assert.equal(job.drum, 'proof_gt_ceiling')
  assert.equal(job.priority, 'high')
  assert.ok(job.lease.includes('src/server/kernel/oracles/intra-tenant-rbac.ts'))
  const brief = readFileSync(join(scratch, job.promptFile), 'utf8')
  assert.equal(brief, plan.briefs[job.promptFile])
  assert.match(brief, /rbac-miss/)
  assert.match(brief, /--baseline "\$BASELINE" --fail-on-fp/)
  assert.match(brief, /fpP0 === 0/)
  assert.deepEqual(readdirSync(remoteTmp), [])
  const validate = await caller([
    'scripts/kovo-dispatch.mjs',
    '--dag',
    dagPath,
    '--pool',
    'remote',
    '--validate',
  ])
  assert.equal(validate.status, 0, `${validate.stderr}\n${validate.stdout}`)
})

test('launch fails closed when the replay confirms a clean twin', async t => {
  const { caller, scratch, remoteTmp } = loopback(t)
  const bundle = join(scratch, "bundle with 'quotes'.jsonl")
  writeFileSync(bundle, JSON.stringify(cassette('confirming-decoy', true, OWNER_FP)))
  const result = await caller([CLIMB, '--launch', '--cassettes', bundle])
  assert.equal(result.status, 2)
  assert.match(result.stderr, /fpP0=1 decoy\(s\) confirmed/)
  assert.equal(result.stdout, '')
  assert.deepEqual(readdirSync(remoteTmp), [])
})

test('launch below the lane minimum reports an idle wave without publishing an invalid DAG', async t => {
  const { caller, scratch } = loopback(t)
  const bundle = join(scratch, 'clean.jsonl')
  writeFileSync(bundle, rejectedRbacBundle())
  const dagPath = join(scratch, 'dag.json')
  const result = await caller([
    CLIMB,
    '--launch',
    '--cassettes',
    bundle,
    '--dag',
    dagPath,
    '--min-cases',
    '2',
  ])
  assert.equal(result.status, 0, result.stderr)
  const plan = JSON.parse(result.stdout)
  assert.deepEqual(plan.dag, [])
  assert.equal(plan.dagPath, null)
  assert.ok(!readdirSync(scratch).includes('dag.json'))
})

test(
  'SIGTERM cancels a placed replay and leaves no manifest or remote scratch',
  { timeout: 5_000 },
  async t => {
    const { env, scratch, remoteTmp } = loopback(t)
    const dagPath = join(scratch, 'dag.json')
    const events = watch(scratch, { signal: t.signal })
    const { child } = spawnDisposable(t, process.execPath, [CLIMB, '--dag', dagPath], {
      cwd: ROOT,
      env: { ...env, TEST_PAUSE_REPLAY: '1' },
      stdio: 'ignore',
    })
    const closed = once(child, 'close')
    for await (const event of events) {
      if (event.filename === 'replay-started') break
    }
    assert.ok(child.kill('SIGTERM'))
    assert.deepEqual(await closed, [143, null])
    assert.ok(!readdirSync(scratch).includes('dag.json'))
    assert.deepEqual(readdirSync(remoteTmp), [])
  },
)
