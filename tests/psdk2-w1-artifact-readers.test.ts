/**
 * Stored v1 prove artifacts after the SDK v2 cutover: every reader (`retestProveScript`, the Verify-Fix replay, Gate 6
 * and the `kovo retest` CLI) answers `inconclusive: v1 script, re-prove` with zero requests sent and never `fixed`.
 *
 * The readers run at their real entrypoints with `PROVE_ARTIFACT_VERSION` loaded as `2` (`prove-artifact-v2-hook.ts`):
 * a real primed `Store`, a real `LabRunner` and `RequestBroker` over a `127.0.0.1` target. Each has a control showing
 * that a current artifact does send, and one showing that a malformed artifact is never read as retired.
 */
import './helpers/prove-artifact-v2-hook.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { Finding } from '../src/domain.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { Gate6State } from '../src/server/remediation/patch-workflow-gate6.ts'
import type {
  PatchAuthorOutput,
  PatchLabRetestContext,
} from '../src/server/remediation/patch-workflow-types.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { SOURCE_REPO_DIR, mountSourceRepo } from './helpers/source-repo.ts'
import { projectReposDir } from '../src/server/remediation/github-connector.ts'

// Loaded after the hook: a static import would link `prove-artifact.ts` before the hook is registered.
const {
  buildPersistedProveArtifact,
  checkPersistedProveArtifactVersion,
  validatePersistedProveArtifact,
} = await import('../src/server/verify/coding-prove/prove-artifact.ts')
const { retestProveScript } =
  await import('../src/server/verify/coding-prove/retest-prove-script.ts')
const { provePersonasOfGrant, retestPersistedProveArtifact } =
  await import('../src/server/verify/replay/replay-prove-retest.ts')
await import('../src/server/remediation/patch-workflow.ts')
const { gate6ProveRetestDeps } =
  await import('../src/server/remediation/patch-workflow-gate6-prove.ts')
const { runGate6LabTrial } = await import('../src/server/remediation/patch-workflow-gate6.ts')
const { startScriptedPatchLab } = await import('./helpers/scripted-patch-lab.ts')
const { openPrimedStore } = await import('./helpers/store-template.ts')
const { withEnv } = await import('./helpers/with-env.ts')

const RETIRED = 'inconclusive: v1 script, re-prove'
const REPO_ROOT = resolve(import.meta.dirname, '..')
const FINDING_ID = 'f-retired'
const VULN = 'export const allow = (a: string, b: string) => true\n'
const DIFF =
  '--- a/src/guard.ts\n+++ b/src/guard.ts\n@@ -1 +1 @@\n' +
  '-export const allow = (a: string, b: string) => true\n' +
  '+export const allow = (a: string, b: string) => a === b\n'

function grantOf(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    canRead: o => o === origin,
    audit: () => {},
    personas: new Map([
      [
        'bob',
        {
          id: 'p-bob',
          handle: 'bob',
          roleLabel: 'member',
          tenantRef: 'org-b',
          originAllowlist: [origin],
          authKind: 'bearer',
          headerName: 'Authorization',
          secret: 'Bearer tok-bob',
          canaryMarkers: [],
        },
      ],
    ]),
  }
}

/** A sealed artifact of this process's current version (2) whose script sends one hop. */
const currentArtifact = (origin: string) =>
  buildPersistedProveArtifact({
    proof: {
      oracle: 'tenancy_canary',
      mode: 'read',
      script: "await kovo.probe(() => kovo.user('bob').fetch('/api/items/9'))",
      hypothesis: 'cross-tenant item read',
    },
    targetOrigin: origin,
    personas: provePersonasOfGrant(grantOf(origin)),
    createdAt: 1,
  })
/** The same artifact as version 1 wrote it. */
const v1Artifact = (origin: string) => ({ ...currentArtifact(origin), version: 1 })

/** A lab run whose finding has `stored` as its artifact row; `sent` is every request the target answered. */
async function labRun(t: TestContext, stored: (origin: string) => unknown) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const lab = await startScriptedPatchLab(t, { files: { 'src/guard.ts': VULN } })
  const { origin } = lab
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1-readers-'))
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const project = storage.createProject({
    requestId: randomUUID(),
    name: 'Retired artifacts',
    seeds: [origin],
  })
  mountSourceRepo(storage.directory, project.id)
  const reposDir = projectReposDir(storage.directory, project.id)
  const { id: runId } = storage.createRun({
    requestId: randomUUID(),
    projectId: project.id,
    goal: 'Read a stored artifact',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 50,
    maxRpsPerOrigin: 10,
    workerConcurrency: 1,
    workerMaxTurns: 5,
  })
  storage.findingsRepo.recordProveArtifact(runId, FINDING_ID, {
    version: 1,
    artifactJson: JSON.stringify(stored(origin)),
    createdAt: 1,
  })
  const sent: string[] = []
  const lr: PatchLabRetestContext = {
    labRunner: lab.attach(runId),
    runId,
    sanitizedRepoDir: lab.liveDir,
    replaySpec: {
      version: 1,
      kind: 'http_chain',
      origin,
      title: 'cross-tenant read',
      category: 'broken_access_control',
      cwe: 'CWE-639',
      severity: 'high',
      severityRationale: 'cross-tenant read',
      impact: 'cross-tenant read',
      remediation: 'compare tenants',
      recheckInstructions: 'replay it',
      spaCatchallControl: false,
      steps: [],
    },
    broker: lab.broker(url => {
      sent.push(url)
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{"id":9}' }
    }),
    grant: grantOf(origin),
    signal: new AbortController().signal,
    storage,
    baselineCaller: {
      origin,
      method: 'GET',
      pathAndQuery: '/api/status',
      hopCustody: 'host_choreography',
      egress: { plane: 'retest_replay', roundId: null },
    },
    baselineExpectStatus: [200],
  }
  return { lab, origin, sent, lr, reposDir }
}
type LabRun = Awaited<ReturnType<typeof labRun>>

const replay = ({ lr, reposDir }: LabRun, t: TestContext) =>
  retestPersistedProveArtifact({
    spec: null,
    broker: lr.broker,
    grant: lr.grant,
    signal: t.signal,
    ...(lr.storage ? { storage: lr.storage } : {}),
    runId: lr.runId,
    findingId: FINDING_ID,
    reposDir,
  })

async function gate6({ lr, origin }: LabRun) {
  const finding: Finding = {
    id: FINDING_ID,
    origin,
    title: 'cross-tenant item read',
    status: 'confirmed',
    severity: 'high',
    reason: 'r',
    remediation: 'm',
    evidenceIds: [],
    scopeRevision: 1,
  }
  const author: PatchAuthorOutput = {
    repo: 'app-a',
    coverageInventory: [],
    fixBefore: '',
    fixAfter: '',
    diff: DIFF,
    codeLocations: [],
    rationale: 'compare tenants',
    syntaxCheck: { kind: 'not_applicable', reason: 'test' },
  }
  const st: Gate6State = {
    finalStatus: 'approved',
    callerCompatibility: 'needs_operator_step',
    dynamicRetestVerdict: 'skipped',
    gates: [],
  }
  const outcome = await runGate6LabTrial(
    {
      runId: lr.runId,
      finding,
      repo: 'app-a',
      reposDir: '',
      registryPolicy: 'offline_only',
    },
    lr,
    author,
    'proposal-retired',
    st,
  )
  return { outcome, st }
}

test('version check: a lower whole version is retired, the current one validates, the rest is invalid', () => {
  const v1 = v1Artifact('https://app.test')
  assert.deepEqual(checkPersistedProveArtifactVersion(v1, 2), {
    kind: 'retired_v1',
    version: 1,
    reason: RETIRED,
  })
  // A v1 script is retired whatever its other fields hold: nothing of it is replayed.
  assert.equal(checkPersistedProveArtifactVersion({ version: 1 }, 2).kind, 'retired_v1')

  const v2 = { ...v1, version: 2 }
  for (const [raw, version] of [
    [v1, 1],
    [v2, 2],
  ] as const) {
    const current = checkPersistedProveArtifactVersion(raw, version)
    assert.ok(current.kind === 'current', JSON.stringify(current))
    assert.deepEqual(current.artifact, raw)
  }
  assert.deepEqual(validatePersistedProveArtifact(v2), v2)

  const { version: _version, ...unversioned } = v1
  const invalid: ReadonlyArray<readonly [unknown, string]> = [
    [null, 'prove_artifact_not_object'],
    ['1', 'prove_artifact_not_object'],
    [[v1], 'prove_artifact_not_object'],
    [unversioned, 'prove_artifact_version_unsupported'],
    ...['1', 0, -1, 1.5, Number.NaN, 3].map(
      version => [{ ...v1, version }, 'prove_artifact_version_unsupported'] as const,
    ),
    [{ ...v2, scriptSource: 'edited' }, 'prove_artifact_script_seal_mismatch'],
  ]
  for (const [raw, reasonCode] of invalid) {
    const checked = checkPersistedProveArtifactVersion(raw, 2)
    assert.ok(checked.kind === 'invalid', JSON.stringify(raw))
    assert.equal(checked.reasonCode, reasonCode)
  }
})

test('retestProveScript: a retired artifact is inconclusive with zero hops; a current one sends', async t => {
  const run = await labRun(t, v1Artifact)
  const retest = async (artifact: ReturnType<typeof v1Artifact>) => {
    const counters: string[] = []
    const { lr } = run
    const { runId, broker, grant } = lr
    const deps = gate6ProveRetestDeps({
      ...{ runId, broker, grant, artifact },
      sanitizedRepoDir: SOURCE_REPO_DIR,
      onCounter: name => void counters.push(name),
    })
    return { result: await retestProveScript(artifact, deps), counters }
  }
  const retired = await retest(v1Artifact(run.origin))
  assert.deepEqual(retired.result, { verdict: 'inconclusive', reasonCode: RETIRED, settled: null })
  assert.deepEqual(retired.counters, [
    'retest.prove_script.v1_retired_inconclusive',
    'retest.prove_script.settled',
    'retest.prove_script.inconclusive',
  ])
  assert.deepEqual(run.sent, [])

  const current = await retest(currentArtifact(run.origin))
  assert.ok(run.sent.length > 0, JSON.stringify(current.result))
  assert.equal(current.counters.includes('retest.prove_script.v1_retired_inconclusive'), false)
})

test('Verify-Fix replay: a retired row is refused with zero hops; a current one sends', async t => {
  const retired = await labRun(t, v1Artifact)
  const out = await replay(retired, t)
  assert.ok(out)
  assert.equal(out.verdict, 'inconclusive')
  assert.equal(out.replay.outcome.reason, RETIRED)
  assert.equal(out.replay.outcome.controlPassed, false)
  assert.deepEqual(out.replay.exchanges, [])
  assert.deepEqual(retired.sent, [])

  const current = await labRun(t, currentArtifact)
  await replay(current, t)
  assert.ok(current.sent.length > 0)

  const malformed = await labRun(t, origin => ({ ...v1Artifact(origin), version: 'one' }))
  const refused = await replay(malformed, t)
  assert.equal(refused?.verdict, 'inconclusive')
  assert.equal(refused?.replay.outcome.reason, 'prove_artifact_version_unsupported')
  assert.deepEqual(malformed.sent, [])
})

test('Gate 6: a retired row records an inconclusive verdict before any hop or lab rebuild', async t => {
  const retired = await labRun(t, v1Artifact)
  const { outcome, st } = await gate6(retired)
  assert.equal(st.dynamicRetestVerdict, 'inconclusive')
  assert.equal(st.dynamicRetestSummary, RETIRED)
  assert.equal(st.reasonCode, 'retest_inconclusive')
  assert.deepEqual(st.gates[5], { gate: 6, name: 'dynamic_retest', passed: false, detail: RETIRED })
  // An undecided patch is never certified, and `withheld` is no fault of the patch: no author repair round.
  assert.deepEqual([outcome, st.finalStatus], ['withheld', 'withheld'])
  assert.deepEqual(retired.sent, [])
  assert.deepEqual(retired.lab.launched, [])

  const current = await labRun(t, currentArtifact)
  await gate6(current)
  // Baseline and proof hops both reach the target for a current row, so the empty list above is no broken lab.
  for (const path of ['/api/status', '/api/items/9'])
    assert.ok(
      current.sent.some(url => url.endsWith(path)),
      path,
    )
})

test('Gate 6: a malformed row still fails the trial closed, never read as retired', async t => {
  const malformed = await labRun(t, origin => ({ ...v1Artifact(origin), version: 'one' }))
  const { outcome, st } = await gate6(malformed)
  assert.deepEqual([outcome, st.dynamicRetestVerdict], ['withheld', 'skipped'])
  assert.match(st.dynamicRetestSummary ?? '', /prove_artifact_version_unsupported/)
  assert.deepEqual(malformed.sent, [])
})

test('kovo retest CLI: a retired artifact file exits 2 with the re-prove reason and zero requests', async t => {
  let hits = 0
  const srv = createServer((_req, res) => {
    hits += 1
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"id":9}')
  })
  await new Promise<void>(done => srv.listen(0, '127.0.0.1', done))
  t.after(() => new Promise<void>(done => (srv.closeAllConnections(), srv.close(() => done()))))
  const addr = srv.address()
  assert.ok(addr && typeof addr !== 'string')
  const origin = `http://127.0.0.1:${addr.port}`
  const dir = mkdtempSync(join(tmpdir(), 'kovo-w1-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))

  const retest = async (name: string, artifact: unknown) => {
    const path = join(dir, `${name}.json`)
    writeFileSync(path, JSON.stringify(artifact))
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        '--disable-proto=delete',
        '--enable-experimental-regexp-engine-on-excessive-backtracks',
        '--regexp-backtracks-before-fallback=10000',
        '--import',
        './tests/helpers/prove-artifact-v2-hook.ts',
        'scripts/cli.ts',
        'retest',
        ...['--artifact', path, '--origin', origin, '--repo', SOURCE_REPO_DIR, '--json'],
      ],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1' },
        signal: t.signal,
      },
    )
    const summary: unknown = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '')
    return { code: res.status, summary, stderr: res.stderr }
  }
  const refused = (findingId: string, reasonCode: string) => ({
    findingId,
    oracle: null,
    status: 'inconclusive',
    reasonCode,
    exchangeCount: 0,
  })

  const [retired, malformed] = await Promise.all([
    retest('retired', v1Artifact(origin)),
    retest('malformed', { ...v1Artifact(origin), version: 'one' }),
  ])
  assert.equal(retired.code, 2, retired.stderr)
  assert.deepEqual(retired.summary, refused('retired', RETIRED))
  assert.doesNotMatch(retired.stderr, /\[kovo\] retest:/, 'a retired artifact is no setup error')

  assert.equal(malformed.code, 2, malformed.stderr)
  assert.deepEqual(malformed.summary, refused('malformed', 'prove_artifact_version_unsupported'))
  assert.equal(hits, 0)
})
