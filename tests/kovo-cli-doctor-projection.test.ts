/**
 * `@kovo-sh/cli` projection + doctor contracts:
 *   1. `runData` attaches the server `projectRunFindings` placement to every finding, and `kovo runs` /
 *      `kovo mcp` select exactly the report/SARIF headline set from it (out-of-scope, superseded,
 *      suppressed and merged-duplicate rows never list); rows without it fail closed;
 *   2. Verify Fix is only offered for confirmed rows with a bound replay spec;
 *   3. every MCP fix-brief list cap leaves an explicit omission marker;
 *   4. `kovo doctor` fails closed when a running container cannot be inspected, and checks seccomp,
 *      no-new-privileges and `CapDrop: ALL` on the live kovo container.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { and, desc, eq, inArray, lt, sql } from 'drizzle-orm'
import type { Finding } from '../src/domain.ts'
import { HEADER_POSTURE_CATEGORY, projectRunFindings } from '../src/findings-view.ts'
import {
  attachFindingProjections,
  buildBoundedRunProjection,
} from '../src/server/app/rpc/run-projection.ts'
import {
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  rankScopeAssets,
} from '../src/server/discovery/surface/subdomain-discovery.ts'
import { exportReportSarif } from '../src/server/sarif-export.ts'
import * as tables from '../src/server/storage/schema.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const PKG_SRC = join(import.meta.dirname, '..', 'packages', 'cli', 'src')
const load = (f: string): Promise<any> => import(pathToFileURL(join(PKG_SRC, f)).href)
const fixPrompt = await load('fix-prompt.mjs')
const runsCli = await load('runs.mjs')
const doctor = await load('doctor.mjs')
const stack = await load('stack.mjs')
const { runCli } = await load('cli.mjs')

const ORIGIN = 'http://127.0.0.1:4421'
const FOREIGN = 'http://127.0.0.1:4999'
const DEPS = {
  rankScopeAssets,
  autoAdmitAnchorForOrigin,
  matchesAutoAdmitAnchor,
  tables,
  and,
  desc,
  eq,
  inArray,
  lt,
  sql,
}

async function approvedRun(t: TestContext) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cli-projection-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
    labEnv[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  return { storage, run }
}

function insertFinding(
  storage: Store,
  run: Awaited<ReturnType<typeof approvedRun>>['run'],
  f: Partial<Finding> & { id: string },
) {
  const finding = {
    origin: ORIGIN,
    title: `Finding ${f.id}`,
    status: 'confirmed',
    severity: 'high',
    reason: 'r',
    remediation: 'r',
    // A distinct CWE per row so read-time chain dedupe never folds two fixture rows together.
    category: 'misconfiguration',
    cwe: `CWE-${f.id.length}${f.id.charCodeAt(0)}`,
    evidenceIds: [],
    exchangeIds: ['ex_1'],
    scopeRevision: run.scopeRevision,
    ...f,
  }
  storage.client
    .prepare(`INSERT INTO findings (id, run_id, asset_id, goal_revision, check_id, case_id, finding_kind, source_origins, finding)
      VALUES (?, ?, ?, ?, 'hsts', ?, 'baseline_check', ?, ?)`)
    .run(
      f.id,
      run.id,
      run.candidates[0]!.id,
      run.goalRevision,
      randomUUID(),
      JSON.stringify([finding.origin]),
      JSON.stringify(finding),
    )
}

test('runData projection: CLI/MCP reportable set equals the SARIF headline set', async t => {
  const { storage, run } = await approvedRun(t)
  insertFinding(storage, run, { id: 'in-high', severity: 'high' })
  insertFinding(storage, run, { id: 'in-low', severity: 'low' })
  insertFinding(storage, run, { id: 'oos-critical', origin: FOREIGN, severity: 'critical' })
  insertFinding(storage, run, {
    id: 'dup-critical',
    severity: 'critical',
    supersededByFindingId: 'in-high',
  } as Partial<Finding> & { id: string })
  insertFinding(storage, run, { id: 'lead-critical', status: 'needs_review', severity: 'critical' })
  insertFinding(storage, run, { id: 'fp-high', severity: 'high' })
  storage.findingsRepo.triageFinding('fp-high', { status: 'false_positive' }, { runId: run.id })
  storage.findingsRepo.triageFinding('in-low', { severityOverride: 'critical' }, { runId: run.id })

  const data = buildBoundedRunProjection(storage, run.id, DEPS)
  const byId = Object.fromEntries(data.findings.map(f => [f.id, f.projection]))
  assert.deepEqual(byId['oos-critical'], {
    disposition: 'confirmed',
    effectiveSeverity: 'critical',
    excludedReason: 'out_of_scope',
  })
  assert.equal(byId['dup-critical']!.excludedReason, 'superseded')
  assert.equal(byId['fp-high']!.disposition, 'suppressed')
  assert.equal(
    byId['in-low']!.effectiveSeverity,
    'critical',
    'operator override is the effective severity',
  )

  const sarif = runsCli.sarifReportableFindings(exportReportSarif(storage, run.id).content)
  const wire = JSON.parse(JSON.stringify(data)) // the CLI only ever sees the serialized RPC payload
  const cliReportable = wire.findings.filter(fixPrompt.isReportableFinding)
  const ids = (rows: Array<{ id: string }>) => rows.map(r => r.id).sort()
  assert.deepEqual(ids(cliReportable), ['in-high', 'in-low'])
  assert.deepEqual(ids(cliReportable), ids(sarif), 'MCP default listing == SARIF reportable set')

  const summary = runsCli.summarizeRun(wire)
  assert.deepEqual(ids(summary.verifiedFindings), ids(sarif))
  assert.deepEqual(summary.findings.bySeverity, {
    critical: 1,
    high: 1,
    medium: 0,
    low: 0,
    informational: 0,
  })
  assert.equal(summary.findings.total, 3, 'excluded and suppressed rows never count')
  assert.deepEqual(
    runsCli.summarizeRun(wire, sarif).findings.bySeverity,
    summary.findings.bySeverity,
    'runs inspect == kovo scan',
  )
  assert.equal(runsCli.determineExitCode(sarif, 'critical', 'complete'), 2)
})

test('runData projection: merged chain duplicates never list on their own; rows without it fail closed', () => {
  const chain = {
    origin: ORIGIN,
    title: 'Shared chain',
    status: 'confirmed',
    severity: 'high',
    cwe: 'CWE-639',
    findingKind: 'multi_step_chain',
    evidenceIds: [],
    reason: 'r',
    remediation: 'r',
  }
  const rows = attachFindingProjections(
    [
      { ...chain, id: 'c-1' },
      { ...chain, id: 'c-2', severity: 'critical' },
    ] as unknown as Finding[],
    {},
    [],
  )
  assert.deepEqual(
    rows.map(r => r.projection.excludedReason === null),
    [true, false],
  )
  assert.equal(rows[1]!.projection.excludedReason, 'merged_duplicate')
  assert.equal(rows.filter(fixPrompt.isListedFinding).length, 1)

  assert.throws(
    () => fixPrompt.isReportableFinding({ id: 'raw', status: 'confirmed', severity: 'high' }),
    /no server finding projection/,
  )
  assert.throws(
    () => runsCli.summarizeRun({ findings: [{ id: 'raw', status: 'confirmed' }] }),
    /predates it/,
  )
})

test('runData projection: the surviving chain row is the merged row its disposition describes', () => {
  const chain = {
    origin: ORIGIN,
    title: 'Shared chain',
    severity: 'high',
    cwe: 'CWE-639',
    findingKind: 'multi_step_chain',
    reason: 'r',
    remediation: 'r',
  }
  const raw = [
    { ...chain, id: 'c-1', status: 'pending', evidenceIds: ['e-1'] },
    { ...chain, id: 'c-2', status: 'confirmed', replaySpecId: 'rs-2', evidenceIds: ['e-2'] },
  ] as unknown as Finding[]
  const rows = attachFindingProjections(raw, {}, [])
  const listed = rows.filter(fixPrompt.isListedFinding)
  assert.equal(listed.length, 1)
  const [row] = listed
  assert.equal(row.projection.disposition, 'confirmed')
  assert.equal(row.status, 'confirmed', 'a confirmed placement never ships a pending status field')
  assert.equal(row.replaySpecId, 'rs-2')
  assert.deepEqual([...row.evidenceIds].sort(), ['e-1', 'e-2'])
  const runData = { replaySpecs: [{ id: 'rs-2', findingId: 'c-2', spec: { steps: [] } }] }
  assert.equal(fixPrompt.summarizeFinding(row, runData, 'run-1').replayable, true)
  assert.equal(rows.find(r => r.id === 'c-2')!.projection.excludedReason, 'merged_duplicate')
})

test('runData projection: re-projecting runData rows (UI path) equals projecting the raw rows', () => {
  const gap = (id: string, checkId: string, title: string) => ({
    id,
    origin: ORIGIN,
    title,
    status: 'pending',
    severity: 'low',
    cwe: 'CWE-693',
    findingKind: 'baseline_check',
    check: { id: checkId },
    evidenceIds: [`e-${id}`],
    reason: 'r',
    remediation: 'r',
    scopeRevision: 1,
  })
  const chain = {
    origin: ORIGIN,
    title: 'Shared chain',
    severity: 'high',
    cwe: 'CWE-639',
    findingKind: 'multi_step_chain',
    reason: 'r',
    remediation: 'r',
  }
  const raw = [
    gap('h-1', 'nosniff', 'MIME sniffing protection missing'),
    gap('h-2', 'referrer-policy', 'Referrer-Policy missing'),
    gap('h-3', 'server-disclosure', 'Response discloses server technology details'),
    { ...chain, id: 'c-1', status: 'pending', evidenceIds: ['e-1'] },
    { ...chain, id: 'c-2', status: 'confirmed', replaySpecId: 'rs-2', evidenceIds: ['e-2'] },
  ] as unknown as Finding[]
  const direct = projectRunFindings(raw)
  const reprojected = projectRunFindings(attachFindingProjections(raw, {}, []))
  assert.deepEqual(reprojected.counts, direct.counts)
  const titles = (v: typeof direct) => v.items.map(i => (i.finding as Finding).title).sort()
  assert.deepEqual(titles(reprojected), titles(direct))
  assert.deepEqual(
    titles(reprojected).filter(t => t.startsWith(HEADER_POSTURE_CATEGORY)),
    [`${HEADER_POSTURE_CATEGORY} (3 header gaps)`],
  )
})

const projected = (f: Record<string, unknown>, disposition = 'confirmed') => ({
  ...f,
  projection: { disposition, effectiveSeverity: f.severity, excludedReason: null },
})

test('Verify Fix is offered only for confirmed rows with a bound replay spec', () => {
  const runData = { replaySpecs: [{ id: 'rs-1', findingId: 'f-1', spec: { steps: [] } }] }
  const base = { id: 'f-1', title: 'T', severity: 'high', origin: ORIGIN, reason: 'r' }
  const confirmed = fixPrompt.findingDetail(
    projected({ ...base, status: 'confirmed', replaySpecId: 'rs-1' }),
    runData,
    'run-1',
  )
  assert.equal(confirmed.replayable, true)
  const lead = fixPrompt.findingDetail(
    projected({ ...base, status: 'needs_review', replaySpecId: 'rs-1' }, 'unverified'),
    runData,
    'run-1',
  )
  assert.equal(lead.replayable, false, 'the server rejects retests of non-confirmed rows')
  assert.match(
    fixPrompt.formatFixPrompt(lead),
    /Kovo has not confirmed this finding, so one-click `kovo_verify_fix` is unavailable/,
  )
  const specOnlyByFindingId = fixPrompt.findingDetail(
    projected({ ...base, status: 'confirmed' }),
    runData,
    'run-1',
  )
  assert.equal(specOnlyByFindingId.replayable, false, 'the server requires row.replaySpecId')
})

test('fix brief caps leave explicit omission markers', () => {
  const steps = Array.from({ length: 6 }, (_, i) => ({
    id: `s${i}`,
    role: 'probe',
    request: { origin: ORIGIN, method: 'GET', pathAndQuery: `/s/${i}` },
  }))
  const curl = fixPrompt.redactedCurl({ origin: ORIGIN }, { spec: { steps } }, {})
  assert.match(curl, /# … 2 more step\(s\) omitted/)
  assert.equal((curl.match(/^curl /gm) ?? []).length, 4)

  const cut = fixPrompt.redactValue(Array.from({ length: 53 }, (_, i) => i))
  assert.equal(cut.length, 51)
  assert.deepEqual(cut.at(-1), { omitted: 3 })

  const codeLocations = Array.from({ length: 12 }, (_, i) => ({
    repo: 'acme/app',
    file: `src/f${i}.ts`,
    startLine: 1,
    endLine: 1,
  }))
  const retestRuns = Array.from({ length: 7 }, (_, i) => ({
    id: `r${i}`,
    findingId: 'f-1',
    verdict: 'reproduced',
    summary: 's',
    createdAt: i,
  }))
  const detail = fixPrompt.findingDetail(
    projected({
      id: 'f-1',
      title: 'T',
      severity: 'high',
      status: 'confirmed',
      reason: 'r',
      codeLocations,
    }),
    { retestRuns },
    'run-1',
  )
  assert.equal(detail.codeLocations.length, 10)
  assert.equal(detail.retests.length, 5)
  assert.deepEqual(detail.omitted, { codeLocations: 2, retests: 2 })
  assert.match(fixPrompt.formatFixPrompt(detail), /… 2 more source location\(s\) omitted/)
})

// --- doctor -----------------------------------------------------------------------------------------

const HARDENED_KOVO = {
  Mounts: [{ Source: '/var/lib/docker/volumes/kovo_data/_data', Destination: '/data' }],
  HostConfig: {
    Privileged: false,
    // `docker inspect` inlines a custom seccomp profile's JSON.
    SecurityOpt: [
      'no-new-privileges:true',
      'seccomp={"defaultAction":"SCMP_ACT_ERRNO","syscalls":[]}',
      'apparmor=unconfined',
    ],
    CapDrop: ['ALL'],
  },
}
const PROXY = { Config: { Env: ['EXEC=0'] } }

test('evaluateRuntimeIsolation: fails closed on uninspectable containers and checks seccomp / nnp / CapDrop', () => {
  const run = (kovo: unknown, proxy: unknown = PROXY) =>
    doctor.evaluateRuntimeIsolation({ id: 'k', inspected: kovo }, { id: 'p', inspected: proxy })
  assert.deepEqual(run(HARDENED_KOVO), [])
  assert.deepEqual(run(null), ['cannot inspect running kovo container'])
  assert.deepEqual(run(HARDENED_KOVO, null), ['cannot inspect running docker-proxy container'])
  assert.deepEqual(
    doctor.evaluateRuntimeIsolation({ id: '', inspected: null }, { id: '', inspected: null }),
    [],
    'stopped stack: nothing to inspect',
  )
  const withHost = (patch: Record<string, unknown>) => ({
    ...HARDENED_KOVO,
    HostConfig: { ...HARDENED_KOVO.HostConfig, ...patch },
  })
  assert.deepEqual(
    run(withHost({ SecurityOpt: ['no-new-privileges:true', 'seccomp=unconfined'] })),
    ['running kovo container has no seccomp profile'],
  )
  assert.deepEqual(run(withHost({ SecurityOpt: ['seccomp={"defaultAction":"SCMP_ACT_ERRNO"}'] })), [
    'running kovo container lacks no-new-privileges',
  ])
  assert.deepEqual(run(withHost({ CapDrop: null })), [
    'running kovo container does not drop ALL capabilities',
  ])
  assert.deepEqual(
    run(withHost({ SecurityOpt: null, CapDrop: null })).length,
    3,
    'absent fields fail, never pass',
  )
})

test('kovo doctor: isolation FAILs (never PASSes) when docker inspect fails on a running container', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-doctor-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  stack.materializeStack(home)
  const runner = async (_cmd: string, args: string[]) => {
    const sub =
      args[0] === 'compose' && args[1] === '--project-name'
        ? args.slice(args.lastIndexOf('-f') + 2)
        : args
    if (sub[0] === 'version')
      return {
        code: 0,
        stdout: JSON.stringify({ Server: { Version: '27.3.1', ApiVersion: '1.47' } }),
        stderr: '',
      }
    if (sub[0] === 'info') return { code: 0, stdout: '27.3.1\n', stderr: '' }
    if (sub[0] === 'compose' && sub[1] === 'version')
      return { code: 0, stdout: 'v2.29.1\n', stderr: '' }
    if (sub[0] === 'ps')
      return { code: 0, stdout: sub[2] === 'kovo' ? 'kovoid\n' : 'proxyid\n', stderr: '' }
    if (sub[0] === 'config') {
      const model = {
        services: {
          kovo: { security_opt: ['seccomp=./docker/chromium-seccomp.json'], volumes: [] },
          'docker-proxy': { environment: { EXEC: '0' } },
        },
      }
      return { code: 0, stdout: JSON.stringify(model), stderr: '' }
    }
    if (sub[0] === 'inspect')
      return { code: 1, stdout: '', stderr: 'Error response from daemon: permission denied' }
    return { code: 0, stdout: 'sha256:abc\n', stderr: '' }
  }
  let stdout = ''
  const code = await runCli(['doctor', '--dir', home, '--json'], {
    env: {},
    homedir: home,
    sleep: async () => {},
    pollMs: 1,
    nodeVersion: '24.1.0',
    runner,
    request: async () => ({ status: 200, headers: {}, text: 'ok' }),
    readTextFile: (path: string) => {
      throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
    },
    stdout: (s: string) => {
      stdout += s
    },
    stderr: () => {},
  })
  const isolation = JSON.parse(stdout).checks.find((c: { id: string }) => c.id === 'isolation')
  assert.equal(code, 1)
  assert.equal(isolation.status, 'FAIL')
  assert.match(
    isolation.detail,
    /cannot inspect running kovo container; cannot inspect running docker-proxy container/,
  )
})
