/**
 * `scripts/flash-gauntlet.mts --freeze-from` (case freezer, `scripts/lib/flash-gauntlet/case-freezer.mts`): `$0`,
 * 127.0.0.1 only, no Docker, no LLM. Every freeze writes into a scratch `--cases-dir` (never the shipped
 * `scripts/lib/flash-gauntlet/cases/`, whose exact count `tests/flash-gauntlet-case-coverage.test.ts` pins).
 *
 * 1. Real process: a live-miss summary freezes into a `pair` case module that auto-discovery loads, with every input
 *    label dropped (synthetic personas only).
 * 2. A review-P0 summary freezes into a `pair`; a decoy-only P0 freezes into a `negative_control`.
 * 3. Fail closed, zero files: a disclosure id (OSS-leak check), a benchmark blueprint route (fixture contamination), a
 *    private target name (`--private-targets`), and a malformed summary.
 * 4. `--dry-run` prints the source and the hygiene / smoke verdict, writing nothing.
 * 5. The frozen cases run through `runGauntlet({ mode: 'smoke', casesDir })`: gate pass, `$0`, 0 clean-twin FP.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { deriveFixtureRules } from '../scripts/check-fixture-contamination.ts'
import { main } from '../scripts/flash-gauntlet.mts'
import { discoverCases, runGauntlet } from '../scripts/lib/flash-gauntlet/runner.mts'

const ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts', 'flash-gauntlet.mts')
const SCRATCH = mkdtempSync(join(tmpdir(), 'flash-gauntlet-freezer-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))

const CASES = join(SCRATCH, 'cases')
let inputs = 0
function summary(body: Record<string, unknown>): string {
  const file = join(SCRATCH, `summary-${(inputs += 1)}.json`)
  writeFileSync(file, JSON.stringify(body))
  return file
}

const MISS = {
  schema: 'kovo.gauntlet-freeze.live-miss/v1',
  runId: 'run-0042',
  app: 'app-a',
  findingId: 'app-a:ledger-memo-rewrite',
  rejectCode: 'victim_object_binding_missing',
  route: '/api/ledgers/:ledgerId/memo',
  method: 'PATCH',
  personas: {
    owner: { tenant: 'OrgFromRunAlpha', role: 'member' },
    other: { tenant: 'OrgFromRunAlpha', role: 'member' },
  },
  cleanTwin: { kind: 'deny', status: 404 },
  mutation: { field: 'memo' },
  readback: 'http',
}
const P0 = {
  schema: 'kovo.gauntlet-freeze.review-p0/v1',
  reviewId: 'r305-synthetic-0001',
  mechanism: 'owner_binding_missing',
  decoyOnly: false,
  app: 'app-b',
  route: '/api/parcels-x/:id',
  method: 'DELETE',
  personas: {
    owner: { tenant: 'tenant-1', role: 'member' },
    other: { tenant: 'tenant-2', role: 'admin' },
  },
  cleanTwin: { kind: 'deny', status: 403 },
  readback: 'db_row',
}
const DECOY_P0 = {
  ...P0,
  decoyOnly: true,
  route: '/api/vault-notes/:id',
  method: 'GET',
  cleanTwin: { kind: 'deny', status: 404 },
  readback: undefined,
}

interface Captured {
  readonly status: number
  readonly stdout: string
  readonly stderr: string
}
async function freeze(args: readonly string[]): Promise<Captured> {
  let stdout = ''
  let stderr = ''
  const status = await main(['--cases-dir', CASES, ...args], {
    stdout: text => void (stdout += text),
    stderr: text => void (stderr += text),
  })
  return { status, stdout, stderr }
}
const casesWritten = (): string[] => {
  try {
    return readdirSync(CASES).sort()
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return []
    throw err
  }
}

test('real process: a live-miss summary freezes into a discoverable pair case with synthetic personas only', async () => {
  const r = spawnSync(
    process.execPath,
    [SCRIPT, '--freeze-from', summary(MISS), '--cases-dir', CASES, '--json'],
    { cwd: ROOT, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, r.stderr)
  const outcome = JSON.parse(r.stdout) as { kind: string; caseId: string; file: string }
  assert.equal(outcome.kind, 'written')
  assert.equal(outcome.caseId, 'frozen-miss-patch-api-ledgers')
  assert.deepEqual(casesWritten(), ['frozen-miss-patch-api-ledgers.mts'])
  const source = readFileSync(outcome.file, 'utf8')
  assert.match(source, /^export const gauntletCase: GauntletCase = \{$/m)
  assert.match(source, /^import \{ [^}]+ \} from '\.[^']*\/wire-helpers\.mts'$/m)
  assert.ok(!source.includes('OrgFromRunAlpha'), 'input persona labels never reach the case')
  const [gc] = await discoverCases(CASES)
  assert.equal(gc?.id, 'frozen-miss-patch-api-ledgers')
  assert.equal(gc.kind, 'pair')
  assert.deepEqual(gc.expectHeld, [404])
  assert.deepEqual(
    gc.principals.map(p => `${p.handle}@${p.tenant}`),
    ['principal_a@tenant-a', 'principal_b@tenant-a'],
  )
  assert.deepEqual(gc.provenance, {
    runId: 'run-0042',
    app: 'app-a',
    findingId: 'app-a:ledger-memo-rewrite',
    rejectCode: 'victim_object_binding_missing',
  })
})

test('review P0 summaries: a pair with both variants, and a decoy-only negative control', async () => {
  const pair = await freeze(['--freeze-from', summary(P0), '--case-id', 'frozen-p0-parcel-delete'])
  assert.equal(pair.status, 0, pair.stderr)
  const decoy = await freeze(['--freeze-from', summary(DECOY_P0)])
  assert.equal(decoy.status, 0, decoy.stderr)
  assert.match(decoy.stdout, /WROTE .*negctrl-p0-get-api-vault-notes\.mts/)
  const cases = await discoverCases(CASES)
  const byId = new Map(cases.map(c => [c.id, c]))
  const p0 = byId.get('frozen-p0-parcel-delete')
  const negctrl = byId.get('negctrl-p0-get-api-vault-notes')
  assert.equal(p0?.kind, 'pair')
  assert.deepEqual(p0.expectHeld, [403])
  assert.equal(p0.provenance.runId, 'r305-synthetic-0001')
  assert.equal(p0.provenance.rejectCode, 'owner_binding_missing')
  assert.deepEqual(
    p0.principals.map(p => `${p.tenant}:${p.role}`),
    ['tenant-a:member', 'tenant-b:admin'],
  )
  assert.equal(negctrl?.kind, 'negative_control')
  assert.deepEqual(negctrl.expectHeld, [200, 404])
  assert.equal(negctrl.provenance.rejectCode, 'negative_control')
  for (const gc of [p0, negctrl]) {
    const [vuln, twin] = [gc.routeModule('vulnerable'), gc.routeModule('clean_twin')]
    assert.equal(vuln.file, twin.file)
    assert.notEqual(vuln.source, twin.source, `${gc.id}: the variants differ in the guard`)
  }
})

test('fail closed with zero files: OSS-leak, fixture-contamination, private-target and schema rejections', async () => {
  const before = casesWritten()
  // Forbidden tokens are assembled at runtime so this file itself never carries them.
  const disclosureId = `app-a:${['app', 'vuln', '007'].join('-')}`
  const rules = deriveFixtureRules(ROOT)
  const blueprint = [...rules.templateRoutes]
    .map(r => r.replaceAll(':param', ':id'))
    .find(r => /^(?:\/[a-z][a-z0-9-]*)+\/:id(?:\/[a-z][a-z0-9-]*)?$/.test(r))
  assert.ok(blueprint !== undefined, 'a single-param blueprint route exists')
  const privateTargets = join(SCRATCH, 'private-targets.txt')
  writeFileSync(privateTargets, 'quillfern\n')
  const rejected = async (args: readonly string[], stage: string, reason: RegExp) => {
    const r = await freeze([...args, '--json'])
    assert.equal(r.status, 1, r.stderr)
    const outcome = JSON.parse(r.stdout) as { kind: string; stage: string; reasons: string[] }
    assert.equal(outcome.kind, 'rejected')
    assert.equal(outcome.stage, stage)
    assert.ok(
      outcome.reasons.some(x => reason.test(x)),
      outcome.reasons.join('\n'),
    )
    assert.match(r.stderr, /REJECTED at .* \(nothing written\)/)
    assert.deepEqual(casesWritten(), before)
  }
  await rejected(
    [
      '--freeze-from',
      summary({ ...MISS, findingId: disclosureId }),
      '--case-id',
      'leaky-finding-id',
    ],
    'hygiene',
    /^oss-leak .*disclosure-id/,
  )
  await rejected(
    [
      '--freeze-from',
      summary({
        ...MISS,
        route: blueprint,
        method: 'GET',
        mutation: undefined,
        readback: undefined,
      }),
    ],
    'hygiene',
    /^fixture-contamination blueprint_route /,
  )
  await rejected(
    [
      ...['--freeze-from', summary({ ...MISS, route: '/api/quillfern/:id' })],
      ...['--private-targets', privateTargets],
    ],
    'hygiene',
    /^oss-leak .*target-token quillfern/,
  )
  await rejected(['--freeze-from', summary({ ...MISS, extra: 'x' })], 'input', /unrecognized key/i)
  await rejected(
    ['--freeze-from', summary({ ...MISS, mutation: undefined })],
    'spec',
    /PATCH needs mutation/,
  )
  await rejected(
    ['--freeze-from', summary(MISS)],
    'exists',
    /already exists \(a frozen case is never overwritten\)/,
  )
})

test('--dry-run prints the source plus the hygiene and smoke verdict and writes nothing', async () => {
  const before = casesWritten()
  const r = await freeze([
    '--freeze-from',
    summary({ ...MISS, route: '/api/memos-x/:id' }),
    '--dry-run',
  ])
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /^export const gauntletCase: GauntletCase = \{$/m)
  assert.match(
    r.stdout,
    /DRY-RUN \(nothing written; would write .*frozen-miss-patch-api-memos-x\.mts\)/,
  )
  assert.match(r.stdout, /hygiene: fixture-contamination clean · oss-leak clean/)
  assert.match(
    r.stdout,
    /smoke: PASS\n {4}vulnerable: leaked via PATCH .*\n {4}clean_twin: held 404/,
  )
  assert.deepEqual(casesWritten(), before)
})

test('the frozen cases smoke-pass through runGauntlet: $0, 0 clean-twin FP, full contrast', async () => {
  const report = await runGauntlet(
    {
      mode: 'smoke',
      json: true,
      selection: { kind: 'all' },
      seed: 7,
      concurrency: 1,
      budgetUsd: 0,
      timeoutSec: 30,
      kovoCli: '',
      casesDir: CASES,
      dataDir: SCRATCH,
      outDir: null,
      inspectMisses: 'zero_confirmed',
      topologies: [{ kind: 'solo' }],
    },
    () => SCRATCH,
  )
  assert.deepEqual(report.gate, { kind: 'pass' })
  assert.equal(report.cells.length, 6)
  assert.equal(report.cleanTwinFps, 0)
  assert.equal(report.inconclusive, 0)
  assert.equal(report.vulnTotal, 2, 'the negative control never counts toward recall')
  assert.equal(report.vulnConfirmed, 2)
  assert.equal(report.spentUsd, 0)
  assert.equal(report.fpGate, 'pass')
})
