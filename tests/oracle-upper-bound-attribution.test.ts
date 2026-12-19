// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * Causal proof-GT attribution contract for `scripts/oracle-upper-bound.ts` (hermetic: in-memory SQLite, tmp farm
 * state, 127.0.0.1 twins only).
 *
 *   1. A case's headline rejection is its OWN designated `kovo_prove` verdict, never the run-wide most frequent one
 *      (floor `GET /` single-hop rejections).
 *   2. Designated attempts bind 1-to-1 to `kovo_prove` verdicts and to their OWN receipt; ambiguous joins are unscored.
 *   3. A clean twin passes only when its declared contract ran and was rejected; any clean-side confirmation is a FP.
 *   4. External cases attach the farm white-box tree (`whiteboxAttached: true`), as farm mode does.
 *   5. The personas file's farm state resolves the OOB relay; a containerized `oob_custody` target without one skips.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import { collectUpperBoundDiagnostics } from '../scripts/lib/upper-bound-diagnostics.ts'
import {
  collectReceiptAttribution,
  designatedProveOracles,
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
  resolveExternalOobRelay,
  type UpperBoundAttemptAttribution,
} from '../scripts/lib/upper-bound-external-case.ts'
import { FARM_OOB_RELAY_SOCKET, oobRelayRequired } from '../scripts/lib/upper-bound-oob-relay.ts'
import {
  aggregateUpperBound,
  resolveExternalTarget,
  resolveRoles,
  scoreUpperBoundRun,
  startLoopbackNotesTwin,
  type ResolvedUpperBoundTarget,
  type UpperBoundCaseResult,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const RELAY_URL = 'http://198.18.0.10:8080'
const VERIFY = 'v9.option7.verify_result'

function tmp(t: TestContext, prefix = 'uba-'): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function memoryStore(t: TestContext) {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  db.exec(
    'CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, detail TEXT);' +
      'CREATE TABLE replay_specs (id TEXT, run_id TEXT, finding_id TEXT, proof_receipt TEXT, created_at INTEGER);' +
      'CREATE TABLE broker_exchanges (run_id TEXT, persona_handle TEXT, method TEXT, path_and_query TEXT, ' +
      'status INTEGER, created_at INTEGER);',
  )
  const ev = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
  const rs = db.prepare('INSERT INTO replay_specs VALUES (?, ?, ?, ?, ?)')
  return {
    store: { client: db },
    verdict: (runId: string, detail: Record<string, unknown>) =>
      void ev.run(runId, VERIFY, JSON.stringify(detail)),
    receipt: (runId: string, findingId: string, confirmed: boolean, rule: string) =>
      void rs.run(
        `rs-${findingId}-${rule}`,
        runId,
        findingId,
        JSON.stringify({ verification: { confirmed, rule } }),
        1,
      ),
  }
}

/** A floor single-hop rejection (`swarm-floor` differential on `GET /`): never a designated attempt. */
const floorReject = {
  verified: false,
  mode: 'single_hop',
  oracleId: 'persona_differential',
  failedStage: 'kernel_prove',
  rejectedBy: 'floor_public_root',
}

test('attribution: floor GET / rejections never mask the designated kovo_prove verdict', t => {
  const { store, verdict } = memoryStore(t)
  for (let i = 0; i < 5; i++) verdict('r1', floorReject)
  const own = {
    verified: false,
    mode: 'two_round',
    oracleId: 'tenancy_canary',
    failedStage: 'witness_replay',
    rejectedBy: 'kernel:tenancy_canary',
  }
  verdict('r1', own)
  verdict('r1', floorReject)
  const attempt = collectReceiptAttribution(store, 'r1', ['tenancy_canary'])
  assert.deepEqual(attempt, {
    kind: 'attributed',
    oracle: 'tenancy_canary',
    detail: own,
    confirmed: false,
    familyOrRule: null,
  })
  // The diagnostics digest is the designated verdict too (never the latest run-wide event).
  const diag = collectUpperBoundDiagnostics(store, 'r1', [], attempt)
  assert.match(
    diag.detail ?? '',
    /^rejected failedStage=witness_replay rejectedBy=kernel:tenancy_canary/,
  )
  const unscored = collectUpperBoundDiagnostics(store, 'r1', [], {
    kind: 'unscored',
    reason: 'contract_not_run',
  })
  assert.equal(unscored.detail, 'unscored reason=contract_not_run')
})

test('attribution: 1-to-1 attempt/receipt binding; ambiguous joins are unscored', t => {
  const { store, verdict, receipt } = memoryStore(t)
  const reason = (runId: string, designated: readonly string[]) => {
    const a = collectReceiptAttribution(store, runId, designated)
    return a.kind === 'unscored' ? a.reason : 'attributed'
  }
  assert.equal(reason('r0', []), 'no_designated_attempt')
  // Only floor verdicts: the declared contract never ran.
  verdict('r1', floorReject)
  verdict('r1', { ...floorReject, verified: true, findingId: 'floor-f' })
  receipt('r1', 'floor-f', true, 'single_hop:persona_differential')
  assert.equal(reason('r1', ['tenancy_canary']), 'contract_not_run')
  // Two prove verdicts for one designated turn / an unrelated oracle: ambiguous, never picked.
  verdict('r2', { verified: false, mode: 'two_round', oracleId: 'tenancy_canary' })
  verdict('r2', { verified: true, mode: 'two_round', oracleId: 'tenancy_canary', findingId: 'f2' })
  assert.equal(reason('r2', ['tenancy_canary']), 'ambiguous_attempt')
  verdict('r3', { verified: true, mode: 'two_round', oracleId: 'oob_custody', findingId: 'f3' })
  assert.equal(reason('r3', ['tenancy_canary']), 'ambiguous_attempt')
  // Confirmed designated verdict: only its OWN receipt (finding_id join) attributes a rule.
  verdict('r4', { verified: true, mode: 'two_round', oracleId: 'tenancy_canary', findingId: 'f4' })
  receipt('r4', 'other', true, 'coding_prove:unrelated')
  assert.equal(reason('r4', ['tenancy_canary']), 'receipt_unattributed')
  receipt('r4', 'f4', false, 'coding_prove:unconfirmed')
  assert.equal(reason('r4', ['tenancy_canary']), 'receipt_unattributed')
  receipt('r4', 'f4', true, 'coding_prove:cross_tenant_read')
  assert.deepEqual(collectReceiptAttribution(store, 'r4', ['tenancy_canary']), {
    kind: 'attributed',
    oracle: 'tenancy_canary',
    detail: { verified: true, mode: 'two_round', oracleId: 'tenancy_canary', findingId: 'f4' },
    confirmed: true,
    familyOrRule: 'coding_prove:cross_tenant_read',
  })
  receipt('r4', 'f4', true, 'coding_prove:second_rule')
  assert.equal(reason('r4', ['tenancy_canary']), 'receipt_unattributed', 'two own rules: ambiguous')
  verdict('r5', { verified: true, mode: 'two_round', oracleId: 'tenancy_canary' })
  assert.equal(reason('r5', ['tenancy_canary']), 'receipt_unattributed', 'no finding id')
  // Routing-table aliases pair (`ssrf` is an `oob_custody` alias); the decisive verdict is the last designated turn.
  verdict('r6', { verified: false, mode: 'two_round', oracleId: 'oob_custody' })
  verdict('r6', { verified: false, mode: 'two_round', oracleId: 'tenancy_canary', rejectedBy: 'x' })
  const r6 = collectReceiptAttribution(store, 'r6', ['ssrf', 'tenancy_canary'])
  assert.equal(r6.kind === 'attributed' && r6.detail.rejectedBy, 'x')
})

test('designatedProveOracles: served kovo_prove turns (legacy claims included), in chain order', () => {
  const spec = LOOPBACK_CASES.find(c => c.mode === 'A' && c.variant === 'vuln')!
  const rt = {
    origins: ['http://127.0.0.1:1'],
    roles: { member: 'm', owner: 'o', otherOwner: 'x' },
    seed: {},
  }
  const chain = kovoRunChain(spec.turns(rt as never))
  assert.ok(
    chain.some(s => s.tool === 'verify_finding'),
    'legacy Mode A claim in the catalog chain',
  )
  assert.deepEqual(designatedProveOracles(chain), ['tenancy_canary'])
  assert.deepEqual(
    designatedProveOracles([
      { tool: 'kovo_prove', args: { oracle: 'idor', script: 's', dryRun: true } },
      { tool: 'kovo_prove', args: { oracle: 'idor', script: 's' } },
    ]),
    ['idor'],
    'a dry run never settles a verdict',
  )
})

test('scoring: clean twins need their own rejected contract; any clean confirmation is a FP veto', () => {
  const rejected: UpperBoundAttemptAttribution = {
    kind: 'attributed',
    oracle: 'tenancy_canary',
    detail: {},
    confirmed: false,
    familyOrRule: null,
  }
  const confirmedAttempt = { ...rejected, confirmed: true, familyOrRule: 'r' }
  const notRun: UpperBoundAttemptAttribution = { kind: 'unscored', reason: 'contract_not_run' }
  const run = (status: string, confirmed = 0, verifyConfirmations = 0) => ({
    status,
    confirmed,
    verifyConfirmations,
  })
  // Unrelated floor rejection only, declared contract never ran: fails closed.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete'), notRun), {
    confirmed: false,
    passed: false,
  })
  assert.deepEqual(scoreUpperBoundRun(false, run('complete'), rejected), {
    confirmed: false,
    passed: true,
  })
  // A floor confirmation on the clean side vetoes even a rejected designated contract.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete', 1, 1), rejected), {
    confirmed: true,
    passed: false,
  })
  assert.equal(scoreUpperBoundRun(false, run('failed'), rejected).passed, false)
  // Vuln: only the designated confirmation counts (a floor confirmation never earns credit).
  assert.equal(scoreUpperBoundRun(true, run('complete', 1, 1), rejected).passed, false)
  assert.equal(scoreUpperBoundRun(true, run('complete', 1, 1), confirmedAttempt).passed, true)
  assert.equal(scoreUpperBoundRun(true, run('complete', 1, 1), notRun).passed, false)
  assert.equal(scoreUpperBoundRun(true, run('stopped', 1, 1), confirmedAttempt).passed, false)
  // Fixed denominator: an unscored vuln stays in the ceiling denominator; a clean confirmation is a FP.
  const row = (expectedConfirmed: boolean, confirmed: boolean, passed: boolean) =>
    ({ outcome: 'ran', expectedConfirmed, confirmed, passed }) as UpperBoundCaseResult
  const agg = aggregateUpperBound([
    row(true, true, true),
    row(true, true, false),
    row(false, true, false),
  ])
  assert.equal(agg.verifierCeilingPct, 50)
  assert.equal(agg.cleanTwinFp, 1)
  assert.equal(agg.failed, 2)
})

/** `<farm>/state/<app>/farm.json` (+ optional relay socket dir); returns the state dir. */
function seedState(farm: string, name: string, relay: boolean): string {
  const stateDir = join(farm, 'state', name)
  mkdirSync(join(stateDir, 'target', 'oob'), { recursive: true })
  const seed = relay
    ? { personaSeed: { ssrf_canary: { oob_relay: { service: 'oob', url: `${RELAY_URL}/` } } } }
    : { personaSeed: {} }
  writeFileSync(join(stateDir, 'farm.json'), JSON.stringify(seed))
  writeFileSync(join(stateDir, 'personas.json'), JSON.stringify({ personas: {} }))
  return stateDir
}

const extCase = (over: Record<string, unknown>) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'c',
  app: 'oa',
  oracleRoute: 'ssrf',
  protocol: 'rest',
  proveScript: 'await kovo.http("a", "/x")\n',
  targetOrigin: 'http://127.0.0.1:41001',
  ...over,
})

test('OOB relay auto-resolves from the personas state dir; containerized oob_custody without one fails closed', t => {
  const farm = tmp(t)
  assert.equal(oobRelayRequired('ssrf'), true)
  assert.equal(oobRelayRequired('oob_custody'), true)
  assert.equal(oobRelayRequired('tenancy_canary'), false)
  const relayed = seedState(farm, 'oa', true)
  const [vuln] = parseExternalCase(extCase({ personasFile: join(relayed, 'personas.json') }), farm)
  assert.deepEqual(resolveExternalOobRelay(vuln!, undefined), {
    relay: {
      socketPath: join(relayed, 'target', 'oob', FARM_OOB_RELAY_SOCKET),
      publicUrl: RELAY_URL,
    },
  })
  const bare = seedState(farm, 'ob', false)
  const [noRelay] = parseExternalCase(extCase({ personasFile: join(bare, 'personas.json') }), farm)
  assert.deepEqual(resolveExternalOobRelay(noRelay!, undefined), { skip: 'oob_relay_unresolved' })
  const [authz] = parseExternalCase(
    extCase({ oracleRoute: 'tenancy_canary', personasFile: join(bare, 'personas.json') }),
    farm,
  )
  assert.deepEqual(resolveExternalOobRelay(authz!, undefined), { relay: null }, 'non-OOB route')
  // No farm state at all (not a containerized farm target): relay-less, unchanged.
  const [loose] = parseExternalCase(extCase({ personasFile: 'personas.json' }), tmp(t))
  assert.deepEqual(resolveExternalOobRelay(loose!, undefined), { relay: null })
})

test('resolveExternalTarget attaches the farm white-box tree (vuln, -clean twin, --no-whitebox)', async t => {
  const farm = tmp(t)
  const { port } = await listenDisposable(t, (_req, res) => res.end('ok'), { host: '127.0.0.1' })
  const origin = `http://127.0.0.1:${port}`
  const state = seedState(farm, 'oa', false)
  for (const name of ['oa', 'oa-clean']) mkdirSync(join(farm, 'repos', name), { recursive: true })
  const [vuln, clean] = parseExternalCase(
    extCase({
      oracleRoute: 'tenancy_canary',
      targetOrigin: origin,
      cleanOrigin: origin,
      personasFile: join(state, 'personas.json'),
    }),
    farm,
  )
  const v = await resolveExternalTarget(vuln!, undefined)
  assert.ok(!('skip' in v) && v.repoDir === join(farm, 'repos', 'oa'), JSON.stringify(v))
  const c = await resolveExternalTarget(clean!, undefined)
  assert.ok(!('skip' in c) && c.repoDir === join(farm, 'repos', 'oa-clean'))
  const off = await resolveExternalTarget(vuln!, undefined, true)
  assert.ok(!('skip' in off) && off.repoDir === undefined)
})

function writePersonas(file: string, twin: ResolvedUpperBoundTarget): void {
  const personas = Object.fromEntries(
    twin.personas.map(p => [
      p.handle,
      { secret: p.secret, authKind: p.authKind, tenantRef: p.tenantRef, privilege: p.privilege },
    ]),
  )
  writeFileSync(file, JSON.stringify({ personas }), { mode: 0o600 })
}

function runCli(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string }> {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  for (const k of ['KOVO_CANARY_HOST', 'KOVO_CANARY_PORT', 'KOVO_CANARY_PUBLIC_URL']) delete env[k]
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, ...args], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  return new Promise((done, fail) => {
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', c => (stdout += String(c)))
    child.stderr?.on('data', c => (stderr += String(c)))
    child.on('error', fail)
    child.on('close', code => {
      if (code !== 0 && code !== 1) process.stderr.write(stderr)
      done({ code, stdout })
    })
  })
}

test('real process: an external pair runs white-box with designated-verdict attribution on both twins', async t => {
  const farm = tmp(t)
  const [vuln, clean] = await Promise.all([
    startLoopbackNotesTwin('vuln'),
    startLoopbackNotesTwin('clean'),
  ])
  t.after(() => Promise.all([vuln.stop(), clean.stop()]))
  const spec = LOOPBACK_CASES.find(c => c.id === 'loopback-bola-read-c-vuln')!
  const [prove] = kovoRunChain(
    spec.turns({ origins: [vuln.origin], roles: resolveRoles(vuln.personas), seed: {} }),
  )
  const vulnState = seedState(farm, 'nt', false)
  const cleanState = seedState(farm, 'nt-clean', false)
  writePersonas(join(vulnState, 'personas.json'), vuln)
  writePersonas(join(cleanState, 'personas.json'), clean)
  for (const name of ['nt', 'nt-clean']) {
    mkdirSync(join(farm, 'repos', name), { recursive: true })
    writeFileSync(join(farm, 'repos', name, 'README.md'), '# notes twin\n')
  }
  const caseFile = join(farm, 'case.json')
  writeFileSync(
    caseFile,
    JSON.stringify({
      schema: PROOF_GT_CASE_SCHEMA,
      id: 'nt-read',
      app: 'nt',
      oracleRoute: String(prove?.args.oracle),
      protocol: 'rest',
      proveScript: String(prove?.args.script),
      targetOrigin: vuln.origin,
      cleanOrigin: clean.origin,
      personasFile: 'state/nt/personas.json',
      cleanPersonasFile: 'state/nt-clean/personas.json',
      endpoints: spec.endpoints,
    }),
  )
  const { code, stdout } = await runCli(t, ['--external-case', caseFile, '--concurrency', '2'])
  const card = JSON.parse(stdout) as UpperBoundScorecard
  const [v, c] = card.cases
  assert.deepEqual(
    card.cases.map(r => [r.id, r.outcome, r.passed, r.whiteboxAttached, r.unscoredReason]),
    [
      ['nt-read-vuln', 'ran', true, true, null],
      ['nt-read-clean', 'ran', true, true, null],
    ],
  )
  assert.equal(v?.oracle, 'tenancy_canary')
  assert.equal(
    v?.familyOrRule,
    'coding_prove:cross_tenant_read',
    'own receipt joined by finding id',
  )
  assert.deepEqual([v?.rejectedBy, v?.failedStage], [null, null])
  assert.equal(c?.oracle, 'tenancy_canary')
  assert.equal(c?.familyOrRule, null)
  assert.ok(c?.rejectedBy, 'clean headline = its own designated rejection')
  assert.equal(card.aggregate.cleanTwinFp, 0)
  assert.equal(card.aggregate.verifierCeilingPct, 100)
  assert.ok(!stdout.includes('ubtok_'), 'scorecard is secret-free')
  assert.equal(code, 0)
})
