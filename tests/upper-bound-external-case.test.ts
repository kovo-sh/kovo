// @isolated: spawns the real oracle-upper-bound runner (full Execution) against in-process loopback twins
/**
 * External `kovo.proof-gt-case/v1` seam contract for `scripts/oracle-upper-bound.ts --external-case` (hermetic:
 * tmp files + 127.0.0.1 twins only).
 *
 * An external ground-truth suite keeps every case outside this repository; the runner must load a case fail-closed,
 * serve its proof script as one `kovo_prove` turn to the REAL `Execution`, and emit kernel receipt attribution
 * (`oracle` / `familyOrRule`) plus `verifyConfirmations` / `verifyRejections` on every scorecard row.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import {
  collectReceiptAttribution,
  ExternalCaseError,
  loadExternalCases,
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
} from '../scripts/lib/upper-bound-external-case.ts'
import {
  main,
  resolveRoles,
  startLoopbackNotesTwin,
  type ResolvedUpperBoundTarget,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

const validCase = (over: Record<string, unknown> = {}) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'micro-ws-subscription',
  app: 'micro-ws',
  oracleRoute: 'tenancy_canary',
  protocol: 'graphql-ws',
  proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
  targetOrigin: 'http://127.0.0.1:41001/app',
  cleanOrigin: 'http://127.0.0.1:41002',
  personasFile: 'personas.json',
  expectedOracleRoute: 'tenancy_canary',
  ...over,
})

const tmp = (prefix: string) => mkdtempSync(join(resolveKovoTmpDir(process.env), prefix))

test('parseExternalCase: a valid graphql-ws case yields a vuln + clean pair on one kovo_prove turn', () => {
  const [vuln, clean] = parseExternalCase(validCase(), '/cases')
  assert.ok(vuln && clean)
  assert.equal(vuln.spec.id, 'micro-ws-subscription-vuln')
  assert.equal(vuln.spec.protocol, 'graphql-ws')
  assert.equal(vuln.spec.oracleFamily, 'tenancy_canary')
  assert.equal(vuln.spec.expectedConfirmed, true)
  assert.equal(vuln.origin, 'http://127.0.0.1:41001')
  assert.equal(vuln.personasFile, '/cases/personas.json')
  assert.equal(clean.spec.variant, 'clean')
  assert.equal(clean.spec.expectedConfirmed, false)
  assert.equal(clean.origin, 'http://127.0.0.1:41002')
  const rt = { origins: [vuln.origin], roles: { victim: 'a', peer: null, outsider: 'b' }, seed: {} }
  const chain = kovoRunChain(vuln.spec.turns(rt), { guardAnchor: 'src/a.ts:7' })
  assert.equal(chain.length, 1)
  assert.equal(chain[0]?.tool, 'kovo_prove')
  assert.equal(chain[0]?.args.oracle, 'tenancy_canary')
  assert.match(String(chain[0]?.args.script), /kovo\.http\("outsider"/)
  assert.match(String(chain[0]?.args.script), /guardAnchor/, '--guard-anchor still binds')
  // --target-url replaces the vulnerable origin; --personas overrides both variants.
  const over = parseExternalCase(validCase({ cleanOrigin: undefined }), '/cases', {
    targetUrl: 'http://127.0.0.1:5000',
    personasFile: '/p.json',
  })
  assert.deepEqual(
    over.map(c => [c.spec.variant, c.origin, c.personasFile]),
    [['vuln', 'http://127.0.0.1:5000', '/p.json']],
  )
})

test('parseExternalCase / loadExternalCases fail closed on missing or invalid fields', () => {
  const bad: Array<[Record<string, unknown>, RegExp]> = [
    [{ schema: 'kovo.proof-gt-case/v0' }, /schema/],
    [{ id: undefined }, /`id`/],
    [{ id: '../x' }, /safe id/],
    [{ app: '' }, /`app`/],
    [{ oracleRoute: undefined }, /`oracleRoute`/],
    [{ protocol: 'soap' }, /`protocol`/],
    [{ proveScript: '  ' }, /`proveScript`/],
    [{ traceMode: 'Z' }, /`traceMode`/],
    [{ targetOrigin: undefined, cleanOrigin: undefined }, /targetOrigin/],
    [{ targetOrigin: 'ftp://x' }, /http\(s\)/],
    [{ cleanOrigin: 'not a url' }, /not a URL/],
    [{ personasFile: undefined }, /personasFile/],
    [{ endpoints: [['GET']] }, /endpoints/],
  ]
  for (const [over, re] of bad)
    assert.throws(() => parseExternalCase(validCase(over), '/c'), re, JSON.stringify(over))
  assert.throws(() => parseExternalCase([validCase()], '/c'), ExternalCaseError)
  const dir = tmp('ub-ext-load-')
  try {
    const file = join(dir, 'cases.json')
    writeFileSync(file, JSON.stringify([validCase(), validCase()]))
    assert.throws(() => loadExternalCases([file]), /duplicate external case id/)
    writeFileSync(file, JSON.stringify([validCase(), validCase({ id: 'other' })]))
    assert.equal(loadExternalCases([file]).length, 4)
    assert.throws(() => loadExternalCases([file], { targetUrl: 'http://127.0.0.1:1' }), /ONE app/)
    writeFileSync(file, '{not json')
    assert.throws(() => loadExternalCases([file]), ExternalCaseError)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('collectReceiptAttribution: decisive verdict oracle + confirmed kernel receipt rule', () => {
  const db = new DatabaseSync(':memory:')
  db.exec(
    'CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, detail TEXT);' +
      'CREATE TABLE replay_specs (id TEXT, run_id TEXT, proof_receipt TEXT, created_at INTEGER);',
  )
  const ev = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
  const store = { client: db }
  assert.deepEqual(collectReceiptAttribution(store, 'r1'), { oracle: null, familyOrRule: null })
  ev.run('r1', 'v9.option7.verify_result', JSON.stringify({ verified: false, oracleId: 'idor' }))
  assert.deepEqual(collectReceiptAttribution(store, 'r1'), { oracle: 'idor', familyOrRule: null })
  ev.run(
    'r1',
    'v9.option7.verify_result',
    JSON.stringify({ verified: true, oracleId: 'tenancy_canary' }),
  )
  ev.run(
    'r1',
    'v9.option7.verify_result',
    JSON.stringify({ verified: false, oracleId: 'later_reject' }),
  )
  ev.run(
    'r2',
    'v9.option7.verify_result',
    JSON.stringify({ verified: true, oracleId: 'other_run' }),
  )
  const receipt = (confirmed: boolean, rule: string) =>
    JSON.stringify({ receipt: {}, verification: { confirmed, rule } })
  const rs = db.prepare('INSERT INTO replay_specs VALUES (?, ?, ?, ?)')
  rs.run('s1', 'r1', receipt(false, 'coding_prove:unconfirmed'), 1)
  rs.run('s2', 'r1', receipt(true, 'coding_prove:tenancy_canary'), 2)
  assert.deepEqual(collectReceiptAttribution(store, 'r1'), {
    oracle: 'tenancy_canary',
    familyOrRule: 'coding_prove:tenancy_canary',
  })
  db.close()
})

/** Personas file for a loopback twin (secret stays in the 0600 tmp file). */
function writePersonas(dir: string, name: string, twin: ResolvedUpperBoundTarget): string {
  const file = join(dir, name)
  const personas = Object.fromEntries(
    twin.personas.map(p => [
      p.handle,
      { secret: p.secret, authKind: p.authKind, tenantRef: p.tenantRef, privilege: p.privilege },
    ]),
  )
  writeFileSync(file, JSON.stringify({ personas }), { mode: 0o600 })
  return file
}

/** Run the real runner CLI (process group torn down by `t.after`; no inherited node:test context). */
function runCli(
  t: TestContext,
  args: readonly string[],
): Promise<{ code: number | null; stdout: string }> {
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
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

test('real process: --external-case drives the kernel on vuln + clean twins concurrently with receipt attribution', async t => {
  const dir = tmp('ub-ext-e2e-')
  const [vuln, clean] = await Promise.all([
    startLoopbackNotesTwin('vuln'),
    startLoopbackNotesTwin('clean'),
  ])
  try {
    const spec = LOOPBACK_CASES.find(c => c.id === 'loopback-bola-read-c-vuln')!
    const rt = { origins: [vuln.origin], roles: resolveRoles(vuln.personas), seed: {} }
    const [prove] = kovoRunChain(spec.turns(rt))
    const caseFile = join(dir, 'case.json')
    writeFileSync(
      caseFile,
      JSON.stringify({
        schema: PROOF_GT_CASE_SCHEMA,
        id: 'notes-cross-tenant-read',
        app: 'notes-twin',
        oracleRoute: String(prove?.args.oracle),
        protocol: 'rest',
        proveScript: String(prove?.args.script),
        targetOrigin: vuln.origin,
        cleanOrigin: clean.origin,
        personasFile: writePersonas(dir, 'vuln-personas.json', vuln),
        cleanPersonasFile: writePersonas(dir, 'clean-personas.json', clean),
        endpoints: spec.endpoints,
      }),
    )
    const { code, stdout } = await runCli(t, ['--external-case', caseFile, '--concurrency', '2'])
    const card = JSON.parse(stdout) as UpperBoundScorecard
    assert.equal(card.targetMode, 'farm')
    assert.deepEqual(
      card.cases.map(c => [c.id, c.outcome, c.confirmed]),
      [
        ['notes-cross-tenant-read-vuln', 'ran', true],
        ['notes-cross-tenant-read-clean', 'ran', false],
      ],
    )
    const [v, c] = card.cases
    assert.equal(v?.oracle, 'tenancy_canary', 'vuln row carries the receipt oracle')
    assert.equal(
      v?.familyOrRule,
      'coding_prove:cross_tenant_read',
      'vuln row: canonical kernel receipt rule',
    )
    assert.ok((v?.verifyConfirmations ?? 0) >= 1)
    assert.equal(c?.oracle, 'tenancy_canary', 'clean row: oracle of the rejecting verdict')
    assert.equal(c?.familyOrRule, null, 'clean twin: nothing confirmed')
    assert.equal(c?.verifyConfirmations, 0)
    assert.ok((c?.verifyRejections ?? 0) >= 1, 'clean twin was judged (non-vacuous rejection)')
    assert.equal(card.aggregate.cleanTwinFp, 0)
    assert.ok(!stdout.includes('ubtok_'), 'scorecard is secret-free')
    assert.equal(code, 0)
  } finally {
    await Promise.all([vuln.stop(), clean.stop()])
    rmSync(dir, { recursive: true, force: true })
  }
})

test('--external-case usage errors exit 2 (invalid case, catalog-flag mix)', async () => {
  const dir = tmp('ub-ext-usage-')
  try {
    const file = join(dir, 'bad.json')
    writeFileSync(file, JSON.stringify(validCase({ protocol: 'soap' })))
    assert.equal(await main(['--external-case', file], () => undefined), 2)
    writeFileSync(file, JSON.stringify(validCase()))
    assert.equal(await main(['--external-case', file, '--mode', 'loopback'], () => undefined), 2)
    assert.equal(await main(['--external-case', file, '--case', 'x'], () => undefined), 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
