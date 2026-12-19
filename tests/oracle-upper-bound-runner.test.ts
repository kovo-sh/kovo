/**
 * Oracle Upper-Bound runner contract (`$0` LLM, hermetic, 127.0.0.1 only).
 *
 *   1. Catalog shape: the built-in catalog is the hermetic loopback twin only; every clean twin mirrors its vuln spec
 *      and turn scripts are deterministic, structural, and credential-free.
 *   2. End to end: `--mode loopback` drives the REAL `Execution` + untouched confirmation kernel through a real
 *      `SynthLlmServer` and must report `verifierCeilingPct === 100` with `cleanTwinFp === 0`.
 *   3. Farm mode runs only external ground-truth cases: without one it is a usage error, and an external case with
 *      missing target state reports structured `skipped` rows (never kernel rejections).
 *   4. Persona tenancy survives the runner -> harness -> `setupApprovedRun` seam: `tenantRef` / `privilege` are
 *      persisted on the run's `Store` persona rows (empty tenants collapse witness planning to `no_victim_setup`).
 */
import assert from 'node:assert/strict'
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { EventEmitter } from 'node:events'
import type { IncomingMessage } from 'node:http'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import {
  LOOPBACK_CASES,
  SANDBOX_TRACE_MODES,
  selectLoopbackCases,
  type UpperBoundRuntime,
} from '../scripts/lib/upper-bound-cases.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  attachWhiteboxRepo,
  toApprovedRunPersona,
} from '../scripts/lib/synth-llm/execution-harness.ts'
import {
  collectUpperBoundDiagnostics,
  formatVerifyResultDetail,
  UPPER_BOUND_DETAIL_MAX_CHARS,
  UPPER_BOUND_EXCHANGE_STATUS_CAP,
} from '../scripts/lib/upper-bound-diagnostics.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import {
  aggregateUpperBound,
  main,
  parseFarmPersonas,
  projectPersonaCredential,
  resolveFarmRepoDir,
  resolveRoles,
  runUpperBoundCase,
  scoreUpperBoundRun,
  startLoopbackNotesTwin,
  UPPER_BOUND_SCORECARD_FORMAT,
  upperBoundRunPersonas,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { listProjectPersonas } from '../src/server/boundary/custody/vault.ts'
import { listMountedRepos, projectReposDir } from '../src/server/remediation/github-connector.ts'
import { Store } from '../src/server/store.ts'
import { PROOF_GT_CASE_SCHEMA } from '../scripts/lib/upper-bound-external-case.ts'
import { readBody } from '../scripts/lib/upper-bound-loopback-twin.ts'
import { listenDisposable, spawnDisposable } from './helpers/disposable.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')

const RT: UpperBoundRuntime = {
  origins: ['http://127.0.0.1:1'],
  roles: { victim: 'org_a_owner', peer: 'org_a_member', outsider: 'org_b_owner' },
  seed: {},
}

test('built-in catalog: loopback twins only, every clean twin mirrors its vuln spec', () => {
  const ids = LOOPBACK_CASES.map(c => c.id)
  assert.equal(new Set(ids).size, ids.length, 'case ids are unique')
  assert.ok(LOOPBACK_CASES.some(c => c.variant === 'clean'))
  for (const c of LOOPBACK_CASES) {
    assert.equal(c.target, 'loopback')
    assert.equal(c.expectedConfirmed, c.variant === 'vuln')
    if (c.variant !== 'clean') continue
    const twin = LOOPBACK_CASES.find(v => v.id === c.id.replace(/-clean$/, '-vuln'))
    assert.ok(twin, `${c.id} mirrors a vuln spec`)
    assert.deepEqual(c.turns(RT), twin.turns(RT))
  }
})

test('turn scripts are deterministic, end in verify_finding, and never carry persona secrets', () => {
  const secret = 'ubtok_never_in_turn_scripts'
  for (const c of LOOPBACK_CASES) {
    const a = c.turns(RT)
    assert.deepEqual(a, c.turns(RT), `${c.id} deterministic`)
    assert.ok(a.length > 0)
    assert.equal(a.at(-1)!.tool, 'verify_finding', `${c.id} ends with a kernel verdict request`)
    assert.ok(!JSON.stringify(a).includes(secret))
  }
})

test('loopback case selection narrows by case id', () => {
  assert.deepEqual(selectLoopbackCases(), [...LOOPBACK_CASES])
  assert.deepEqual(
    selectLoopbackCases('loopback-bola-read-a-vuln').map(c => c.id),
    ['loopback-bola-read-a-vuln'],
  )
  assert.deepEqual(selectLoopbackCases('nope'), [])
})

test('farm personas parse structurally and resolve victim / peer / outsider roles', () => {
  const personas = parseFarmPersonas({
    personas: {
      org_a_member: { secret: 's1', authKind: 'bearer', tenantRef: 'a', privilege: 'member' },
      org_a_owner: { secret: 's2', authKind: 'cookie', tenantRef: 'a', privilege: 'owner' },
      org_b_owner: {
        secret: 's3',
        authKind: 'header',
        headerName: 'x-api-key',
        tenantRef: 'b',
        privilege: 'owner',
      },
    },
  })
  assert.deepEqual(resolveRoles(personas), {
    victim: 'org_a_owner',
    peer: 'org_a_member',
    outsider: 'org_b_owner',
  })
  assert.throws(
    () => parseFarmPersonas({ personas: { x: { authKind: 'bearer' } } }),
    /missing secret/,
  )
})

test('persona extra headers stay in-process and project into a per-surface header credential', () => {
  const [p] = parseFarmPersonas({
    personas: {
      org_a_owner: {
        secret: 'cookie-s',
        authKind: 'cookie',
        tenantRef: 'a',
        privilege: 'owner',
        headers: { 'X-Api-Key': 'key-s', bogus: 7 },
      },
    },
  })
  assert.deepEqual(p!.extraHeaders, { 'X-Api-Key': 'key-s' })
  assert.equal(projectPersonaCredential(p!, undefined), p)
  assert.equal(projectPersonaCredential(p!, 'authorization'), p, 'absent header: persona unchanged')
  const projected = projectPersonaCredential(p!, 'x-api-key')
  assert.equal(projected.authKind, 'header')
  assert.equal(projected.headerName, 'X-Api-Key')
  assert.equal(projected.secret, 'key-s')
  assert.equal('extraHeaders' in projected, false)
})

test('persona tenancy rides the runner seam intact (credential projection keeps tenantRef / privilege)', () => {
  const personas = parseFarmPersonas({
    personas: {
      org_a_owner: {
        secret: 'cookie-a',
        authKind: 'cookie',
        tenantRef: 'org-a',
        privilege: 'owner',
        canaryMarkers: ['kovo_tc_a'],
        headers: { 'x-api-key': 'key-a' },
      },
      org_b_owner: {
        secret: 'cookie-b',
        authKind: 'cookie',
        tenantRef: 'org-b',
        privilege: 'admin',
      },
    },
  })
  const plain = upperBoundRunPersonas(personas, undefined)
  assert.deepEqual(
    plain.map(p => [p.handle, p.tenantRef, p.privilege]),
    [
      ['org_a_owner', 'org-a', 'owner'],
      ['org_b_owner', 'org-b', 'admin'],
    ],
  )
  assert.deepEqual(
    plain[0]!.extraHeaders,
    { 'x-api-key': 'key-a' },
    'extra headers kept unprojected',
  )
  assert.deepEqual(plain[0]!.canaryMarkers, ['kovo_tc_a'])
  const projected = upperBoundRunPersonas(personas, 'x-api-key')
  assert.equal(projected[0]!.authKind, 'header')
  assert.equal(projected[0]!.tenantRef, 'org-a')
  assert.equal(projected[0]!.privilege, 'owner')
  assert.equal(
    'extraHeaders' in projected[0]!,
    false,
    'projected credential is not re-sent as an extra',
  )
  assert.equal(projected[1]!.authKind, 'cookie', 'personas without the header stay as-is')
  assert.equal(toApprovedRunPersona({ ...plain[1]!, privilege: '' }).privilege, undefined)
  assert.throws(
    () => toApprovedRunPersona({ ...plain[1]!, privilege: 'superuser' }),
    /unsupported privilege/,
    'unknown privilege fails fast instead of being dropped',
  )
})

test('setupApprovedRun persists tenantRef / privilege / extra headers onto Store persona rows', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-store-'))
  const storage = new Store(dir)
  try {
    const personas = upperBoundRunPersonas(
      parseFarmPersonas({
        personas: {
          org_a_owner: {
            secret: 'tok-a',
            authKind: 'bearer',
            tenantRef: 'org-a',
            privilege: 'owner',
            headers: { 'x-extra': 'xa' },
          },
          org_a_member: {
            secret: 'tok-m',
            authKind: 'bearer',
            tenantRef: 'org-a',
            privilege: 'member',
          },
          org_b_owner: {
            secret: 'tok-b',
            authKind: 'bearer',
            tenantRef: 'org-b',
            privilege: 'owner',
          },
        },
      }),
      undefined,
    ).map(toApprovedRunPersona)
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: ['http://127.0.0.1:9'],
      personas,
    })
    const rows = listProjectPersonas(storage, setup.projectId)
    assert.deepEqual(rows.map(r => [r.handle, r.tenantRef, r.privilege]).sort(), [
      ['org_a_member', 'org-a', 'member'],
      ['org_a_owner', 'org-a', 'owner'],
      ['org_b_owner', 'org-b', 'owner'],
    ])
    assert.deepEqual(setup.personaMap.get('org_a_owner')!.extraHeaders, { 'x-extra': 'xa' })
    assert.equal(setup.personaMap.get('org_b_owner')!.tenantRef, 'org-b')
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('aggregate: verifier ceiling over vuln cases, clean-twin FP counted, skipped excluded', () => {
  const base = { outcome: 'ran' as const }
  const agg = aggregateUpperBound([
    { ...base, expectedConfirmed: true, confirmed: true, passed: true },
    { ...base, expectedConfirmed: true, confirmed: false, passed: false },
    { ...base, expectedConfirmed: false, confirmed: true, passed: false },
    { outcome: 'skipped' as const, expectedConfirmed: true, confirmed: false, passed: false },
  ] as unknown as Parameters<typeof aggregateUpperBound>[0])
  assert.deepEqual(agg, {
    verifierCeilingPct: 50,
    cleanTwinFp: 1,
    totalCases: 3,
    passed: 1,
    failed: 2,
    skipped: 1,
    quarantined: {
      markup_inert_under_csp: 0,
      policy_premise_off_wire: 0,
      async_sink_unattested: 0,
    },
  })
})

test('scoring fails closed: non-complete or unattributed clean twins never claim 0 FP', () => {
  const run = (status: string, confirmed: number, verifyConfirmations: number) => ({
    status,
    confirmed,
    verifyConfirmations,
  })
  const judged = (confirmed: boolean) =>
    ({ kind: 'attributed', oracle: 'o', detail: {}, confirmed, familyOrRule: null }) as const
  const notRun = { kind: 'unscored', reason: 'contract_not_run' } as const
  // Judged clean twin (its designated contract ran and was rejected): passes.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete', 0, 0), judged(false)), {
    confirmed: false,
    passed: true,
  })
  // Inert clean twin (its designated contract never ran): fails closed.
  assert.equal(scoreUpperBoundRun(false, run('complete', 0, 0), notRun).passed, false)
  // Timed-out / errored / stopped / paused clean twins: fail closed even when judged.
  for (const status of ['failed', 'stopped', 'budget_paused', 'running', 'timeout'])
    assert.equal(scoreUpperBoundRun(false, run(status, 0, 0), judged(false)).passed, false, status)
  // Confirmed clean twin is a FP.
  assert.deepEqual(scoreUpperBoundRun(false, run('complete', 0, 1), judged(false)), {
    confirmed: true,
    passed: false,
  })
  // Vuln cases: need complete + the designated confirmation.
  assert.equal(scoreUpperBoundRun(true, run('complete', 1, 1), judged(true)).passed, true)
  assert.equal(scoreUpperBoundRun(true, run('failed', 1, 1), judged(true)).passed, false)
  assert.equal(scoreUpperBoundRun(true, run('complete', 0, 0), judged(false)).passed, false)
})

test('loopback mode: real Execution + kernel reach a 100% verifier ceiling at 0 clean-twin FP', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-test-'))
  try {
    const out = join(dir, 'scorecard.json')
    let stdout = ''
    const code = await main(['--mode', 'loopback', '--out', out], l => void (stdout += l))
    const card = JSON.parse(readFileSync(out, 'utf8')) as UpperBoundScorecard
    assert.deepEqual(JSON.parse(stdout), card)
    assert.equal(card.format, UPPER_BOUND_SCORECARD_FORMAT)
    assert.equal(card.targetMode, 'loopback')
    assert.equal(card.aggregate.verifierCeilingPct, 100)
    assert.equal(card.aggregate.cleanTwinFp, 0)
    assert.equal(card.aggregate.skipped, 0)
    assert.equal(card.aggregate.failed, 0)
    assert.equal(card.cases.length, LOOPBACK_CASES.length)
    for (const c of card.cases) {
      assert.equal(c.outcome, 'ran')
      assert.equal(c.whiteboxAttached, false, `${c.id} loopback stays black-box`)
      assert.equal(c.confirmed, c.expectedConfirmed, c.id)
      if (c.variant === 'clean')
        assert.ok(c.verifyRejections > 0, `${c.id} was judged by the kernel`)
      assert.equal(c.oracle, 'tenancy_canary', `${c.id}: receipt oracle attributed`)
      assert.equal(c.familyOrRule !== null, c.confirmed, `${c.id}: receipt rule iff confirmed`)
      assert.deepEqual(
        c.personas,
        [
          { handle: 'org_a_member', authKind: 'bearer', tenantRef: 'org-a', privilege: 'member' },
          { handle: 'org_a_owner', authKind: 'bearer', tenantRef: 'org-a', privilege: 'owner' },
          { handle: 'org_b_owner', authKind: 'bearer', tenantRef: 'org-b', privilege: 'owner' },
        ],
        `${c.id}: tenantRef / privilege persisted on the run's Store personas`,
      )
    }
    assert.ok(!stdout.includes('ubtok_'), 'scorecard is secret-free')
    assert.equal(code, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

/** One external `kovo.proof-gt-case/v1` case file whose personas file is absent (a structured skip on every run). */
function writeMissingStateCases(dir: string, traceModes: readonly ('C' | 'D')[]): string {
  const file = join(dir, 'cases.json')
  writeFileSync(
    file,
    JSON.stringify(
      traceModes.map(traceMode => ({
        schema: PROOF_GT_CASE_SCHEMA,
        id: `missing-state-${traceMode.toLowerCase()}`,
        app: 'sample-app',
        oracleRoute: 'tenancy_canary',
        protocol: 'rest',
        traceMode,
        proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
        targetOrigin: 'http://127.0.0.1:9',
        personasFile: 'missing.json',
      })),
    ),
  )
  return file
}

test('farm mode runs only external cases: missing target state reports structured skips, usage errors exit 2', async () => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-farm-'))
  try {
    const file = writeMissingStateCases(dir, ['C', 'D'])
    let stdout = ''
    const code = await main(['--external-case', file], l => void (stdout += l))
    const card = JSON.parse(stdout) as UpperBoundScorecard
    assert.equal(card.cases.length, 2)
    for (const c of card.cases) {
      const sandbox = SANDBOX_TRACE_MODES.has(c.mode)
      assert.equal(c.outcome, 'skipped', c.id)
      assert.equal(
        c.skipReason,
        sandbox ? 'sandbox_backend_required' : 'personas_file_missing',
        c.id,
      )
      assert.equal(c.whiteboxAttached, false, c.id)
      assert.deepEqual([c.oracle, c.familyOrRule], [null, null], `${c.id}: skipped = no receipt`)
    }
    assert.ok(card.cases.some(c => c.skipReason === 'personas_file_missing'))
    assert.equal(card.aggregate.totalCases, 0)
    assert.equal(code, 1, 'zero ran cases is never green (unreachable farm / missing state)')
    // `--verifier docker`: sandbox trace modes are no longer skipped up front (here: no target state at all).
    let dockerOut = ''
    assert.equal(
      await main(['--external-case', file, '--verifier', 'docker'], l => void (dockerOut += l)),
      1,
    )
    const dockerCard = JSON.parse(dockerOut) as UpperBoundScorecard
    assert.ok(dockerCard.cases.some(c => SANDBOX_TRACE_MODES.has(c.mode)))
    for (const c of dockerCard.cases) assert.equal(c.skipReason, 'personas_file_missing', c.id)
    // The built-in catalog is loopback-only: farm mode without an external case is a usage error.
    assert.equal(await main(['--farm-dir', dir], () => undefined), 2)
    assert.equal(await main(['--mode', 'bogus'], () => undefined), 2)
    assert.equal(await main(['--mode', 'loopback', '--verifier', 'bogus'], () => undefined), 2)
    assert.equal(await main([], () => undefined), 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('real process: an all-skipped farm run prints a scorecard and exits 1 (never vacuous green)', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-empty-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = writeMissingStateCases(dir, ['C'])
  const { NODE_TEST_CONTEXT: _ctx, ...env } = process.env
  const { child } = spawnDisposable(t, process.execPath, [RUNNER, '--external-case', file], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env,
  })
  let stdout = ''
  child.stdout?.on('data', c => (stdout += String(c)))
  const code = await new Promise<number | null>((done, fail) => {
    child.on('error', fail)
    child.on('close', done)
  })
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.equal(card.aggregate.totalCases, 0)
  assert.ok(card.aggregate.skipped > 0)
  assert.equal(code, 1)
})

test('a throwing case becomes a failed error row; the scorecard survives and exits 1', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-err-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const target = await listenDisposable(t, (_req, res) => res.end('ok'), { host: '127.0.0.1' })
  const personas = join(dir, 'personas.json')
  // Malformed persona map: `parseFarmPersonas` throws inside target resolution.
  writeFileSync(personas, JSON.stringify({ personas: { a: { authKind: 'bearer', secret: '' } } }))
  const file = writeMissingStateCases(dir, ['C'])
  let stdout = ''
  const code = await main(
    ['--external-case', file, '--target-url', target.origin, '--personas', personas],
    l => void (stdout += l),
  )
  const card = JSON.parse(stdout) as UpperBoundScorecard
  const errored = card.cases.filter(c => c.runStatus === 'error')
  assert.ok(errored.length > 0, 'resolution throw recorded per case')
  for (const c of errored) {
    assert.equal(c.outcome, 'ran')
    assert.equal(c.passed, false)
    assert.match(c.detail ?? '', /^error=Error: persona a: /)
  }
  assert.equal(card.aggregate.failed, errored.length)
  assert.equal(code, 1)
})

test('retired catalog flags (--suite / --pilot / --app) are unknown options, and --case never mixes with external cases', async t => {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-ext-flags-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const file = writeMissingStateCases(dir, ['C'])
  assert.equal(await main(['--external-case', file, '--suite', 'all'], () => undefined), 2)
  assert.equal(await main(['--external-case', file, '--pilot'], () => undefined), 2)
  assert.equal(await main(['--external-case', file, '--app', 'x'], () => undefined), 2)
  assert.equal(await main(['--external-case', file, '--case', 'x'], () => undefined), 2)
  assert.equal(await main(['--mode', 'loopback', '--pilot'], () => undefined), 2)
})

test('loopback twin readBody rejects on a client abort or socket error (never pends forever)', async () => {
  const aborted = new EventEmitter()
  const pending = readBody(aborted as IncomingMessage)
  aborted.emit('aborted')
  await assert.rejects(pending, /request aborted/)
  const broken = new EventEmitter()
  const failing = readBody(broken as IncomingMessage)
  broken.emit('error', new Error('ECONNRESET'))
  await assert.rejects(failing, /ECONNRESET/)
})

test('whitebox link: zero-copy CoW attach mounts a real repo dir and teardown never touches the source', () => {
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-wb-'))
  try {
    const source = join(root, 'farm', 'repos', 'sample-app')
    mkdirSync(join(source, 'pkg', 'api'), { recursive: true })
    writeFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'package api\n')
    symlinkSync('pkg/api/team_members.go', join(source, 'alias.go'))
    const dataDir = join(root, 'data')
    const reposDir = projectReposDir(dataDir, 'proj-1')
    const mounted = attachWhiteboxRepo(reposDir, {
      sourceDir: source,
      name: 'sample-app',
      link: true,
    })
    // Server discovery refuses symlinked mounts, so the attach must be a real directory it lists.
    assert.equal(lstatSync(mounted).isSymbolicLink(), false)
    assert.ok(lstatSync(mounted).isDirectory())
    assert.deepEqual(listMountedRepos(reposDir), ['/repos/bench/sample-app'])
    assert.equal(
      readFileSync(join(mounted, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    assert.ok(lstatSync(join(mounted, 'alias.go')).isSymbolicLink())
    // Copy-on-write: a write inside the run's mount never reaches the farm source tree.
    writeFileSync(join(mounted, 'pkg', 'api', 'team_members.go'), 'mutated\n')
    assert.equal(
      readFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    // Harness teardown (`rmSync(dataDir)`) removes only the mount.
    rmSync(dataDir, { recursive: true, force: true })
    assert.equal(
      readFileSync(join(source, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
    assert.ok(lstatSync(join(source, 'alias.go')).isSymbolicLink())
    // Default (no `link`) keeps the exact deep-copy behaviour for small fixtures.
    const copied = attachWhiteboxRepo(reposDir, { sourceDir: source, name: 'fixture' })
    assert.equal(
      readFileSync(join(copied, 'pkg', 'api', 'team_members.go'), 'utf8'),
      'package api\n',
    )
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('resolveFarmRepoDir attaches <farmDir>/repos/<app> (clean: <app>-clean, falling back to <app>)', () => {
  const farmDir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'ub-farm-wb-'))
  try {
    mkdirSync(join(farmDir, 'repos', 'sample-app'), { recursive: true })
    mkdirSync(join(farmDir, 'repos', 'sample-app-clean'), { recursive: true })
    const spec = (app: string, variant: 'vuln' | 'clean') => ({ app, variant })
    const repo = (name: string) => resolve(farmDir, 'repos', name)
    assert.equal(resolveFarmRepoDir(spec('sample-app', 'vuln'), { farmDir }), repo('sample-app'))
    assert.equal(
      resolveFarmRepoDir(spec('sample-app', 'clean'), { farmDir }),
      repo('sample-app-clean'),
    )
    assert.equal(resolveFarmRepoDir(spec('other-app', 'vuln'), { farmDir }), null)
    assert.equal(
      resolveFarmRepoDir(spec('sample-app', 'vuln'), { farmDir, noWhitebox: true }),
      null,
    )
    assert.equal(resolveFarmRepoDir(spec('sample-app', 'vuln'), {}), null)
    rmSync(join(farmDir, 'repos', 'sample-app-clean'), { recursive: true })
    assert.equal(resolveFarmRepoDir(spec('sample-app', 'clean'), { farmDir }), repo('sample-app'))
  } finally {
    rmSync(farmDir, { recursive: true, force: true })
  }
})

test('failing-case diagnostics: allowlisted verify detail + exchange statuses, zero headers / bodies / secrets', () => {
  const secret = 'ubtok_fixture_secret_value'
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl'
  const queries: string[] = []
  const exchanges = Array.from({ length: 20 }, (_, i) => ({
    persona_handle: i % 2 ? 'org_b_owner' : 'org_a_owner',
    method: i === 0 ? 'post' : 'GET',
    path_and_query: `/api/notes/n-${i}?access_token=${secret}`,
    status: i % 2 ? 404 : 200,
    req_headers: JSON.stringify({ authorization: `Bearer ${secret}` }),
    body_preview: `{"title":"${secret}"}`,
  }))
  const store = {
    client: {
      prepare(sql: string) {
        queries.push(sql)
        return { all: (...params: unknown[]) => exchanges.slice(-Number(params[1])).reverse() }
      },
    },
  }
  const designated = {
    kind: 'attributed',
    detail: {
      verified: false,
      failedStage: 'witness_replay',
      rejectedBy: 'kernel:bola',
      reason: 'no_victim_setup',
      offendingKey: `Bearer ${secret} ${jwt}`,
      operationKey: 'GET /api/notes/{id}',
      requestBody: secret,
    },
  } as const
  const diag = collectUpperBoundDiagnostics(store, 'run-1', [secret], designated)
  assert.ok(
    queries.every(q => !/headers|body|preview|secret_matches/.test(q)),
    'no header/body column read',
  )
  assert.ok(diag.detail && diag.detail.length <= UPPER_BOUND_DETAIL_MAX_CHARS)
  assert.match(
    diag.detail,
    /^rejected failedStage=witness_replay rejectedBy=kernel:bola reason=no_victim_setup /,
  )
  assert.match(diag.detail, /operationKey=GET \/api\/notes\/\{id\}/)
  assert.equal(diag.exchangeStatuses.length, UPPER_BOUND_EXCHANGE_STATUS_CAP)
  assert.deepEqual(diag.exchangeStatuses.at(-1), {
    persona: 'org_b_owner',
    method: 'GET',
    path: '/api/notes/n-19',
    status: 404,
  })
  for (const row of diag.exchangeStatuses)
    assert.deepEqual(Object.keys(row).sort(), ['method', 'path', 'persona', 'status'])
  const json = JSON.stringify(diag)
  for (const leak of [secret, jwt, 'access_token', 'requestBody', 'authorization', 'title'])
    assert.ok(!json.includes(leak), `diagnostics leak ${leak}`)
  assert.equal(formatVerifyResultDetail({ verified: false }, []), null)
  const long = formatVerifyResultDetail({ verified: false, reason: 'x'.repeat(400) }, [])
  assert.equal(long?.length, UPPER_BOUND_DETAIL_MAX_CHARS)
})

test('a failing loopback case row carries secret-free detail + exchangeStatuses through real Execution', async () => {
  const spec = LOOPBACK_CASES.find(c => c.variant === 'vuln' && c.mode === 'A')!
  const passing = LOOPBACK_CASES.find(c => c.variant === 'clean' && c.mode === 'A')!
  const server = await createSynthLlmServer()
  try {
    const { runSynthExecution } = await import('../scripts/lib/synth-llm/execution-harness.ts')
    const ctx = {
      server,
      runSynthExecution,
      timeoutMs: 20_000,
      verifier: 'stub' as const,
      dumpSnapshotPath: undefined,
      seq: 0,
    }
    // Vuln spec against the clean twin: the kernel rejects, so the row fails and must carry diagnostics.
    const twin = await startLoopbackNotesTwin('clean')
    const failing = await runUpperBoundCase(spec, twin, ctx, null, null).finally(() => twin.stop())
    assert.equal(failing.passed, false)
    assert.ok(failing.rejectedBy && failing.failedStage, 'legacy fields stay populated')
    assert.ok(failing.detail && failing.detail.length <= UPPER_BOUND_DETAIL_MAX_CHARS)
    assert.match(failing.detail, /^rejected failedStage=/)
    const rows = failing.exchangeStatuses ?? []
    assert.ok(rows.length > 0 && rows.length <= UPPER_BOUND_EXCHANGE_STATUS_CAP)
    for (const row of rows) {
      assert.deepEqual(Object.keys(row).sort(), ['method', 'path', 'persona', 'status'])
      assert.ok(Number.isInteger(row.status) && !row.path.includes('?'))
    }
    assert.ok(
      rows.some(r => r.persona === 'org_b_owner'),
      'outsider probe recorded',
    )
    const json = JSON.stringify(failing)
    for (const leak of ['ubtok_', 'Bearer', 'authorization', 'cookie'])
      assert.ok(!json.includes(leak), `failing row leaks ${leak}`)
    const cleanTwin = await startLoopbackNotesTwin('clean')
    const ok = await runUpperBoundCase(passing, cleanTwin, ctx, null, null).finally(() =>
      cleanTwin.stop(),
    )
    assert.equal(ok.passed, true)
    assert.ok(!('detail' in ok) && !('exchangeStatuses' in ok), 'passing rows keep the v1 shape')
  } finally {
    await server.close()
  }
})
