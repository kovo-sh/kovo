// @isolated: spawns the real oracle-upper-bound runner (full Execution) against an in-process loopback twin
/**
 * External `kovo.proof-gt-case/v1` OOB relay contract (hermetic: tmp farm state + 127.0.0.1 twins only).
 *
 * Warm-farm `oob_custody` cases reach the host canary only through the farm's `ssrf-oob` relay. An external case must
 * carry that relay to its run: an explicit `oobRelay` (`FarmOobRelay` 1:1, a farm state dir, or a farm root), else the
 * CLI `--farm-dir` farm state for the case's app. Malformed `oobRelay` fails closed; a declared-but-unresolvable relay
 * is a structured skip (never a relay-less run that can only ever report `oob_no_hit`).
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { kovoRunChain } from '../scripts/lib/kovo-run-prove-script.ts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { LOOPBACK_CASES } from '../scripts/lib/upper-bound-cases.ts'
import {
  ExternalCaseError,
  farmStateDir,
  parseExternalCase,
  PROOF_GT_CASE_SCHEMA,
  resolveExternalOobRelay,
} from '../scripts/lib/upper-bound-external-case.ts'
import { FARM_OOB_RELAY_SOCKET, leaseCaseCanary } from '../scripts/lib/upper-bound-oob-relay.ts'
import {
  resolveExternalTarget,
  resolveRoles,
  startLoopbackNotesTwin,
  type ResolvedUpperBoundTarget,
  type UpperBoundScorecard,
} from '../scripts/oracle-upper-bound.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const RUNNER = resolve(import.meta.dirname, '../scripts/oracle-upper-bound.ts')
const RELAY_URL = 'http://198.18.0.10:8080'

const baseCase = (over: Record<string, unknown> = {}) => ({
  schema: PROOF_GT_CASE_SCHEMA,
  id: 'oob-import',
  app: 'oa',
  oracleRoute: 'oob_custody',
  protocol: 'rest',
  proveScript: 'const r = await kovo.http("outsider", "GET", "/x")\n',
  targetOrigin: 'http://127.0.0.1:41001',
  cleanOrigin: 'http://127.0.0.1:41002',
  personasFile: 'personas.json',
  ...over,
})

/** Short tmp root: the relay socket path must fit `sun_path`. */
function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(resolveKovoTmpDir(process.env), 'uxo-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Seed `<stateDir>/farm.json` declaring the `oob` relay service and its socket dir; returns the socket path. */
function seedRelayState(stateDir: string): string {
  mkdirSync(join(stateDir, 'target', 'oob'), { recursive: true })
  const relay = { service: 'oob', ip: '198.18.0.10', url: `${RELAY_URL}/` }
  writeFileSync(
    join(stateDir, 'farm.json'),
    JSON.stringify({ personaSeed: { ssrf_canary: { oob_relay: relay } } }),
  )
  return join(stateDir, 'target', 'oob', FARM_OOB_RELAY_SOCKET)
}

test('parseExternalCase: oobRelay shapes parse 1:1 onto FarmOobRelay / state dir / farm root', () => {
  const explicit = parseExternalCase(
    baseCase({ oobRelay: { socketPath: 'run/canary.sock', publicUrl: `${RELAY_URL}/x` } }),
    '/cases',
  )
  assert.deepEqual(
    explicit.map(c => c.oobRelay),
    Array(2).fill({
      kind: 'explicit',
      relay: { socketPath: '/cases/run/canary.sock', publicUrl: RELAY_URL },
    }),
  )
  const [state] = parseExternalCase(baseCase({ oobRelay: { stateDir: 'st' } }), '/cases')
  assert.deepEqual(state?.oobRelay, { kind: 'state', stateDir: '/cases/st' })
  const [farm] = parseExternalCase(baseCase({ oobRelay: { farmDir: '/farm' } }), '/cases')
  assert.deepEqual(farm?.oobRelay, { kind: 'farm', farmDir: '/farm' })
  const [none] = parseExternalCase(baseCase(), '/cases')
  assert.deepEqual(none?.oobRelay, { kind: 'none' })
})

test('parseExternalCase: malformed oobRelay fails closed with ExternalCaseError', () => {
  const bad: unknown[] = [
    RELAY_URL,
    null,
    [],
    {},
    { socketPath: '/s.sock' },
    { socketPath: '', publicUrl: RELAY_URL },
    { socketPath: '/s.sock', publicUrl: 'https://198.18.0.10' },
    { socketPath: '/s.sock', publicUrl: 'not a url' },
    { socketPath: '/s.sock', publicUrl: RELAY_URL, stateDir: '/st' },
    { stateDir: '/st', farmDir: '/farm' },
    { stateDir: 7 },
    { farmDir: '' },
    { url: RELAY_URL },
  ]
  for (const oobRelay of bad)
    assert.throws(
      () => parseExternalCase(baseCase({ oobRelay }), '/cases'),
      ExternalCaseError,
      JSON.stringify(oobRelay),
    )
})

test('resolveExternalOobRelay: case relay wins, --farm-dir falls back per variant, declared-unresolved skips', t => {
  const farmDir = tmp(t)
  const [vuln, clean] = parseExternalCase(baseCase(), '/cases')
  assert.ok(vuln && clean)
  assert.deepEqual(resolveExternalOobRelay(vuln, undefined), { relay: null })
  assert.deepEqual(resolveExternalOobRelay(vuln, farmDir), { relay: null }, 'no farm state')
  const vulnSock = seedRelayState(farmStateDir(farmDir, vuln.spec))
  const cleanSock = seedRelayState(farmStateDir(farmDir, clean.spec))
  assert.ok(cleanSock.includes(`${join('state', 'oa-clean')}/`), 'clean twin: <app>-clean state')
  assert.deepEqual(resolveExternalOobRelay(vuln, farmDir), {
    relay: { socketPath: vulnSock, publicUrl: RELAY_URL },
  })
  assert.deepEqual(resolveExternalOobRelay(clean, farmDir), {
    relay: { socketPath: cleanSock, publicUrl: RELAY_URL },
  })

  const explicit = { socketPath: join(farmDir, 'pinned.sock'), publicUrl: 'http://198.18.0.9' }
  const pinned = { ...vuln, oobRelay: { kind: 'explicit' as const, relay: explicit } }
  assert.deepEqual(resolveExternalOobRelay(pinned, farmDir), { relay: explicit }, 'case wins')
  const gone = { kind: 'explicit' as const, relay: { ...explicit, socketPath: '/nope/x.sock' } }
  assert.deepEqual(resolveExternalOobRelay({ ...vuln, oobRelay: gone }, undefined), {
    skip: 'oob_relay_unresolved',
  })

  const viaFarm = { ...clean, oobRelay: { kind: 'farm' as const, farmDir } }
  assert.deepEqual(resolveExternalOobRelay(viaFarm, undefined), {
    relay: { socketPath: cleanSock, publicUrl: RELAY_URL },
  })
  const empty = { kind: 'state' as const, stateDir: join(farmDir, 'empty') }
  assert.deepEqual(resolveExternalOobRelay({ ...vuln, oobRelay: empty }, undefined), {
    skip: 'oob_relay_unresolved',
  })
  writeFileSync(join(farmStateDir(farmDir, vuln.spec), 'farm.json'), '{not json')
  assert.deepEqual(resolveExternalOobRelay(vuln, farmDir), { skip: 'farm_state_malformed' })
})

test('resolveExternalTarget threads the --farm-dir relay into target.oobRelay -> leaseCaseCanary', async t => {
  const dir = tmp(t)
  const server = createServer((_req, res) => res.end('ok'))
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => new Promise<void>(done => server.close(() => done())))
  const { port } = server.address() as { port: number }
  writeFileSync(join(dir, 'personas.json'), JSON.stringify({ personas: {} }))
  const [vuln] = parseExternalCase(
    baseCase({ targetOrigin: `http://127.0.0.1:${port}`, cleanOrigin: undefined }),
    dir,
  )
  assert.ok(vuln)
  const socketPath = seedRelayState(farmStateDir(dir, vuln.spec))
  const target = await resolveExternalTarget(vuln, dir)
  assert.ok(!('skip' in target), JSON.stringify(target))
  assert.deepEqual(target.oobRelay, { socketPath, publicUrl: RELAY_URL })
  const lease = await leaseCaseCanary(target.oobRelay, null)
  try {
    assert.equal(lease.relayed, true)
    assert.equal(lease.listener?.publicBaseUrl, RELAY_URL)
    assert.ok(existsSync(socketPath), 'bridge bound at the farm relay socket')
  } finally {
    await lease.release()
  }
  const relayless = await resolveExternalTarget(vuln, undefined)
  assert.ok(!('skip' in relayless) && relayless.oobRelay === undefined, 'no relay without farm')
})

function writePersonas(dir: string, twin: ResolvedUpperBoundTarget): string {
  const file = join(dir, 'personas.json')
  const personas = Object.fromEntries(
    twin.personas.map(p => [
      p.handle,
      { secret: p.secret, authKind: p.authKind, tenantRef: p.tenantRef, privilege: p.privilege },
    ]),
  )
  writeFileSync(file, JSON.stringify({ personas }), { mode: 0o600 })
  return file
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

test('real process: --external-case + --farm-dir bridges the farm relay; a declared-unresolved relay skips', async t => {
  const dir = tmp(t)
  const twin = await startLoopbackNotesTwin('vuln')
  t.after(() => twin.stop())
  const spec = LOOPBACK_CASES.find(c => c.id === 'loopback-bola-read-c-vuln')!
  const rt = { origins: [twin.origin], roles: resolveRoles(twin.personas), seed: {} }
  const [prove] = kovoRunChain(spec.turns(rt))
  const personasFile = writePersonas(dir, twin)
  const writeCase = (id: string, over: Record<string, unknown>): string => {
    const file = join(dir, `${id}.json`)
    const body = {
      ...baseCase({ id, app: 'nt', targetOrigin: twin.origin, cleanOrigin: undefined }),
      oracleRoute: String(prove?.args.oracle),
      proveScript: String(prove?.args.script),
      personasFile,
      endpoints: spec.endpoints,
      ...over,
    }
    writeFileSync(file, JSON.stringify(body))
    return file
  }
  const farmDir = join(dir, 'farm')
  const socketPath = seedRelayState(farmStateDir(farmDir, { app: 'nt', variant: 'vuln' }))
  // A stale socket-path file: only a real bridge bind (unlink -> listen -> unlink on release) removes it.
  writeFileSync(socketPath, 'stale')
  const relayed = writeCase('relayed', {})
  const declared = writeCase('declared', { oobRelay: { stateDir: 'no-such-state' } })
  const { code, stdout } = await runCli(t, [
    '--external-case',
    relayed,
    '--external-case',
    declared,
    '--farm-dir',
    farmDir,
    '--timeout-ms',
    '60000',
  ])
  assert.notEqual(code, 2, '--farm-dir combines with --external-case (no usage error)')
  const card = JSON.parse(stdout) as UpperBoundScorecard
  assert.deepEqual(
    card.cases.map(c => [c.id, c.outcome, c.skipReason ?? null]),
    [
      ['relayed-vuln', 'ran', null],
      ['declared-vuln', 'skipped', 'oob_relay_unresolved'],
    ],
  )
  assert.equal(
    existsSync(socketPath),
    false,
    'the run bridged (then released) the farm relay socket',
  )
})
