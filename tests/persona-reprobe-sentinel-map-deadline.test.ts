/**
 * Wave-0 host transport / custody / sentinel primitives (Rung-1, in-process, no network):
 *   (1) the egress run-limit gate re-reads a live (stall-credited) deadline accessor instead of a frozen base deadline;
 *   (2) a degraded `static_unrecoverable` persona is actively re-probed on its liveness template, cooled by the keeper's
 *       soft-refresh interval, and heals (`broker.persona_auth.healed`, degraded_active back to 0); a dead liveness
 *       verdict is corroborated on another recorded `2xx` GET before death is declared;
 *   (3) the multi-origin FS sentinel map resolves each origin to its own mounted lab and consumes its env entry.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  type CustodyExchange,
  type CustodyHost,
  PersonaAuthCustody,
  personaAuthHealthFeed,
  type PersonaReauth,
} from '../src/server/boundary/transport/persona-auth-custody.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { V9LiveMetrics } from '../src/server/engine/live-bootstrap.ts'
import { assertRunLimit, checkRunLimit } from '../src/server/engine/live-egress.ts'
import {
  LAB_FS_SENTINEL_FILE_ENV,
  LAB_FS_SENTINEL_MAP_ENV,
  loadLabFsSentinelFromEnv,
  loadLabFsSentinelMap,
  resolveLabFsSentinelForOrigins,
  writeLabFsSentinelDescriptor,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'

// ---- (1) stall-credited egress deadline ----

const metrics = (): V9LiveMetrics => ({
  probesSent: 0,
  costUsd: 0,
  tokens: 0,
  confirmedPersisted: 0,
  startedAt: Date.now(),
  terminationReason: 'completed',
})
const limitHost = {
  signal: new AbortController().signal,
  storage: { checkBudgetExceeded: () => false },
} as unknown as Parameters<typeof checkRunLimit>[0]

test('egress run limit re-reads the stall-credited deadline accessor (+240s credit keeps the run alive)', () => {
  const baseDeadlineMs = Date.now() - 1 // the frozen base deadline already passed
  let creditedMs = 0
  const effective = () => baseDeadlineMs + creditedMs
  creditedMs = 240_000
  const live = metrics()
  assert.equal(checkRunLimit(limitHost, 'run-d', live, effective), null)
  assert.doesNotThrow(() => assertRunLimit(limitHost, 'run-d', live, effective))
  assert.equal(live.terminationReason, 'completed')

  const frozen = metrics()
  assert.equal(checkRunLimit(limitHost, 'run-d', frozen, baseDeadlineMs), 'timed_out')
  assert.throws(
    () => assertRunLimit(limitHost, 'run-d', metrics(), baseDeadlineMs),
    /duration limit/,
  )

  creditedMs = 0 // the accessor is re-read on every check: a withdrawn credit times out
  assert.equal(checkRunLimit(limitHost, 'run-d', metrics(), effective), 'timed_out')
})

// ---- (2) cooled active liveness re-probe + multi-template death corroboration ----

const RUN = 'run-c52'
const ORIGIN = 'http://127.0.0.1:1'
const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
const STATIC: PersonaReauth = { kind: 'static_unrecoverable', reason: 'arena static credential' }
const HEADERS = { Authorization: 'Bearer tok-static' }

const staticPersona = (handle: string): ResolvedPersona =>
  ({
    id: `p_${handle}`,
    handle,
    authKind: 'bearer',
    secret: 'Bearer tok-static',
    headerName: null,
  }) as unknown as ResolvedPersona

function exchange(
  handle: string,
  template: string,
  status: number,
  startedAt: number,
): CustodyExchange {
  return {
    runKey: RUN,
    personaKey: `${RUN}\0${handle}\0shared`,
    handle,
    persona: staticPersona(handle),
    origin: ORIGIN,
    pathAndQuery: template,
    template,
    method: 'GET',
    mutating: false,
    status,
    startedAt,
    wireCookies: { sent: new Map(), jarAdopts: false },
    callerAuthHeaders: [],
  }
}

type Verdict = 'alive' | 'dead' | 'drifted' | 'inconclusive'
function fakeHost(verdicts: Verdict[]) {
  let clock = 50_000
  const probed: string[] = []
  const events: Array<{ kind: string; detail: Record<string, unknown> }> = []
  const host: CustodyHost = {
    probe: async liveness => {
      probed.push(liveness.template)
      return verdicts.shift() ?? 'inconclusive'
    },
    registerSecret: () => {},
    event: (kind, _message, detail) => void events.push({ kind, detail }),
    probeAnonymous: async () => ({ status: 401, redirect: null }),
    reauthSignal: () => new AbortController().signal,
    now: () => clock,
  }
  return {
    host,
    probed,
    count: (kind: string) => events.filter(e => e.kind === kind).length,
    at: (ms: number) => void (clock = ms),
  }
}

/** `persona_auth.degraded_active` as the run telemetry derives it from the health feed. */
function degradedActive(t: TestContext): () => number {
  const active = new Set<string>()
  const off = personaAuthHealthFeed.subscribe(RUN, e => {
    if (e.kind === 'degraded') active.add(e.persona)
    else active.delete(e.persona)
  })
  t.after(off)
  return () => active.size
}

const NO_RESPONSE = { headers: {}, body: '', mediaType: 'application/json' }

test('degraded static persona heals by a cooled active liveness re-probe (401 -> 200)', async t => {
  const active = degradedActive(t)
  const custody = new PersonaAuthCustody()
  const f = fakeHost(['dead', 'alive'])
  custody.observe(exchange('s', '/me', 200, 1), NO_RESPONSE, f.host)
  // Restricted route 401 -> liveness /me confirmed dead (no other known-good GET) -> degraded.
  const first = await custody.recover(
    exchange('s', '/admin', 401, 2),
    HEADERS,
    STATIC,
    false,
    f.host,
  )
  assert.equal(first.kind === 'recovered', false)
  assert.equal(f.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)

  // Inside the cooldown: no active probe, still degraded.
  f.at(50_000 + INTERVAL - 1)
  await custody.recover(exchange('s', '/admin', 401, 3), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, ['/me'])
  assert.equal(active(), 1)

  // Cooldown elapsed: ONE liveness re-probe answers 200 -> healed; the restricted 401 itself is not retried.
  f.at(50_000 + INTERVAL)
  const healed = await custody.recover(
    exchange('s', '/admin', 401, 4),
    HEADERS,
    STATIC,
    false,
    f.host,
  )
  assert.equal(healed.kind === 'recovered', false)
  assert.deepEqual(f.probed, ['/me', '/me'])
  assert.equal(f.count('broker.persona_auth.healed'), 1)
  assert.equal(active(), 0)
})

test('a degraded persona whose re-probe stays dead is re-probed at most once per interval', async t => {
  const active = degradedActive(t)
  const custody = new PersonaAuthCustody()
  const f = fakeHost(['dead', 'dead', 'alive'])
  custody.observe(exchange('d', '/me', 200, 1), NO_RESPONSE, f.host)
  await custody.recover(exchange('d', '/admin', 401, 2), HEADERS, STATIC, false, f.host)
  f.at(50_000 + INTERVAL)
  await custody.recover(exchange('d', '/admin', 401, 3), HEADERS, STATIC, false, f.host)
  await custody.recover(exchange('d', '/admin', 401, 4), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, ['/me', '/me'], 'second recover inside the new cooldown sends nothing')
  assert.equal(f.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
})

test('single-endpoint 401 with another healthy okGets template never bricks the persona', async t => {
  const active = degradedActive(t)
  const custody = new PersonaAuthCustody()
  const f = fakeHost(['alive', 'alive'])
  custody.observe(exchange('c', '/me', 200, 1), NO_RESPONSE, f.host)
  custody.observe(exchange('c', '/projects', 200, 2), NO_RESPONSE, f.host)
  // The liveness template itself now answers 401; /projects still answers 200 -> death not corroborated.
  await custody.recover(exchange('c', '/me', 401, 3), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, ['/projects'])
  assert.equal(f.count('broker.persona_auth.death_uncorroborated'), 1)
  assert.equal(f.count('broker.persona_auth.degraded'), 0)
  assert.equal(f.count('broker.session_self_brick_quarantined'), 0)
  assert.equal(active(), 0)
  // The alive witness paces the next liveness probe like an `alive` verdict.
  await custody.recover(exchange('c', '/admin', 401, 4), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, ['/projects'])
  assert.equal(f.count('broker.persona_auth.degraded'), 0)
})

test('a liveness template superseded by promotion never corroborates (public first GET)', async t => {
  const active = degradedActive(t)
  const custody = new PersonaAuthCustody()
  const f = fakeHost(['alive'])
  custody.observe(exchange('p', '/', 200, 1), NO_RESPONSE, f.host)
  custody.observe(exchange('p', '/api/projects', 200, 2), NO_RESPONSE, f.host)
  // `/` answered 2xx first (liveness), but a previously-2xx authenticated GET now answers 401 -> promoted.
  await custody.recover(exchange('p', '/api/projects', 401, 3), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, [], 'the superseded public `/` is never probed as a witness')
  assert.equal(f.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
  custody.disposeRun(RUN)
})

test('clean twin: a corroborated death (both known-good GETs dead) still degrades', async t => {
  const active = degradedActive(t)
  const custody = new PersonaAuthCustody()
  const f = fakeHost(['dead'])
  custody.observe(exchange('x', '/me', 200, 1), NO_RESPONSE, f.host)
  custody.observe(exchange('x', '/projects', 200, 2), NO_RESPONSE, f.host)
  await custody.recover(exchange('x', '/me', 401, 3), HEADERS, STATIC, false, f.host)
  assert.deepEqual(f.probed, ['/projects'])
  assert.equal(f.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(f.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
  custody.disposeRun(RUN)
})

// ---- (3) multi-origin FS sentinel map ----

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-fs-sentinel-map-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('multi-origin sentinel map: per-origin mounts, env consumed, unmounted origins unavailable', t => {
  const work = scratch(t)
  const originA = 'http://127.0.0.1:41001'
  const originB = 'http://127.0.0.1:41002'
  const mountA = mintLabFsSentinel({ baseDir: work })
  const mountB = mintLabFsSentinel({ baseDir: work })
  const pathA = join(mountA.hostDir, 'handoff.json')
  const pathB = join(mountB.hostDir, 'handoff.json')
  writeLabFsSentinelDescriptor(pathA, mountA, originA)
  writeLabFsSentinelDescriptor(pathB, mountB, `${originB}/`)
  const mapJson = JSON.stringify({ [`${originA}/`]: pathA, [originB]: pathB })
  assert.equal(mapJson.includes(mountA.readSecret), false, 'secret never in the map env')

  const env: NodeJS.ProcessEnv = { [LAB_FS_SENTINEL_MAP_ENV]: mapJson }
  const map = loadLabFsSentinelMap(env)
  assert.equal(LAB_FS_SENTINEL_MAP_ENV in env, false, 'map env consumed at load')
  assert.equal(map.size, 2)
  assert.deepEqual(resolveLabFsSentinelForOrigins(map, [originA]), {
    kind: 'mounted',
    mount: mountA,
  })
  assert.deepEqual(resolveLabFsSentinelForOrigins(map, [`${originB}/app`]), {
    kind: 'mounted',
    mount: mountB,
  })
  assert.deepEqual(resolveLabFsSentinelForOrigins(map, ['http://127.0.0.1:41003']), {
    kind: 'unavailable',
    reason: 'origin_unmounted',
  })
  assert.deepEqual(resolveLabFsSentinelForOrigins(map, []), {
    kind: 'unavailable',
    reason: 'no_primary_origin',
  })

  // The scan hand-off resolves each arena cell's own origin; both env entries are always stripped.
  const cellEnv: NodeJS.ProcessEnv = {
    [LAB_FS_SENTINEL_MAP_ENV]: mapJson,
    [LAB_FS_SENTINEL_FILE_ENV]: pathA,
  }
  assert.deepEqual(loadLabFsSentinelFromEnv([originB], cellEnv), { mount: mountB })
  assert.equal(LAB_FS_SENTINEL_MAP_ENV in cellEnv, false)
  assert.equal(LAB_FS_SENTINEL_FILE_ENV in cellEnv, false)
  assert.deepEqual(
    loadLabFsSentinelFromEnv(['http://127.0.0.1:41003'], { [LAB_FS_SENTINEL_MAP_ENV]: mapJson }),
    { refused: 'origin_mismatch' },
  )

  // A map key bound to another origin's descriptor fails closed.
  const swapped = { [LAB_FS_SENTINEL_MAP_ENV]: JSON.stringify({ [originA]: pathB }) }
  assert.throws(() => loadLabFsSentinelMap(swapped), /does not match its descriptor origin/)
  assert.equal(LAB_FS_SENTINEL_MAP_ENV in swapped, false, 'consumed even when malformed')
  assert.throws(() => loadLabFsSentinelMap({ [LAB_FS_SENTINEL_MAP_ENV]: '[]' }), /JSON object/)
})
