/**
 * Wave-0 host transport / custody / sentinel primitives (Rung-1, in-process, no network):
 *   (1) the egress run-limit gate re-reads a live (stall-credited) deadline accessor instead of a frozen base deadline;
 *   (2) a degraded `static_unrecoverable` persona is actively re-probed on its liveness template, cooled by the keeper's
 *       soft-refresh interval, and heals (`broker.persona_auth.healed`, degraded_active back to 0); a dead liveness
 *       verdict is corroborated on another recorded `2xx` GET before death is declared;
 *   (3) the multi-origin FS sentinel map resolves each origin to its own mounted lab and consumes its env entry.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { BrokerDenied } from '../src/server/boundary/transport/broker-types.ts'
import { personaAuthHealthFeed } from '../src/server/boundary/transport/persona-auth-custody.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../src/server/core/budgets/run-safety-budgets-auth.ts'
import type { V9LiveMetrics } from '../src/server/engine/live-bootstrap.ts'
import { assertRunLimit, checkRunLimit } from '../src/server/engine/live-egress.ts'
import {
  LAB_FS_SENTINEL_FILE_ENV,
  LAB_FS_SENTINEL_MAP_ENV,
  loadLabFsSentinelFromEnv,
  loadLabFsSentinelMap,
  resolveLabFsSentinelForOrigins,
} from '../src/server/runtime/lab/lab-fs-sentinel-handoff.ts'
import { mintLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { writeLabFsSentinelDescriptor } from './helpers/fs-sentinel-descriptor.ts'
import {
  type LabWireRequest,
  type LabWireReply,
  labPersona,
  personaBrokerLab,
  tick,
} from './helpers/persona-broker-lab.ts'
import { openPrimedStore } from './helpers/store-template.ts'

// ---- (1) stall-credited egress deadline ----

const metrics = (): V9LiveMetrics => ({
  probesSent: 0,
  costUsd: 0,
  tokens: 0,
  confirmedPersisted: 0,
  startedAt: Date.now(),
  terminationReason: 'completed',
})

/** A real primed store holding one in-budget run: the egress gate reads its budget from SQLite. */
function limitRun(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-egress-limit-'))
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    ...{ requestId: randomUUID(), name: 'Egress limit', seeds: ['https://app-a.example'] },
    environment: 'public',
  })
  const { id: runId } = storage.createRun({
    ...{ requestId: randomUUID(), projectId, goal: 'egress deadline', sourceMode: 'public' },
    ...{ capabilityTier: 1, budgetUsd: 1, budgetRequests: 10, maxRpsPerOrigin: 1 },
    ...{ workerConcurrency: 1, workerMaxTurns: 1 },
  })
  return {
    host: { signal: new AbortController().signal, storage, runtime: liveHostRuntime },
    runId,
  }
}

test('egress run limit re-reads the stall-credited deadline accessor (+240s credit keeps the run alive)', t => {
  const { host, runId } = limitRun(t)
  const baseDeadlineMs = Date.now() - 1 // the frozen base deadline already passed
  let creditedMs = 0
  const effective = () => baseDeadlineMs + creditedMs
  creditedMs = 240_000
  const live = metrics()
  assert.equal(checkRunLimit(host, runId, live, effective), null)
  assert.doesNotThrow(() => assertRunLimit(host, runId, live, effective))
  assert.equal(live.terminationReason, 'completed')

  const frozen = metrics()
  assert.equal(checkRunLimit(host, runId, frozen, baseDeadlineMs), 'timed_out')
  assert.throws(() => assertRunLimit(host, runId, metrics(), baseDeadlineMs), /duration limit/)

  creditedMs = 0 // the accessor is re-read on every check: a withdrawn credit times out
  assert.equal(checkRunLimit(host, runId, metrics(), effective), 'timed_out')
})

// ---- (2) cooled active liveness re-probe + multi-template death corroboration ----

const INTERVAL = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
const TOKEN = 'tok_static_0123456789'

/**
 * A static-bearer persona (no re-auth handler: a confirmed death is unrecoverable) on a real broker whose app
 * answers `route` overrides, then `200` to the live bearer and `401` otherwise; `/admin` is restricted (`401` on a
 * live session too) and `/` is public.
 */
function staticLab(
  t: TestContext,
  route: Record<string, (req: LabWireRequest) => LabWireReply> = {},
) {
  const session = { alive: true }
  const lab = personaBrokerLab(t, {
    personas: [labPersona('s', 'bearer', TOKEN)],
    route: req => {
      if (req.pathname === '/') return { status: 200, headers: { 'content-type': 'text/html' } }
      if (req.authorization !== `Bearer ${TOKEN}` || !session.alive) return { status: 401 }
      if (req.pathname === '/admin') return { status: 401 }
      return route[req.pathname]?.(req) ?? { status: 200 }
    },
  })
  const get = async (path: string) => {
    const res = await lab.send('s', 'GET', path)
    await tick()
    return res.status
  }
  /** A send the degraded fence refuses before the wire. */
  const fenced = async (path: string) => {
    const mark = lab.mark()
    await assert.rejects(lab.send('s', 'GET', path), (e: unknown) => {
      assert.ok(e instanceof BrokerDenied)
      assert.equal(e.reasonCode, 'persona_degraded')
      return true
    })
    assert.deepEqual(lab.wire.slice(mark), [], 'fenced before the wire')
  }
  return { ...lab, session, get, fenced }
}

/** `persona_auth.degraded_active` as the run telemetry derives it from the health feed. */
function degradedActive(t: TestContext, runId: string): () => number {
  const active = new Set<string>()
  const off = personaAuthHealthFeed.subscribe(runId, e => {
    if (e.kind === 'degraded') active.add(e.persona)
    else active.delete(e.persona)
  })
  t.after(off)
  return () => active.size
}

test('degraded static persona heals by a cooled active liveness re-probe (401 -> 200)', async t => {
  const me = { status: 200 }
  const lab = staticLab(t, { '/me': () => me })
  const active = degradedActive(t, lab.runId)
  assert.equal(await lab.get('/me'), 200)
  // Restricted route 401 -> liveness /me confirmed dead (no other known-good GET) -> degraded.
  me.status = 401
  assert.equal(await lab.get('/admin'), 401)
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
  assert.equal(lab.credentialedSince(0).filter(p => p === '/me').length, 2, 'one liveness probe')

  // Inside the cooldown: the fence refuses the send and no active probe goes out; still degraded.
  lab.advance(INTERVAL - 1_000)
  await lab.fenced('/admin')
  assert.equal(active(), 1)

  // Cooldown elapsed: the ONE half-open send's re-probe answers 200 -> healed; the restricted 401 itself stands.
  me.status = 200
  lab.advance(1_000)
  const mark = lab.mark()
  assert.equal(await lab.get('/admin'), 401)
  assert.deepEqual(lab.credentialedSince(mark), ['/admin', '/me'])
  assert.equal(lab.count('broker.persona_auth.healed'), 1)
  assert.equal(active(), 0)
})

test('a degraded persona whose re-probe stays dead is re-probed at most once per interval', async t => {
  const me = { status: 200 }
  const lab = staticLab(t, { '/me': () => me })
  const active = degradedActive(t, lab.runId)
  assert.equal(await lab.get('/me'), 200)
  me.status = 401
  await lab.get('/admin')
  lab.advance(INTERVAL)
  const mark = lab.mark()
  assert.equal(await lab.get('/admin'), 401)
  await lab.fenced('/admin')
  assert.deepEqual(
    lab.credentialedSince(mark),
    ['/admin', '/me'],
    'the second send inside the new cooldown sends nothing',
  )
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
})

test('single-endpoint 401 with another healthy okGets template never bricks the persona', async t => {
  const me = { status: 200 }
  const lab = staticLab(t, { '/me': () => me })
  const active = degradedActive(t, lab.runId)
  await lab.get('/me')
  await lab.get('/projects')
  // The liveness template itself now answers 401; /projects still answers 200 -> death not corroborated.
  me.status = 401
  const mark = lab.mark()
  assert.equal(await lab.get('/me'), 401)
  assert.deepEqual(lab.credentialedSince(mark), ['/me', '/projects'])
  assert.equal(lab.count('broker.persona_auth.death_uncorroborated'), 1)
  assert.equal(lab.count('broker.persona_auth.degraded'), 0)
  assert.equal(lab.count('broker.session_self_brick_quarantined'), 0)
  assert.equal(active(), 0)
  // The alive witness paces the next liveness probe like an `alive` verdict.
  const paced = lab.mark()
  assert.equal(await lab.get('/admin'), 401)
  assert.deepEqual(lab.credentialedSince(paced), ['/admin'])
  assert.equal(lab.count('broker.persona_auth.degraded'), 0)
})

test('a liveness template superseded by promotion never corroborates (public first GET)', async t => {
  const lab = staticLab(t)
  const active = degradedActive(t, lab.runId)
  await lab.get('/')
  await lab.get('/api/projects')
  // `/` answered 2xx first, but a previously-2xx authenticated GET now answers 401 -> promoted.
  lab.session.alive = false
  const mark = lab.mark()
  assert.equal(await lab.get('/api/projects'), 401)
  assert.deepEqual(
    lab.credentialedSince(mark),
    ['/api/projects'],
    'the superseded public `/` is never probed as a witness',
  )
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
})

test('clean twin: a corroborated death (both known-good GETs dead) still degrades', async t => {
  const lab = staticLab(t)
  const active = degradedActive(t, lab.runId)
  await lab.get('/me')
  await lab.get('/projects')
  lab.session.alive = false
  const mark = lab.mark()
  assert.equal(await lab.get('/me'), 401)
  assert.deepEqual(lab.credentialedSince(mark), ['/me', '/projects'])
  assert.equal(lab.count('broker.persona_auth.death_uncorroborated'), 0)
  assert.equal(lab.count('broker.persona_auth.degraded'), 1)
  assert.equal(active(), 1)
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
