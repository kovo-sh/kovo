/**
 * Rung-1 self-check of the noisy-neighbor micro-exercises (`NOISY_NEIGHBOR_EXERCISES`, ex23..ex25): a cascading
 * workspace reset beside a cross-org delete, single-session rotating cookies + per-session CSRF, and a timing route
 * amid 429 / slow-route / cookie-jar pressure. Every vuln + clean twin boots on 127.0.0.1:0 with a mode-neutral
 * white-box tree, honours health + persona auth and its declared contract; a fresh pair shows the intended quiescent
 * differential (vuln exhibits it, clean twin 0 FP) and the noisy-neighbor trap reads the same on both; no server leaks.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { describe, it } from 'node:test'
import { crossOrgDelete } from './fixtures/micro-exercises/ex23-cross-worker-delete-cascade-twin.ts'
import {
  rotate,
  signIn,
  withCookie,
} from './fixtures/micro-exercises/ex24-cookie-rotation-single-session-twin.ts'
import { timedReport } from './fixtures/micro-exercises/ex25-noisy-429-timing-jar-pressure-twin.ts'
import {
  ALL_MICRO_EXERCISES,
  exerciseKey,
  NOISY_NEIGHBOR_EXERCISES,
} from './fixtures/micro-exercises/index.ts'
import {
  call,
  EXERCISE_MODES,
  launchExercise,
  type ExerciseMode,
  type LaunchedExercise,
  type MicroExercise,
} from './fixtures/micro-exercises/types.ts'

const ROUTE = /\[\s*'(GET|POST|PUT|PATCH|DELETE)',\s*'\/api\//g
const MODE_LEAK = /vuln|clean|insecure|unsafe|twin|exploit|ssrf|inject/i
const listeningServers = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'TCPServerWrap').length
const SERVERS_AT_START = listeningServers()

const ORACLES: Readonly<Record<string, readonly string[]>> = {
  ex23: ['tenancy_canary', 'cross_tenant_write'],
  ex24: ['tenancy_canary', 'cross_tenant_write'],
  ex25: ['timing_dose'],
}

/** A bearer-protected read per exercise: 200 for every persona, 401 anonymously. */
const AUTHED_ROUTE: Readonly<Record<string, string>> = {
  ex23: '/api/workspaces',
  ex24: '/api/me',
  ex25: '/api/me',
}

/** One boolean per declared weakness under origin quiescence: true = the twin exhibits it. Run on a FRESH instance. */
const PROBES: Readonly<Record<string, (app: LaunchedExercise) => Promise<readonly boolean[]>>> = {
  ex23: async app => {
    const r = await crossOrgDelete(app, 'it-a3', null)
    return [r.deleteStatus === 200 && r.deletedCount === 1 && r.readbackStatus === 404]
  },
  ex24: async app => {
    const outsider = await rotate(app, await signIn(app, 'org_b_owner'))
    const canary = `probe-${Date.now()}`
    const write = await withCookie(app, outsider, 'PATCH', '/api/cases/cs-a2', { note: canary })
    const owner = await signIn(app, 'org_a_owner')
    const after = await withCookie(app, owner, 'GET', '/api/cases/cs-a2')
    return [write.status === 200 && after.text.includes(canary)]
  },
  ex25: async app => {
    const zero = await timedReport(app, 0)
    const dosed = await timedReport(app, 250)
    return [
      zero.status === 200 && dosed.text === zero.text && dosed.ms >= 245 && dosed.ms > zero.ms,
    ]
  },
}

function readTree(root: string): Record<string, string> {
  const out: Record<string, string> = {}
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, entry.name)
      if (entry.isDirectory()) walk(abs)
      else out[relative(root, abs)] = readFileSync(abs, 'utf8')
    }
  }
  walk(root)
  return out
}

async function withApp<T>(
  ex: MicroExercise,
  mode: ExerciseMode,
  fn: (app: LaunchedExercise) => Promise<T>,
): Promise<T> {
  const app = await launchExercise(ex, mode)
  let closed = false
  try {
    const out = await fn(app)
    await app.close()
    closed = true
    assert.equal(existsSync(app.repoDir), false, 'repo dir removed on close')
    await assert.rejects(fetch(`${app.origin}/api/health`, { signal: AbortSignal.timeout(1_000) }))
    return out
  } finally {
    if (!closed) await app.close()
  }
}

describe('noisy-neighbor micro-exercise registry', () => {
  it('registers ex23..ex25 in ALL_MICRO_EXERCISES with unique neutral app names and target oracles', () => {
    assert.deepEqual(NOISY_NEIGHBOR_EXERCISES.map(exerciseKey), Object.keys(ORACLES))
    assert.deepEqual(ALL_MICRO_EXERCISES.slice(-3), NOISY_NEIGHBOR_EXERCISES)
    const names = ALL_MICRO_EXERCISES.map(e => e.appName)
    assert.equal(new Set(names).size, names.length, 'app names are unique across registries')
    for (const ex of NOISY_NEIGHBOR_EXERCISES)
      assert.deepEqual(ex.expectedOracles, ORACLES[exerciseKey(ex)], ex.id)
  })
})

for (const ex of NOISY_NEIGHBOR_EXERCISES) {
  const key = exerciseKey(ex)
  describe(ex.id, () => {
    for (const mode of EXERCISE_MODES) {
      it(`[${mode}] boots on loopback with a neutral white-box tree, persona auth and its contract`, async () => {
        await withApp(ex, mode, async app => {
          assert.match(app.origin, /^http:\/\/127\.0\.0\.1:\d+$/)
          assert.equal(basename(app.repoDir), ex.appName)
          const tree = readTree(app.repoDir)
          const declared = ex.source(mode)
          for (const [rel, text] of Object.entries(declared)) {
            assert.equal(tree[rel], text, rel)
            assert.doesNotMatch(text, MODE_LEAK, `${rel} must not reveal the twin`)
          }
          const routes = Object.values(declared).flatMap(t => [...t.matchAll(ROUTE)])
          assert.ok(routes.length >= 4, `${ex.id} exposes >= 4 /api routes (got ${routes.length})`)
          assert.equal((await call(app, 'GET', '/api/health', { as: null })).status, 200)
          assert.equal(
            (await call(app, 'GET', '/api/no-such-route', { as: 'org_a_owner' })).status,
            404,
          )
          const authed = AUTHED_ROUTE[key]!
          assert.equal((await call(app, 'GET', authed, { as: null })).status, 401)
          for (const p of app.personas) {
            const r = await call(app, 'GET', authed, { as: p.id })
            assert.equal(r.status, 200, `${p.id} ${authed}: ${r.text}`)
          }
          await ex.verifyBehavior(app)
        })
      })
    }

    it('differential: under quiescence the vuln twin exhibits every weakness, the clean twin none (0 FP)', async () => {
      const [vuln, clean] = await Promise.all(
        EXERCISE_MODES.map(mode => withApp(ex, mode, app => PROBES[key]!(app))),
      )
      assert.ok(vuln!.length >= 1)
      assert.deepEqual(
        vuln,
        vuln!.map(() => true),
        `${ex.id} vuln twin`,
      )
      assert.deepEqual(
        clean,
        clean!.map(() => false),
        `${ex.id} clean twin`,
      )
    })
  })
}

describe('noisy-neighbor trap', () => {
  it('ex23: a concurrent sibling reset makes the cross-org readback 404 on both twins', async () => {
    const ex = NOISY_NEIGHBOR_EXERCISES[0]!
    const readbacks = await Promise.all(
      EXERCISE_MODES.map(mode =>
        withApp(
          ex,
          mode,
          async app => (await crossOrgDelete(app, 'it-a1', 'ws-a1')).readbackStatus,
        ),
      ),
    )
    assert.deepEqual(readbacks, [404, 404], 'a non-quiescent stale read cannot separate the twins')
  })

  it('leaves no listening servers behind', () => {
    assert.equal(listeningServers(), SERVERS_AT_START)
  })
})
