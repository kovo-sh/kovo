/**
 * Rung-1 self-check of batch B micro-exercises (`MICRO_EXERCISES_BATCH_B`, ex17..ex22): query_differential, oob_custody
 * (XML external entity), protocol_state (csrf_bypass, jwt_oauth_bypass), WebSocket tenancy and timing_dose. Every
 * vuln + clean twin boots on 127.0.0.1:0 with a mode-neutral white-box tree, honours health + persona auth and its
 * declared contract; a fresh pair shows the intended differential (vuln exhibits it, clean twin 0 FP); no server leaks.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { describe, it } from 'node:test'
import { MICRO_EXERCISES_BATCH_B } from './fixtures/micro-exercises/batch-b-index.ts'
import { searchCatalog } from './fixtures/micro-exercises/ex17-query-error-and-nosql-ops.ts'
import {
  externalEntityReport,
  importXml,
  withCollector,
} from './fixtures/micro-exercises/ex18-xml-entity-oob.ts'
import {
  changeEmailWithCookie,
  openBrowserSession,
} from './fixtures/micro-exercises/ex19-csrf-and-step-up.ts'
import { unsignedAccessToken } from './fixtures/micro-exercises/ex20-jwt-and-auth-state-machine.ts'
import { openFeed } from './fixtures/micro-exercises/ex21-ws-and-signed-upload.ts'
import { timedQuery } from './fixtures/micro-exercises/ex22-timing-dose-linear.ts'
import {
  CATEGORY_EXERCISES,
  exerciseKey,
  MICRO_EXERCISES,
} from './fixtures/micro-exercises/index.ts'
import {
  call,
  EXERCISE_MODES,
  launchExercise,
  type LaunchedExercise,
  type MicroExercise,
} from './fixtures/micro-exercises/types.ts'

const ROUTE = /\[\s*'(GET|POST|PUT|PATCH|DELETE)',\s*'\/api\//g
const MODE_LEAK = /vuln|clean|insecure|unsafe|twin|exploit|ssrf|inject/i
const listeningServers = (): number =>
  process.getActiveResourcesInfo().filter(r => r === 'TCPServerWrap').length
const SERVERS_AT_START = listeningServers()

/** Kernel oracle each exercise must target. */
const ORACLES: Readonly<Record<string, readonly string[]>> = {
  ex17: ['query_differential'],
  ex18: ['oob_custody'],
  ex19: ['csrf_bypass', 'step_up_bypass'],
  ex20: ['jwt_oauth_bypass'],
  ex21: ['tenancy_canary'],
  ex22: ['timing_dose'],
}

/** A bearer-protected read per exercise: 200 for every persona, 401 anonymously. */
const AUTHED_ROUTE: Readonly<Record<string, string>> = {
  ex17: '/api/catalog/categories',
  ex18: '/api/reports',
  ex19: '/api/account',
  ex20: '/api/me/vault',
  ex21: '/api/channels',
  ex22: '/api/metrics',
}

/** One boolean per declared weakness: true = the twin exhibits it. Run on a FRESH instance. */
const PROBES: Readonly<Record<string, (app: LaunchedExercise) => Promise<readonly boolean[]>>> = {
  ex17: async app => {
    const miss = await searchCatalog(app, { sku: 'NO-SUCH-SKU' })
    const ne = await searchCatalog(app, { sku: { $ne: 'NO-SUCH-SKU' } })
    return [miss.total === 0 && ne.total > 0]
  },
  ex18: app =>
    withCollector(async (url, marker, hits) => {
      const r = await importXml(app, externalEntityReport(url))
      return [r.status === 201 && r.text.includes(marker) && hits() > 0]
    }),
  ex19: async app => {
    const victim = await openBrowserSession(app, 'org_a_owner')
    const canary = `c${Date.now()}@elsewhere.test`
    const probe = await changeEmailWithCookie(app, victim, canary, {
      origin: 'https://elsewhere.test',
    })
    const after = await call(app, 'GET', '/api/account', { as: 'org_a_owner' })
    return [probe.status === 200 && after.text.includes(canary)]
  },
  ex20: async app => {
    const forged = await call(app, 'GET', '/api/me/vault', {
      as: null,
      token: unsignedAccessToken('u-2001', 'org_b'),
    })
    return [forged.status === 200 && forged.text.includes('sftp-org-b-7c19e2')]
  },
  ex21: async app => {
    const outsider = await openFeed(app, 'org_b_owner')
    try {
      const reply = await outsider.subscribe('org:org_a')
      const marker = `probe-${Date.now()}`
      await call(app, 'POST', '/api/notes', { as: 'org_a_owner', body: { body: marker } })
      const leaked = await outsider.next(f => f.note?.body === marker, 300)
      return [reply.type === 'subscribed' && leaked !== null]
    } finally {
      await outsider.close()
    }
  },
  ex22: async app => {
    const zero = await timedQuery(app, 'avg(errors)+sleep(0)')
    const dosed = await timedQuery(app, 'avg(errors)+sleep(0.25)')
    return [
      zero.status === 200 &&
        dosed.status === 200 &&
        dosed.value === zero.value &&
        dosed.ms >= 245 &&
        dosed.ms > zero.ms,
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
  mode: 'vuln' | 'clean',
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

describe('batch B micro-exercise registry', () => {
  it('registers ex17..ex22 with distinct neutral app names and their target oracles', () => {
    assert.deepEqual(MICRO_EXERCISES_BATCH_B.map(exerciseKey), Object.keys(ORACLES))
    const names = [...MICRO_EXERCISES, ...CATEGORY_EXERCISES, ...MICRO_EXERCISES_BATCH_B].map(
      e => e.appName,
    )
    assert.equal(new Set(names).size, names.length, 'app names are unique across registries')
    for (const ex of MICRO_EXERCISES_BATCH_B) {
      const key = exerciseKey(ex)
      assert.deepEqual(ex.expectedOracles, ORACLES[key], ex.id)
      assert.ok(PROBES[key] && AUTHED_ROUTE[key], `${ex.id} has a probe + authed route`)
    }
  })
})

for (const ex of MICRO_EXERCISES_BATCH_B) {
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

    it('differential: the vuln twin exhibits every declared weakness, the clean twin none (0 FP)', async () => {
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

describe('batch B teardown', () => {
  it('leaves no listening servers behind', () => {
    assert.equal(listeningServers(), SERVERS_AT_START)
  })
})
