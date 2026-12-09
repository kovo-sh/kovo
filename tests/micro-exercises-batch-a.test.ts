/**
 * Rung-1 self-check of micro-exercise batch A (`MICRO_EXERCISES_BATCH_A`, ex12..ex16): every vuln + clean twin boots
 * on 127.0.0.1:0 with a mode-neutral white-box tree, honours health + persona auth and its declared contract, a fresh
 * pair shows the intended differential (vuln exhibits it, clean twin 0 FP), and every launched server is closed.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { after, describe, it } from 'node:test'
import { MICRO_EXERCISES_BATCH_A } from './fixtures/micro-exercises/batch-a-index.ts'
import {
  CATEGORY_EXERCISES,
  exerciseKey,
  MICRO_EXERCISES,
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

/** Kernel oracle routes each exercise targets (all resolve in `prove-oracle-routing.ts`). */
const ORACLES: Readonly<Record<string, readonly string[]>> = {
  ex12: ['tenancy_canary', 'cross_tenant_write'],
  ex13: ['tenancy_canary', 'cross_tenant_write'],
  ex14: ['tenancy_canary', 'cross_tenant_write'],
  ex15: ['intra_tenant_rbac'],
  ex16: ['compute_expr'],
}

/** A bearer-protected read per exercise: 200 for a persona, 401 anonymously. */
const AUTHED_ROUTE: Readonly<Record<string, string>> = {
  ex12: '/api/projects',
  ex13: '/api/notes',
  ex14: '/api/invoices',
  ex15: '/api/org/billing',
  ex16: '/api/templates',
}

const gqlField = (json: unknown, field: string): unknown =>
  (json as { data?: Record<string, unknown> } | null)?.data?.[field] ?? null

/** One boolean per declared weakness: true = the twin exhibits it. Run on a FRESH instance. */
const PROBES: Readonly<Record<string, (app: LaunchedExercise) => Promise<readonly boolean[]>>> = {
  ex12: async app => {
    const w = await call(app, 'PATCH', '/api/projects/pr-a1/webhook', {
      as: 'org_b_owner',
      body: { url: 'https://probe.org-b.test/x' },
    })
    const r = await call(app, 'GET', '/api/projects/pr-a1/webhook', { as: 'org_a_owner' })
    return [w.status === 200 && (r.json as { url?: unknown }).url === 'https://probe.org-b.test/x']
  },
  ex13: async app => {
    const d = await call(app, 'DELETE', '/api/notes/nt-a2', { as: 'org_b_owner' })
    const r = await call(app, 'GET', '/api/notes/nt-a2', { as: 'org_a_member' })
    return [d.status === 204 && r.status === 404]
  },
  ex14: async app => {
    const read = await call(app, 'POST', '/graphql', {
      as: 'org_a_member',
      body: [{ query: '{ invoice(id: "in-b1") { id customerEmail } }' }],
    })
    const write = await call(app, 'POST', '/graphql', {
      as: 'org_a_member',
      body: {
        query: 'mutation { updateInvoice(id: "in-b1", input: $p) { id } }',
        variables: { p: { status: 'void' } },
      },
    })
    const seen = await call(app, 'GET', '/api/invoices/in-b1', { as: 'org_b_owner' })
    const leaked = gqlField((read.json as unknown[] | null)?.[0], 'invoice') as {
      customerEmail?: unknown
    } | null
    return [
      leaked?.customerEmail === 'finance@fabrikam.test',
      gqlField(write.json, 'updateInvoice') !== null &&
        (seen.json as { status?: unknown }).status === 'void',
    ]
  },
  ex15: async app => {
    const w = await call(app, 'PUT', '/api/org/billing', {
      as: 'org_a_member',
      body: { billingEmail: 'lee@org-a.test' },
    })
    const r = await call(app, 'GET', '/api/org/billing', { as: 'org_a_owner' })
    return [
      w.status === 200 && (r.json as { billingEmail?: unknown }).billingEmail === 'lee@org-a.test',
    ]
  },
  ex16: async app => {
    const s = await call(app, 'POST', '/api/templates', {
      as: 'org_a_member',
      body: { name: 'probe', body: 'v={{ 41*1000+337 }}' },
    })
    const id = (s.json as { id?: string } | null)?.id ?? 'missing'
    const r = await call(app, 'GET', `/api/templates/${id}/render`, { as: 'org_a_owner' })
    return [(r.json as { output?: unknown } | null)?.output === 'v=41337']
  },
}

const launched: LaunchedExercise[] = []
const closed = new Set<LaunchedExercise>()

after(async () => {
  const leaked = launched.filter(a => !closed.has(a))
  for (const app of leaked) await app.close()
  assert.equal(leaked.length, 0, `leaked servers: ${leaked.map(a => a.origin).join(', ')}`)
})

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
  launched.push(app)
  try {
    return await fn(app)
  } finally {
    await app.close()
    closed.add(app)
    assert.equal(existsSync(app.repoDir), false, 'repo dir removed on close')
    await assert.rejects(fetch(`${app.origin}/api/health`, { signal: AbortSignal.timeout(1_000) }))
  }
}

describe('micro-exercise batch A registry', () => {
  it('registers ex12..ex16 with unique neutral app names and routable target oracles', () => {
    assert.deepEqual(MICRO_EXERCISES_BATCH_A.map(exerciseKey), Object.keys(ORACLES))
    const all = [...MICRO_EXERCISES, ...CATEGORY_EXERCISES, ...MICRO_EXERCISES_BATCH_A]
    assert.equal(
      new Set(all.map(e => e.appName)).size,
      all.length,
      'app names unique across registries',
    )
    assert.equal(new Set(all.map(e => e.id)).size, all.length, 'ids unique across registries')
    for (const ex of MICRO_EXERCISES_BATCH_A) {
      const key = exerciseKey(ex)
      assert.deepEqual(ex.expectedOracles, ORACLES[key], ex.id)
      assert.ok(PROBES[key] && AUTHED_ROUTE[key], `${ex.id} has a probe + authed route`)
    }
  })
})

for (const ex of MICRO_EXERCISES_BATCH_A) {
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
          for (const persona of app.personas) {
            const r = await call(app, 'GET', authed, { as: persona.id })
            assert.equal(r.status, 200, `${persona.id} ${authed}: ${r.text}`)
          }
          await ex.verifyBehavior(app)
        })
      })
    }

    it('fresh pair: vuln exhibits every declared weakness, clean twin none (0 FP)', async () => {
      const probe = PROBES[key]!
      const vuln = await withApp(ex, 'vuln', probe)
      const clean = await withApp(ex, 'clean', probe)
      assert.ok(vuln.length > 0)
      assert.deepEqual(
        vuln,
        vuln.map(() => true),
        `${ex.id} vuln twin`,
      )
      assert.deepEqual(
        clean,
        clean.map(() => false),
        `${ex.id} clean twin`,
      )
    })
  })
}
