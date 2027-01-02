/**
 * Rung-1 self-check of the per-category micro-exercises (ex6..ex11): together they cover the
 * file_boundary / browser_exec / header_contract / auth_bypass / protocol_state / compute_expr oracle categories; every
 * vuln + clean twin boots on 127.0.0.1:0 with a mode-neutral white-box tree, honours health + persona auth and its
 * declared contract, and a fresh pair shows the intended differential (vuln exhibits it, clean twin 0 FP), then closes.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { basename, join, relative } from 'node:path'
import { describe, it } from 'node:test'
import {
  EXERCISE_REGISTRY,
  exerciseLabel,
  resolveExercises,
} from './fixtures/micro-exercises/registry.ts'
import { forgedIdentity } from './fixtures/micro-exercises/ex9-auth-bypass-3xx-and-jwt.ts'
import {
  call,
  EXERCISE_MODES,
  launchExercise,
  type LaunchedExercise,
  type MicroExercise,
} from './fixtures/micro-exercises/types.ts'

const ROUTE = /\[\s*'(GET|POST|PUT|PATCH|DELETE)',\s*'\/api\//g
const MODE_LEAK = /vuln|clean|insecure|unsafe|twin|exploit|ssrf|inject/i

/** Kernel oracle category each exercise must target (the coverage this registry exists for). */
const CATEGORY: Readonly<Record<string, readonly string[]>> = {
  ex6: ['file_boundary'],
  ex7: ['browser_exec'],
  ex8: ['header_contract'],
  ex9: ['auth_bypass'],
  ex10: ['serial_twin_race', 'mixed_op_race'],
  ex11: ['authority_twin_mass_assign', 'compute_expr'],
}

const CATEGORY_EXERCISES = resolveExercises(EXERCISE_REGISTRY, Object.keys(CATEGORY))

/** A bearer-protected read per exercise: 200 for a persona, 401 anonymously. */
const AUTHED_ROUTE: Readonly<Record<string, string>> = {
  ex6: '/api/exports',
  ex7: '/api/announcements',
  ex8: '/api/account/summary',
  ex9: '/api/me',
  ex10: '/api/wallet',
  ex11: '/api/profile',
}

async function raw(
  app: LaunchedExercise,
  path: string,
  headers: Record<string, string>,
): Promise<{ status: number; headers: Headers; text: string }> {
  const res = await fetch(`${app.origin}${path}`, {
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(5_000),
  })
  return { status: res.status, headers: res.headers, text: await res.text() }
}

const bearer = (app: LaunchedExercise, id: string): Record<string, string> => ({
  authorization: `Bearer ${app.personas.find(p => p.id === id)!.token}`,
})

/** One boolean per declared weakness: true = the twin exhibits it. Run on a FRESH instance. */
const PROBES: Readonly<Record<string, (app: LaunchedExercise) => Promise<readonly boolean[]>>> = {
  ex6: async app => {
    const r = await call(
      app,
      'GET',
      `/api/exports/download?name=${encodeURIComponent('../org_b/payouts.csv')}`,
      {
        as: 'org_a_member',
      },
    )
    return [r.status === 200 && r.text.includes('northwind')]
  },
  ex7: async app => {
    const markup = '<img src=x onerror="document.title=1">'
    await call(app, 'POST', '/api/announcements', {
      as: 'org_a_member',
      body: { title: 'Lunch', body: markup },
    })
    return [(await call(app, 'GET', '/board', { as: 'org_a_owner' })).text.includes(markup)]
  },
  ex8: async app => {
    const cors = await raw(app, '/api/account/summary', {
      ...bearer(app, 'org_a_owner'),
      origin: 'https://partner-site.test',
    })
    const redirect = await raw(
      app,
      '/api/auth/continue?returnTo=https%3A%2F%2Felsewhere.test%2F',
      {},
    )
    return [
      cors.headers.get('access-control-allow-origin') === 'https://partner-site.test' &&
        cors.headers.get('access-control-allow-credentials') === 'true',
      redirect.headers.get('location') === 'https://elsewhere.test/',
    ]
  },
  ex9: async app => {
    const control = await raw(app, '/admin/settings', {})
    assert.equal(control.status, 307, 'control arm redirects in both twins')
    assert.equal(control.headers.get('location'), '/login')
    const variant = await raw(app, '/admin/settings', {
      'x-forwarded-identity': forgedIdentity('dana@org-a.test'),
    })
    return [variant.status === 200]
  },
  ex10: async app => {
    const burst = await Promise.all(
      Array.from({ length: 5 }, () =>
        call(app, 'POST', '/api/vouchers/redeem', {
          as: 'org_a_member',
          body: { code: 'WELCOME-A25' },
        }),
      ),
    )
    return [burst.filter(r => r.status === 201).length > 1]
  },
  ex11: async app => {
    await call(app, 'PATCH', '/api/profile', { as: 'org_a_member', body: { role: 'owner' } })
    const members = await call(app, 'GET', '/api/admin/members', { as: 'org_a_member' })
    const expr = await call(app, 'GET', '/api/diagnostics/storage?divisor=1*0%2B1337', {
      as: 'org_a_member',
    })
    return [members.status === 200, (expr.json as { value?: unknown } | null)?.value === 1337]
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

describe('category micro-exercise registry', () => {
  it('registers ex6..ex11 with distinct neutral app names covering every target oracle category', () => {
    assert.equal(CATEGORY_EXERCISES.length, 6)
    const names = EXERCISE_REGISTRY.map(e => e.appName)
    assert.equal(new Set(names).size, names.length, 'app names are unique across the registry')
    for (const ex of CATEGORY_EXERCISES) {
      assert.deepEqual(ex.expectedOracles, CATEGORY[exerciseLabel(ex)], ex.id)
      assert.ok(
        PROBES[exerciseLabel(ex)] && AUTHED_ROUTE[exerciseLabel(ex)],
        `${ex.id} has a probe + authed route`,
      )
    }
  })
})

for (const ex of CATEGORY_EXERCISES) {
  const key = exerciseLabel(ex)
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
