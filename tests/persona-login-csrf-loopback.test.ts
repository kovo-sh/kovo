import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  createProjectPersona,
  frameForSessionOrigin,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { Store } from '../src/server/store.ts'
import {
  AUTH_STACK_EMAIL,
  AUTH_STACK_PASSWORD,
  startAuthStack,
} from './fixtures/auth-stack-loopback.ts'
import type { AuthStack } from './fixtures/auth-stack-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'

const cases: Array<[string, AuthStack]> = [
  ['NextAuth JSON requires CSRF in the body', { kind: 'nextauth', encoding: 'json' }],
  ['NextAuth form requires CSRF in the body', { kind: 'nextauth', encoding: 'form' }],
  ['Sanctum requires the decoded XSRF cookie echo', { kind: 'sanctum' }],
  ['Django accepts a content-first CSRF meta tag', { kind: 'django', csrfSource: 'content-first' }],
  ['Django accepts a name-first CSRF meta tag', { kind: 'django', csrfSource: 'name-first' }],
  [
    'Django accepts the CSRF cookie with a same-origin Referer',
    { kind: 'django', csrfSource: 'cookie' },
  ],
  [
    'Dual session carries the access_token body field through refresh',
    { kind: 'dual', bearerSource: 'access_token' },
  ],
  ['Dual session carries the token body field', { kind: 'dual', bearerSource: 'token' }],
  [
    'Dual session carries the opaque Authorization response bearer',
    { kind: 'dual', bearerSource: 'authorization' },
  ],
]

test(
  'persona login CSRF and dual credentials over real loopback HTTP',
  { timeout: 4_500 },
  async t => {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    // One Store for the whole suite: each case isolates by its own project, persona and manager.
    // A fresh on-disk Store per case paid nine fsync-bound SQLite bootstraps against the shared
    // parent budget, and gate disk contention stretched them until a late case was cancelled.
    const dir = mkdtempSync(join(tmpdir(), 'kovo-auth-stack-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    for (const [name, stack] of cases) {
      await t.test(name, async t => {
        const fixture = await startAuthStack(stack)
        t.after(fixture.close)
        const manager = new PersonaAuthManager({ timeoutMs: 1_000 })
        t.after(() => manager.stopAll())

        const { id: projectId } = storage.createProject({
          requestId: randomUUID(),
          name: 'Auth loopback',
          environment: 'local-lab',
          seeds: [fixture.origin],
        })
        const { id, handle } = createProjectPersona(storage, {
          requestId: randomUUID(),
          projectId,
          handle: 'member',
          roleLabel: 'Member',
          authKind: 'login',
          originAllowlist: [fixture.origin],
          secret: AUTH_STACK_PASSWORD,
          canaryMarkers: [],
          loginConfig: {
            adapter: 'json',
            email: AUTH_STACK_EMAIL,
            loginUrl: fixture.loginUrl,
            csrfPrefetchUrl: fixture.csrfPrefetchUrl,
            refreshUrl: fixture.refreshUrl,
            // The bearer replay probe needs the fixture's authenticated view (a lone token is never trusted unprobed).
            verifyPath: '/me',
            headers: { 'content-type': fixture.contentType },
            // This stack's own login flag is the operator's to declare: Kovo adds no body field of its own.
            ...(stack.kind === 'nextauth' ? { extraBodyFields: { json: true } } : {}),
          },
        })
        const result = succeeded(
          await manager.authenticatePersona(storage, projectId, id, t.signal),
        )
        assert.equal(result.headerType, stack.kind === 'dual' ? 'bearer' : 'cookie')

        const savedSession = () => resolveRunPersonas(storage, projectId, [id]).get(handle)?.session
        const session = savedSession()
        assert.ok(session)
        const frame = frameForSessionOrigin(
          session,
          [fixture.origin],
          requireCanonicalOrigin(fixture.origin),
        )
        assert.ok(frame)
        async function me(headers: Record<string, string>): Promise<number> {
          const res = await fetch(`${fixture.origin}/me`, { headers, signal: t.signal })
          await res.arrayBuffer()
          return res.status
        }
        assert.equal(await me(frame.headers), 200)

        if (stack.kind === 'dual') {
          assert.equal(result.session?.bundle?.v, 2)
          assert.equal(session.bundle?.v, 2)
          assert.ok(
            session.bundle?.cookies?.some(cookie => cookie.name === 'sessionid' && cookie.httpOnly),
          )
          assert.equal(session.bundle?.headers?.Authorization, `Bearer ${session.value}`)
          assert.equal(await me({ Cookie: frame.headers.Cookie! }), 401)
          assert.equal(await me({ Authorization: frame.headers.Authorization! }), 401)
        }

        if (fixture.refreshUrl) {
          assert.ok(result.refresh)
          await result.refresh(t.signal)
          const rotated = savedSession()
          assert.equal(rotated?.bundle?.v, 2)
          assert.deepEqual(rotated.bundle.cookies, session.bundle?.cookies)
          const refreshedFrame = frameForSessionOrigin(
            rotated,
            [fixture.origin],
            requireCanonicalOrigin(fixture.origin),
          )
          assert.ok(refreshedFrame)
          assert.notEqual(refreshedFrame.headers.Authorization, frame.headers.Authorization)
          assert.equal(await me(refreshedFrame.headers), 200)
        }
      })
    }
  },
)
