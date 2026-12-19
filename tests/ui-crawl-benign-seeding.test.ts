/**
 * Benign UI-crawl safety + EntityFactory seeding regression: the WireTap classifier hard-aborts logout / DELETE /
 * destructive GraphQL mutations, and benign framework-RPC creates captured by the WireTap flow into the Plane-1
 * `CapturedWireVault` and seed `RunEntityFactory` recipes — with zero raw cookie / Authorization bytes in any
 * recorded frame.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { describe, test } from 'node:test'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import {
  BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX,
  BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX,
  BrowserWirePlaceholderVault,
} from '../src/server/boundary/browser/scoped-browser-wire-vault.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapCapturedFrame,
  WireTapContext,
  WireTapDeps,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import type { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { sessionDestructiveLogoutDenial } from '../src/server/boundary/transport/session-destructive-path.ts'
import { SHARED_SESSION_END_CUSTODY } from '../src/server/boundary/transport/session-end-carriers.ts'
import { CapturedWireVault } from '../src/server/engine/captured-wire-vault.ts'
import { getRunCanaryRegistry } from '../src/server/engine/entity-factory.ts'
import { PersonaObjectLedger } from '../src/server/engine/persona-object-ledger.ts'

const APP = 'https://app.crawl.example'

// ---- WireTap classifier --------------------------------------------------------------------------------------------

function classify(method: string, path: string, body?: string) {
  return classifyBrowserHttpRequest({
    method,
    url: `${APP}${path}`,
    ...(body !== undefined ? { body } : {}),
    tier: 2,
    canRead: origin => origin === APP,
    allowLocalLab: false,
    scopePolicy: undefined,
    harvestMode: 'safe_interactive',
  })
}

describe('safe_interactive WireTap classifier aborts destructive requests', () => {
  test('any DELETE and a destructive GraphQL mutation are hard-aborted', () => {
    const del = classify('DELETE', '/api/projects/42')
    assert.equal(del.allowed, false)
    assert.equal(del.reason, 'harvest_delete_blocked')
    const gql = classify(
      'POST',
      '/graphql',
      JSON.stringify({ query: 'mutation Bye { deleteAccount { ok } }', variables: {} }),
    )
    assert.equal(gql.allowed, false)
    assert.equal(gql.reason, 'harvest_session_destructive')
  })

  test('benign framework-RPC creates stay admitted (control)', () => {
    assert.equal(
      classify('POST', '/api/trpc/project.create', '{"json":{"name":"a"}}').allowed,
      true,
    )
    const create = JSON.stringify({ query: 'mutation C { createProject(name: "a") { id } }' })
    assert.equal(classify('POST', '/graphql', create).allowed, true)
  })
})

describe('authenticated logout admission guard', () => {
  test('persona hitting /logout without opt-in is denied; opt-in, anon, and non-logout paths are not', () => {
    const denial = sessionDestructiveLogoutDenial(
      { personaHandle: 'owner' },
      '/logout',
      SHARED_SESSION_END_CUSTODY,
    )
    assert.equal(denial?.matchedRule, 'session_guard:authenticated_logout')
    assert.ok(
      sessionDestructiveLogoutDenial(
        { personaHandle: 'owner' },
        '/account/log%6Fut',
        SHARED_SESSION_END_CUSTODY,
      ),
    )
    const optIn = { personaHandle: 'owner', allowSessionDestructive: true }
    assert.equal(sessionDestructiveLogoutDenial(optIn, '/logout', SHARED_SESSION_END_CUSTODY), null)
    assert.equal(sessionDestructiveLogoutDenial({}, '/logout', SHARED_SESSION_END_CUSTODY), null)
    assert.equal(
      sessionDestructiveLogoutDenial(
        { personaHandle: 'owner' },
        '/settings',
        SHARED_SESSION_END_CUSTODY,
      ),
      null,
    )
  })
})

// ---- WireTap -> CapturedWireVault -> RunEntityFactory seeding ----------------------------------------------------

const FLIGHT_HEAD = '0:{"a":"$@1","f":"","b":"build-1"}'
const ACTION_ID = 'c0ffee00c0ffee00c0ffee00c0ffee00c0ffee00'

/** Benign app reply for the captured create (ids minted server-side, text echoed). */
function reply(url: URL, body: string | undefined) {
  const id = randomUUID()
  if (url.pathname.startsWith('/api/trpc/')) {
    const input = JSON.parse(body ?? '{}') as { json: { name: string } }
    const json = { result: { data: { json: { id, name: input.json.name } } } }
    return { media: 'application/json', body: JSON.stringify(json) }
  }
  if (url.pathname === '/graphql') {
    const env = JSON.parse(body ?? '{}') as { variables: { input: { title: string } } }
    const data = { data: { createTask: { id, title: env.variables.input.title } } }
    return { media: 'application/json', body: JSON.stringify(data) }
  }
  const args = JSON.parse(body ?? '[]') as Array<{ title: string }>
  const row = JSON.stringify({ id, title: args[0]?.title })
  return { media: 'text/x-component', body: `${FLIGHT_HEAD}\n1:${row}\n` }
}

function tapSite(frames: WireTapCapturedFrame[]): WireTapSite {
  const broker = {
    executeHttp: async (req: { method: string; pathAndQuery: string; body?: string }) => {
      const res = reply(new URL(req.pathAndQuery, APP), req.body)
      return {
        status: 200,
        respHeaders: { 'content-type': res.media },
        mediaType: res.media,
        body: res.body,
      } as unknown as BrokerExchangeResult
    },
    sessionCookiesForBrowser: () => [],
  } as unknown as RequestBroker
  const grant = {
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    scopePolicy: undefined,
  } as unknown as Grant
  return {
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'owner',
    brokerScope: {},
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    harvestMode: 'safe_interactive',
    frameBudget: { chars: 0 },
    onCapturedFrame: frame => {
      frames.push(frame)
    },
    onJsChunk: () => undefined,
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
}

function route(url: string, method: string, headers: Record<string, string>, body: string) {
  const out = { aborted: null as string | null, fulfilled: false }
  const r: WireTapRoute = {
    request: () => ({
      url: () => url,
      method: () => method,
      headers: () => headers,
      postData: () => body,
      resourceType: () => 'fetch',
      isNavigationRequest: () => false,
      frame: () => ({ parentFrame: () => null }),
    }),
    continue: async () => undefined,
    abort: async (code?: string) => {
      out.aborted = code ?? 'aborted'
    },
    fulfill: async () => {
      out.fulfilled = true
    },
  } as unknown as WireTapRoute
  return { r, out }
}

/** Same projection the phase-0 origin-surface harvest sink applies (`frame -> vault.record`). */
function recordFrame(vault: CapturedWireVault, frame: WireTapCapturedFrame): void {
  const u = new URL(frame.url, frame.origin)
  vault.record({
    origin: frame.origin,
    method: frame.method,
    path: `${u.pathname}${u.search}` || '/',
    requestHeaders: frame.requestHeaders,
    ...(frame.requestBody ? { requestBody: frame.requestBody } : {}),
    responseStatus: frame.status,
    responseHeaders: frame.mediaType ? { 'content-type': frame.mediaType } : {},
    ...(frame.responseBody ? { responseBody: frame.responseBody } : {}),
    personaLabel: frame.persona ?? 'anon',
  })
}

describe('benign UI-crawl frames seed EntityFactory recipes', () => {
  test('Next-Action, tRPC *.create and GraphQL create* frames learn recipes with zero raw credential bytes', async () => {
    const realCookie = `sess_${randomBytes(12).toString('hex')}`
    const realBearer = `Bearer real_${randomBytes(12).toString('hex')}`
    const placeholders = new BrowserWirePlaceholderVault()
    const cookie = placeholders.registerHttpOnlyCookie(
      { name: 'sid', value: realCookie, domain: 'app.crawl.example', path: '/', httpOnly: true },
      [APP],
    )
    const auth = placeholders.registerAuthorizationHeader(realBearer, [APP])
    assert.ok(cookie.value.startsWith(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX))
    assert.ok(auth.includes(BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX))
    const browserHeaders = { cookie: `sid=${cookie.value}`, authorization: auth }

    const frames: WireTapCapturedFrame[] = []
    const site = tapSite(frames)
    const deps: WireTapDeps = {
      classify: classifyBrowserHttpRequest,
      resolvePersona: resolvePersonaForBrowserRequest,
    }
    const ctx: WireTapContext = {
      addInitScript: async () => undefined,
      route: async () => undefined,
    }
    const json = { 'content-type': 'application/json' }
    const calls = [
      route(
        `${APP}/notes/new`,
        'POST',
        { ...browserHeaders, 'next-action': ACTION_ID, 'content-type': 'text/plain;charset=UTF-8' },
        JSON.stringify([{ title: 'kovo_hrv_note' }]),
      ),
      route(
        `${APP}/api/trpc/project.create`,
        'POST',
        { ...browserHeaders, ...json, 'x-trpc-source': 'react' },
        JSON.stringify({ json: { name: 'kovo_hrv_project' } }),
      ),
      route(
        `${APP}/graphql`,
        'POST',
        { ...browserHeaders, ...json },
        JSON.stringify({
          query:
            'mutation CreateTask($input: TaskInput!) { createTask(input: $input) { id title } }',
          variables: { input: { title: 'kovo_hrv_task' } },
        }),
      ),
    ]
    for (const c of calls) {
      await interceptBrowserRequest(c.r, ctx, deps, site)
      assert.equal(c.out.aborted, null)
      assert.equal(c.out.fulfilled, true)
    }
    assert.equal(frames.length, 3)

    const vault = new CapturedWireVault()
    try {
      for (const frame of frames) recordFrame(vault, frame)
      const templates = vault.listTemplates()
      assert.equal(templates.length, 3)
      const dump = JSON.stringify(templates)
      assert.equal(dump.includes(realCookie), false, 'raw cookie value never recorded')
      assert.equal(dump.includes(realBearer.split(' ')[1]!), false, 'raw bearer never recorded')
      for (const t of templates) {
        const names = Object.keys(t.requestHeaders).map(n => n.toLowerCase())
        assert.equal(names.includes('cookie'), false)
        assert.equal(names.includes('authorization'), false)
        for (const v of Object.values(t.requestHeaders)) {
          if (!v.includes('kovo_ph_')) continue
          assert.ok(
            v.includes(BROWSER_HTTPONLY_COOKIE_PLACEHOLDER_PREFIX) ||
              v.includes(BROWSER_AUTH_HEADER_PLACEHOLDER_PREFIX),
          )
        }
      }

      const factory = getRunCanaryRegistry(`ui-crawl-seed-${randomUUID()}`).createFactory({
        ledger: new PersonaObjectLedger(),
        allowedOrigins: [APP],
        transport: async () => {
          throw new Error('learning never sends')
        },
      })
      assert.ok(factory.learnFromVault(vault) >= 1)
      for (const kind of ['note', 'project', 'task']) {
        assert.ok(factory.recipeFor(kind), `recipe learned for ${kind}`)
      }
    } finally {
      vault.dispose()
    }
  })
})
