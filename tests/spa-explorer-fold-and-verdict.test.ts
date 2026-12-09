/**
 * Broker redirect-truth access classes, paired-differential `role_restricted`, and persona visit access noting
 * (unit).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  classifyAccess,
  notePersonaVisitAccess,
  PairedAccessLedger,
  privilegeReasons,
} from '../src/server/discovery/explorer/access-verdict.ts'
import type { AccessExchange } from '../src/server/discovery/explorer/access-verdict.ts'
import { fingerprintLoginShell } from '../src/server/boundary/auth/session-liveness.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'

const APP = 'https://app.fixture.test'
const API = 'https://api.fixture.test'

type FixtureExchange = AccessExchange & { personaHandle: string | null }

function exchange(over: Partial<FixtureExchange> & Pick<AccessExchange, 'pathAndQuery' | 'status'>): FixtureExchange {
  return {
    origin: APP,
    finalOrigin: over.origin ?? APP,
    redirectOrigins: [over.origin ?? APP],
    bodyTruncated: false,
    method: 'GET',
    mediaType: 'text/html',
    body: '<!doctype html><html><body><main>Dashboard</main></body></html>',
    respHeaders: { 'content-type': 'text/html' },
    reqHeaders: {},
    personaHandle: null,
    ...over,
  }
}

describe('access classes from broker redirect truth', () => {
  test('broker-followed 302 -> /login returning 200 HTML is login_shell, never authorized', () => {
    const ex = exchange({ pathAndQuery: '/admin', status: 200, redirectPaths: ['/login?next=%2Fadmin'], finalPathAndQuery: '/login?next=%2Fadmin' })
    assert.equal(
      classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: ex }, { loginUrl: `${APP}/login` }), 'login_shell',
    )
    const onlyFinal = exchange({ pathAndQuery: '/admin', status: 200, finalPathAndQuery: '/signin' })
    assert.equal(
      classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: onlyFinal }, { loginUrl: `${APP}/signin` }),
      'login_shell',
    )
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/admin', exchange: exchange({ pathAndQuery: '/admin', status: 200 }) }), 'authorized')
    assert.equal(classifyAccess({
      origin: APP, requestedPathAndQuery: '/admin', status: 200, finalUrl: `${APP}/login`,
    }, { loginUrl: `${APP}/login` }), 'login_shell', 'client-router login redirect')
    assert.equal(classifyAccess({ origin: APP, requestedPathAndQuery: '/login', exchange: exchange({ pathAndQuery: '/login', status: 200 }) }), 'authorized', 'the login page itself')
  })

  test('status, shell and calibration classes', () => {
    const at = (status: number, over: Partial<AccessExchange> = {}) => classifyAccess({ origin: APP, requestedPathAndQuery: '/api/x', exchange: exchange({ pathAndQuery: '/api/x', status, ...over }) })
    assert.equal(at(403), 'forbidden')
    assert.equal(at(401), 'forbidden')
    assert.equal(at(404), 'soft404')
    assert.equal(at(502), 'error')
    assert.equal(at(200, { body: '{"ok":false,"code":"captcha_required"}' }), 'blocked')
    assert.equal(at(200, { body: '{"ok":false,"code":"mfa_required"}' }), 'blocked')
    assert.equal(at(200, {
      body: '<html><body><form><input type="password" name="p"></form></body></html>',
      reqHeaders: { accept: 'application/json' },
    }), 'authorized')
    const soft = classifyAccess({ origin: APP, requestedPathAndQuery: '/nope', exchange: exchange({ pathAndQuery: '/nope', status: 200 }) }, { isSoftNotFound: () => true })
    assert.equal(soft, 'soft404')
  })

  test('followed redirect paths retain the origin of their response', () => {
    const path = '/records'
    const redirect = exchange({
      pathAndQuery: path, status: 200, finalOrigin: API,
      redirectOrigins: [APP, API], redirectPaths: ['/resume'], finalPathAndQuery: '/resume',
    })
    const observation = { origin: APP, requestedPathAndQuery: path, exchange: redirect }
    assert.equal(classifyAccess(observation), 'error')
    assert.equal(classifyAccess(observation, { loginUrl: `${APP}/resume` }), 'error')
    assert.equal(classifyAccess(observation, { loginUrl: `${API}/resume` }), 'login_shell')
  })
})

describe('paired-differential role_restricted', () => {
  test('an auth interstitial does not establish role restriction', () => {
    const ledger = new PairedAccessLedger()
    ledger.note(APP, 'GET /account', 'member', 'authorized')
    ledger.note(APP, 'GET /account', 'anonymous', 'blocked')
    assert.equal(ledger.roleRestrictedKeys(APP).size, 0)
  })

  test('anon budget exhaustion (no anon observation) yields 0 role_restricted', () => {
    const ledger = new PairedAccessLedger()
    ledger.note(APP, 'GET /admin', 'admin', 'authorized')
    assert.equal(ledger.roleRestrictedKeys(APP).size, 0)
    const paired = privilegeReasons({ key: 'GET /admin', personas: ['admin'], privilegedPath: false, minPersonas: 1, paired: ledger.roleRestrictedKeys(APP) })
    assert.deepEqual(paired, [])
    const legacy = privilegeReasons({ key: 'GET /admin', personas: ['admin'], privilegedPath: false, minPersonas: 1, paired: null })
    assert.deepEqual(legacy, ['role_restricted'], 'legacy persona-union heuristic (flag OFF) is unchanged')
  })

  test('paired admin authorized + anon login_shell on the exact (origin, key) -> role_restricted', () => {
    const ledger = new PairedAccessLedger()
    ledger.note(APP, 'GET /admin', 'admin', 'authorized')
    ledger.note(APP, 'GET /admin', 'anonymous', 'login_shell')
    ledger.note(API, 'GET /admin', 'anonymous', 'forbidden')
    assert.deepEqual([...ledger.roleRestrictedKeys(APP)], ['GET /admin'])
    assert.equal(ledger.roleRestrictedKeys(API).size, 0, 'a denial on another origin is not a pair')
    ledger.note(APP, 'GET /public', 'admin', 'authorized')
    ledger.note(APP, 'GET /public', 'anonymous', 'authorized')
    ledger.note(APP, 'GET /public', 'member', 'forbidden')
    assert.ok(!ledger.roleRestrictedKeys(APP).has('GET /public'), 'anonymously reachable routes are never role_restricted')
  })
})

describe('persona visit access noting', () => {
  test('anonymous visits use scoped login redirects and exact-route wire shell evidence', () => {
    const protectedPath = '/records'
    const redirectPath = '/history'
    const shell = '<html><body><main>Start session</main></body></html>'
    const persona: ResolvedPersona = {
      id: 'member', handle: 'member', roleLabel: 'Member', originAllowlist: [APP],
      authKind: 'login', headerName: null, secret: '', canaryMarkers: [],
      loginConfig: { adapter: 'browser_session', email: 'member@app.example', loginUrl: `${APP}/resume` },
      livenessCalibration: {
        url: `${APP}${protectedPath}`, bodySource: 'response', expectedStatus: 200, anonymousStatus: 200,
        authenticatedBodyFp: fingerprintLoginShell(exchange({ pathAndQuery: protectedPath, status: 200 }).body)!,
        loginShellFp: fingerprintLoginShell(shell)!,
      },
    }
    const personas = new Map([[persona.handle, persona]])
    const ledger = new PairedAccessLedger()
    notePersonaVisitAccess(ledger, {
      origin: APP, persona: undefined, personas, pathAndQuery: protectedPath,
      visit: {
        status: 200,
        exchanges: [
          exchange({ pathAndQuery: protectedPath, status: 200, body: shell }),
          exchange({ pathAndQuery: redirectPath, status: 302, respHeaders: { location: '/resume' } }),
          exchange({ pathAndQuery: '/public', status: 200, body: shell }),
        ],
      },
    })
    notePersonaVisitAccess(ledger, {
      origin: APP, persona: persona.handle, personas, pathAndQuery: protectedPath,
      visit: {
        status: 200,
        exchanges: [protectedPath, redirectPath, '/public'].map(pathAndQuery => exchange({ pathAndQuery, status: 200 })),
      },
    })
    assert.deepEqual([...ledger.roleRestrictedKeys(APP)].sort(), ['GET /history', 'GET /records'])
  })

  test('a single persona observation yields no role_restricted keys', () => {
    const ledger = new PairedAccessLedger()
    notePersonaVisitAccess(ledger, {
      origin: APP, persona: undefined, pathAndQuery: '/',
      visit: { status: 200, exchanges: [exchange({ pathAndQuery: '/', status: 200 })] },
    })
    assert.equal(ledger.roleRestrictedKeys(APP).size, 0)
  })
})
