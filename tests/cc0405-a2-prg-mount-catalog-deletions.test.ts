/**
 * One reading of a redirect that answers a write, and three deleted host limits: the `:id`-only clip of the get-only paths,
 * the share a source-spelled numeric mount had to reach, and the hand-kept list of non-AuthZ oracles (Rung 1, `$0`, no
 * internal mocks). Every recall case stands beside its clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  type CredentialWireFact,
  credentialLinkReader,
} from '../src/server/core/http/credential-bearing-links.ts'
import { classifyNextActionResponse } from '../src/server/core/http/next-flight.ts'
import {
  classifyWriteRedirect,
  MountedAuthSinkMatcher,
  type PrgWriteClassification,
  signInMountsOf,
} from '../src/server/core/http/prg-write-redirect.ts'
import { surfaceOperationOf } from '../src/server/core/url/lead-operation-key.ts'
import { observedNumericMountOf } from '../src/server/core/url/mount-prefix.ts'
import { claimNameOf } from '../src/server/engine/coding-swarm/board-claim-names.ts'
import { claimOf } from '../src/server/engine/coding-swarm/board-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { openOpOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { GENERATED_ROUTE_SPECS } from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  NON_AUTHZ_PROVING_PATHS,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { probeServedFactOf } from '../src/server/verify/coding-prove/prove-rbac-hints.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { AppFactory } from './helpers/advertised-example-app.ts'
import { runAdvertisedExample } from './helpers/advertised-example-round.ts'
import { tappedHop } from './helpers/route-hops.ts'

const APP = 'http://app-a.test'
const NOT_PRG_STATUSES = [200, 301, 304, 307, 308, 403]

const kindOf = (
  status: number,
  location: string,
  mounts: readonly string[] = [],
): PrgWriteClassification['kind'] =>
  classifyWriteRedirect({ status, target: { kind: 'location', location, origin: APP } }, mounts)
    .kind

describe('classifyWriteRedirect', () => {
  it('TP: a 302 / 303 to a page of the app is a write carried out', () => {
    for (const status of [302, 303])
      for (const to of ['/items/7', `${APP}/items`, '/docs/auth/setup', '/team/sso'])
        assert.equal(kindOf(status, to, ['/ctx']), 'prg_write', `${status} ${to}`)
  })

  it('clean: a 302 / 303 to a sign-in page is not, at the root or under an observed mount', () => {
    for (const status of [302, 303]) {
      for (const to of ['/login', `${APP}/login?next=%2Fitems`, '/auth/signin'])
        assert.equal(kindOf(status, to), 'auth_sink', `${status} ${to}`)
      assert.equal(kindOf(status, '/ctx/login', ['/ctx']), 'auth_sink')
      assert.equal(kindOf(status, '/en/123/login', ['/en/:id']), 'auth_sink')
    }
  })

  it('reads a path under no observed mount, or on another origin, as spelled', () => {
    assert.equal(kindOf(302, '/ctx/login'), 'prg_write')
    assert.equal(kindOf(302, '/ctxual/login', ['/ctx']), 'prg_write')
    assert.equal(kindOf(302, 'http://app-b.test/ctx/login', ['/ctx']), 'prg_write')
  })

  it('clean: a 301, 307 or 308 is never one, wherever it leads', () => {
    for (const status of NOT_PRG_STATUSES)
      for (const to of ['/items/7', '/login'])
        assert.equal(kindOf(status, to), 'not_see_other', `${status} ${to}`)
  })

  it('a redirect that names no target shows nothing', () => {
    assert.equal(kindOf(302, ''), 'no_target')
    for (const path of [null, 'https://app-b.test/x'])
      assert.equal(
        classifyWriteRedirect(
          { status: 302, target: { kind: 'template', path, effect: 'unread' } },
          [],
        ).kind,
        'no_target',
      )
  })

  it('a write that stored a cookie did more than bounce', () => {
    const target = { kind: 'template', path: '/login', effect: 'session_cookie_issued' } as const
    assert.equal(classifyWriteRedirect({ status: 302, target }, []).kind, 'prg_write')
  })
})

describe('the mounts a sign-in page is read under', () => {
  const on = (kind: 'served_spec' | 'root_redirect' | 'auth_path', path: string) =>
    signInMountsOf([{ kind, origin: APP, path }])(APP)

  it('TP: are what stands in front of a sign-in route, a root landing page or a served spec', () => {
    assert.deepEqual(on('auth_path', '/ctx/auth/login'), ['/ctx'])
    assert.deepEqual(on('auth_path', '/en/:id/login'), ['/en/:id'])
    assert.deepEqual(on('root_redirect', '/ctx/'), ['/ctx'])
    assert.deepEqual(on('served_spec', '/api/v1/'), ['/api/v1'])
  })

  it('clean: a page or a root-level sign-in names none, and one origin says nothing of another', () => {
    for (const path of ['/login', '/auth/login', '/session-token'])
      assert.deepEqual(on('auth_path', path), [])
    assert.deepEqual(on('root_redirect', '/dashboard'), [])
    assert.deepEqual(on('served_spec', '/'), [])
    const mounts = signInMountsOf([{ kind: 'root_redirect', origin: APP, path: '/ctx/' }])
    assert.deepEqual(mounts('http://app-b.test'), [])
  })

  it('keeps the kind of auth page past the mount', () => {
    const sinks = new MountedAuthSinkMatcher(['/ctx'])
    assert.equal(sinks.kindOf('/ctx/login'), 'login_challenge')
    assert.equal(sinks.kindOf('/ctx/auth/callback'), 'non_challenge')
    assert.equal(sinks.kindOf('/ctx/items'), null)
  })
})

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'mia', authenticated: true }],
  })
  let n = 0
  return {
    ledger,
    send: (op: string, status: number, location?: string) => {
      const [method = '', path = ''] = op.split(' ')
      const sent = { url: `${APP}${path}`, method, persona: 'mia', status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...(location === undefined ? {} : { location }) }))
    },
    basisOf: (op: string) => adapter.tally().open.find(r => openOpOf(r) === op)?.actedBasis.kind,
    names: () => adapter.frontier().map(i => claimNameOf(claimOf(i)).replace(` @${APP}`, '')),
  }
}

function keyOf(op: string) {
  const at = surfaceOperationOf(...(op.split(' ') as [string, string]), 'template')
  assert.ok(at !== null, op)
  return at.key
}

describe('each reader of a write redirect', () => {
  it('open work: a bounce to the mounted sign-in page is no acted write once the mount was seen', () => {
    const s = surface()
    s.send('POST /ctx/items', 302, '/ctx/login')
    s.send('POST /ctx/notes', 303, '/ctx/notes/7')
    s.send('POST /ctx/moved', 307, '/ctx/items')
    assert.equal(s.basisOf('POST /ctx/items'), 'prg_write_3xx', 'no mount seen yet')
    s.ledger.recordMount({ kind: 'root_redirect', origin: APP, path: '/ctx/' })
    assert.equal(s.basisOf('POST /ctx/items'), 'not_acted')
    assert.equal(s.basisOf('POST /ctx/notes'), 'prg_write_3xx')
    assert.equal(s.basisOf('POST /ctx/moved'), 'not_acted')
  })

  it('credential links: only a write carried out sets the value a sign-in later uses', () => {
    const linksAfter = (status: number, location: string) => {
      const json = { 'content-type': 'application/json' }
      const fact = (seq: number, path: string, answer: Partial<CredentialWireFact>) => ({
        ...{ seq, exchangeId: `x${seq}`, method: 'POST', origin: APP, pathAndQuery: path },
        ...{ status: 200, requestHeaders: json, responseHeaders: {}, rawResponseBody: '' },
        rawRequestBody: JSON.stringify({ password: 'Synthetic-Pass-7' }),
        operation: { operationKey: keyOf(`POST ${path}`), isReadOperation: false },
        ...answer,
      })
      const facts: CredentialWireFact[] = [
        fact(1, '/ctx/password', { status, responseHeaders: { location } }),
        fact(2, '/ctx/session', { responseHeaders: { 'set-cookie': 'sid=synthetic-1; Path=/' } }),
      ]
      const read = credentialLinkReader({
        size: () => facts.length,
        ordered: () => facts,
        universeOf: () => ({ kind: 'canonical' }),
        sentAfterSeq: f => f.seq - 1,
        known: [],
      })
      return read(() => ['/ctx']).length
    }
    assert.equal(linksAfter(302, '/ctx/account'), 1)
    assert.equal(linksAfter(303, '/ctx/account'), 1)
    assert.equal(linksAfter(302, '/ctx/login'), 0)
    for (const status of [301, 307, 308]) assert.equal(linksAfter(status, '/ctx/account'), 0)
  })

  it('RBAC hint: a probe bounced to the mounted sign-in page was not served', () => {
    const probe = (method: string, location: string) =>
      ({
        ...{ exchangeId: 'p', seq: 1, origin: APP, method, path: '/ctx/items' },
        ...{ pathAndQuery: '/ctx/items', query: {}, requestHeaders: {}, usedHandles: [] },
        ...{ status: 302, responseHeaders: { location }, responseBody: '' },
        ...{ actorPersona: 'mia', actorTenant: 't', actorRole: null, credentialFingerprint: 'fp' },
      }) as unknown as RecordedProveExchange
    const bounced = probeServedFactOf(probe('POST', '/ctx/login'), ['/ctx'])
    assert.deepEqual([bounced.served, bounced.semanticOutcome], [false, 'denied'])
    assert.equal(probeServedFactOf(probe('POST', '/ctx/items/7'), ['/ctx']).served, true)
  })

  it('RBAC round on the real prove host: only the write carried out leaves the policy open', async () => {
    const settle = async (location: string, loginPaths: readonly string[]) => {
      const app: AppFactory = () => r =>
        r.actor === null ? [401, { error: 'unauthorized' }] : [302, '', { location }]
      const run = { personas: 'same_tenant', app, vuln: false, credential: 'bearer' } as const
      const { out } = await runAdvertisedExample(
        { ...run, universe: 'live', hopClock: 'stepped', loginPaths },
        {
          oracle: 'intra_tenant_rbac',
          script: `await kovo.probe(() =>
            kovo.user('member').fetch('/ctx/items', { method: 'POST', json: { note: kovo.mint('mutationCanary') } }))`,
        },
      )
      assert.equal(out.confirmed, false, JSON.stringify(out))
      return out.reasonCode
    }
    assert.equal(await settle('/ctx/items/7', ['/ctx/login']), 'effect_policy_open')
    assert.equal(await settle('/ctx/login', ['/ctx/login']), 'rbac_probe_not_served')
    assert.equal(await settle('/ctx/login', ['/login']), 'effect_policy_open', 'no mount was seen')
  })

  it('Next.js actions: a 307 to the sign-in page stays a denial, which the PRG rule must not narrow', () => {
    for (const status of [302, 303, 307]) {
      const answer = { status, headers: { location: '/login' }, requestOrigin: APP }
      const requestHeaders = { 'next-action': 'a'.repeat(40) }
      assert.equal(
        classifyNextActionResponse({ ...answer, requestHeaders, body: '' }),
        'auth_redirect',
      )
    }
  })
})

describe('the get-only paths', () => {
  it('TP: a path without an id stays in the open work once its GET is unnamed', () => {
    const s = surface()
    s.send('GET /settings', 500)
    s.send('GET /items/7', 500)
    assert.deepEqual(s.names(), ['GET /settings', 'GET /items/:id'])
  })

  it('clean: it leaves once a write was sent there', () => {
    const s = surface()
    s.send('GET /settings', 500)
    s.send('POST /settings', 500)
    assert.ok(!s.names().includes('GET /settings'))
  })
})

describe('a numeric mount source spells two routes past', () => {
  const PAGES = ['a', 'b', 'c', 'd', 'e', 'f'].map(p => `/${p}`)
  const MOUNTED = ['/en/123/users', '/en/123/orders']

  it('TP: is kept, however many other pages the app has', () => {
    assert.deepEqual(observedNumericMountOf([...PAGES, ...MOUNTED], ['/users', '/orders']), [
      'en',
      '123',
    ])
  })

  it('clean: one route, a declared parameter or the wire alone names none', () => {
    const live = [...PAGES, ...MOUNTED]
    for (const source of [[], ['/users'], ['/en/:id/users', '/en/:id/orders', '/users', '/orders']])
      assert.deepEqual(observedNumericMountOf(live, source), [], source.join(' '))
  })

  it('clean: two groups that both read as one name neither', () => {
    const live = [...PAGES, ...MOUNTED, '/items/7/notes', '/items/7/tags']
    assert.deepEqual(observedNumericMountOf(live, ['/users', '/orders', '/notes', '/tags']), [])
  })
})

describe('NON_AUTHZ_PROVING_PATHS', () => {
  const offered = NON_AUTHZ_PROVING_PATHS.split(', ')

  it('is every registry route whose proof answers another question than access control', () => {
    const names = Object.keys(GENERATED_ROUTE_SPECS)
    const isAuthz = (name: string): boolean =>
      ['authz', 'disclosure'].includes(GENERATED_ROUTE_SPECS[name]?.proofFamily ?? '')
    assert.deepEqual([...offered].sort(), names.filter(n => !isAuthz(n)).sort())
    assert.ok(offered.includes('header_contract'), 'a family the hand-kept list had left out')
    const registered = new Set(ORACLE_SPEC_REGISTRY.map(s => s.canonicalName))
    for (const name of offered) assert.ok(registered.has(name), name)
  })

  it('clean: names no access-control route, and each name routes to itself', () => {
    for (const name of [
      ...['cross_tenant_read', 'cross_tenant_write', 'intra_tenant_rbac'],
      'sensitive_disclosure',
    ])
      assert.ok(!offered.includes(name), name)
    for (const name of offered) assert.equal(resolveOracleRoute(name)?.canonical, name)
  })
})
