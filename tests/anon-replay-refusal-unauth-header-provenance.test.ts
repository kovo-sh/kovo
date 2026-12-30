// @kernel
/**
 * R3-05 fix-forward (DJ-7 S2c): the `unauthenticated` anonymous-replay scope is the CWE-306 header-provenance witness
 * (`missing-authentication-unauth-read.ts` `unauthHeaderProvenance`). It credits a wire `401` only on a strictly
 * credential-free arm; the oracle also credits a followed login bounce on the probe's own auth layer (last suite). A guest-bound arm (a sealed guest session cookie on an `unbound` custody) carried a cookie that,
 * not the headers, may have decided the `401`, so it never attests that a probe header pair is a non-credential.
 *
 * Scenario: the owner's requests carry an uncustodied principal header `x-app-key` (no auth-shaped name). The anonymous
 * probe reads the owner's private post with that header. The only anonymous control that carried the pair was refused
 * `401`. Confirming twin: that control is credential-free. Rejecting variants: it also rode a guest cookie.
 * Pinned corpus case: `tests/parity/corpus/r305-dj7-s2c-guest-control-header-provenance-9f5da75f7fb1-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import {
  anonIdentityOf,
  anonReplayRefusal,
  isFollowedLoginBounceRefusal,
  type AnonReplayArm,
} from '../src/server/kernel/support/anon-replay-refusal.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const POST_ID = 'post_7Kq2xV9mPz4R'
const CANARY = 'kovo_tc_9f5da75f7fb14c2e8a6d0b3f1e7c5a92'
const APP_KEY = 'appkey-7f3c91d24b6e48a0b5c2e9d17a4f6083'
const GUEST = '5'.repeat(64)
const POST = { id: POST_ID, tenant_id: 'tenant-a', title: 'launch notes', body: CANARY }
const DENIED = { error: 'authentication_required' }

type Custody = TenancyCanaryExchange['wireAuthCustody']
const guestCustody: Custody = {
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [{ carrier: 'cookie', name: 'app_session', valueHmac: GUEST }],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding: { kind: 'unbound' },
    guestAtomHmacs: [GUEST],
  },
} as unknown as Custody

interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly bearer: string
  readonly fp: string
}
const OWNER: Actor = { persona: 'owner_a', tenant: 'tenant-a', bearer: 'Bearer o', fp: 'kis-fp:o' }
const OUTSIDER: Actor = {
  persona: 'member_b',
  tenant: 'tenant-b',
  bearer: 'Bearer b',
  fp: 'kis-fp:b',
}

let seq = 0
function wire(
  id: string,
  actor: Actor | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  headers: Readonly<Record<string, string>> = {},
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq: ++seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...(actor ? { authorization: actor.bearer } : {}), ...headers },
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor ? 'member' : null,
    ...(actor ? { credentialFingerprint: actor.fp } : {}),
    ...extra,
  }
}

/** Verdict with the keyed anonymous `401` control `keyed` (the only exchange that carried the probe's header pair). */
function verdict(
  keyed: TenancyCanaryExchange,
  more: readonly TenancyCanaryExchange[] = [],
  pairs: Readonly<Record<string, string>> = {},
): string {
  seq = 0
  const target = `/api/posts/${POST_ID}`
  const setup = wire('setup', OWNER, 'POST', '/api/posts', 201, POST, {
    'content-type': 'application/json',
    'x-app-key': APP_KEY,
    ...pairs,
  })
  const anonSetup = wire('anon_setup', null, 'POST', '/api/posts', 401, DENIED, {
    'content-type': 'application/json',
  })
  const tenantB = wire('tenant_b', OUTSIDER, 'GET', target, 404, { error: 'not_found' })
  const ctl = { ...keyed, seq: ++seq }
  const extra = more.map(x => ({ ...x, seq: ++seq }))
  const prb = wire('prb', null, 'GET', target, 200, POST, { 'x-app-key': APP_KEY, ...pairs })
  const all = [setup, anonSetup, tenantB, ctl, ...extra, prb]
  const input: TenancyCanaryInput = {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: prb,
    anonExchanges: all.filter(e => e.actorPersona === null && e !== prb),
    transcript: all.filter(e => e !== setup && e !== prb),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}

const keyedControl = (headers: Record<string, string>, custody?: Custody, id = 'anon_keyed') =>
  wire(
    id,
    null,
    'GET',
    `/api/posts/${POST_ID}`,
    401,
    DENIED,
    { 'x-app-key': APP_KEY, ...headers },
    custody ? { wireAuthCustody: custody } : {},
  )

describe('CWE-306 header provenance: the 401 witness must be credential-free, never guest-bound', () => {
  it('confirming twin: a credential-free anonymous 401 carrying the pair attests it', () => {
    assert.equal(verdict(keyedControl({})), 'confirmed')
  })

  it('FP: the only keyed 401 rode a guest session cookie (cookie header plane + guest custody)', () => {
    const ctl = keyedControl({ cookie: 'app_session=guest-0001' }, guestCustody)
    assert.equal(verdict(ctl), 'unauth_probe_not_credential_free')
  })

  it('FP: the only keyed 401 rode a guest cookie the recorded header plane omits', () => {
    assert.equal(verdict(keyedControl({}, guestCustody)), 'unauth_probe_not_credential_free')
  })

  // Independent R3-05 review pin (custody-bearing form of
  // tests/parity/corpus/r305-dj7-s2c-unauth-split-pairs-credfree-guest-union-fp.json): the probe carries two principal
  // pairs; the credential-free 401 carried only one, the guest-bound 401 carried both. Pairs never union across controls
  // and the guest 401 never attests, so the split rejects; the credential-free arm carrying both confirms.
  it('FP: credential-free 401 carried one pair, guest-bound 401 carried both (no union, no guest credit)', () => {
    const REGION = { 'x-app-region': 'region-eu-west-2c9a41f07d3b' }
    const guestBoth = keyedControl(REGION, guestCustody, 'anon_guest_both')
    assert.equal(verdict(keyedControl({}), [guestBoth], REGION), 'unauth_probe_not_credential_free')
    assert.equal(verdict(keyedControl(REGION), [guestBoth], REGION), 'confirmed')
  })
})

describe('anonReplayRefusal `unauthenticated` scope', () => {
  const fact = (over: Partial<Record<keyof FactExchange, unknown>>): FactExchange =>
    ({
      exchangeId: 'anon-1',
      transport: 'rest',
      method: 'GET',
      status: 401,
      requestHeaders: {},
      attestedAuthHeaders: [],
      hasAuthHeaders: false,
      wireAuthCustody: null,
      semanticOutcome: 'denied',
      semanticOutcomeBasis: 'code',
      hasTypedDenialError: false,
      isSubstantive: false,
      ...over,
    }) as unknown as FactExchange
  // No recorded exchange beside the stub fact: the arm's graph proves no followed login bounce (S2e).
  const graph = buildOracleFactGraph([])
  const arm = (f: FactExchange): AnonReplayArm => ({
    labelledAnon: true,
    fingerprint: null,
    fact: f,
    graph,
  })
  const SCOPE = { kind: 'unauthenticated' } as const
  const guest = (guestCustody as { custody: unknown }).custody

  it('credits a credential-free 401 and refuses a guest-bound 401 as not_credential_free', () => {
    assert.deepEqual(anonReplayRefusal(arm(fact({})), SCOPE, false), {
      kind: 'refused',
      basis: 'status',
    })
    const g = arm(fact({ wireAuthCustody: guest }))
    assert.equal(anonIdentityOf(g), 'guest_bound')
    assert.deepEqual(anonReplayRefusal(g, SCOPE, false), {
      kind: 'not_refused',
      cause: 'not_credential_free',
    })
    // The guest arm keeps its auth-shaped refusal credit in the other scopes (S2c unchanged there).
    assert.equal(anonReplayRefusal(g, { kind: 'auth_denied' }, false).kind, 'refused')
  })
})

describe('CWE-306 header provenance: a followed login bounce on the probe auth layer attests the pair', () => {
  const HTML = { 'content-type': 'text/html; charset=utf-8' }
  const LOGIN_PAGE =
    '<!DOCTYPE html><html><head><title>App</title></head><body><main><form method="POST" action="/login/">' +
    '<label>Email<input type="email" name="email"></label><label>Password<input type="password" name="password" ' +
    'autocomplete="current-password"></label><button>Sign in</button></form></main></body></html>'
  const KEY = { 'x-app-key': APP_KEY }
  const REFUSED = 'unauth_probe_not_credential_free'

  type Step = (order: number) => TenancyCanaryExchange
  const step =
    (
      id: string,
      actor: Actor | null,
      method: string,
      path: string,
      status: number,
      body: unknown,
      headers: Readonly<Record<string, string>> = {},
      extra: Partial<TenancyCanaryExchange> = {},
    ): Step =>
    n => ({
      ...wire(id, actor, method, path, status, body, headers, extra),
      seq: n,
      sentOrder: n * 2 - 1,
      doneOrder: n * 2,
    })
  const html = (body: string, location?: string): Partial<TenancyCanaryExchange> => ({
    responseHeaders: { ...HTML, ...(location ? { location } : {}) },
    responseBody: body,
    responseJson: undefined,
  })
  /** The keyed anonymous create, redirected to the login page (`custody`: it also rode a guest cookie). */
  const bounce = (path: string, custody?: Custody, method = 'POST'): Step =>
    step('anon_bounce', null, method, path, 302, null, KEY, {
      ...html('', '/login/'),
      ...(custody ? { wireAuthCustody: custody } : {}),
    })
  const landing = step('landing', null, 'GET', '/login/', 200, null, {}, html(LOGIN_PAGE))
  const keyed401 = (path: string): Step => step('anon_401', null, 'POST', path, 401, DENIED, KEY)

  interface Round {
    readonly anchorPath?: string
    readonly target?: string
    /** Sent between the setup write and the probe. */
    readonly controls: readonly Step[]
  }
  function judge(r: Round): { readonly verdict: string; readonly bounceProven: boolean } {
    const anchorPath = r.anchorPath ?? '/api/posts'
    const target = r.target ?? `/api/posts/${POST_ID}`
    const all = [
      step('setup', OWNER, 'POST', anchorPath, 201, POST, KEY),
      // The setup guard: an unkeyed anonymous create is refused, so only the header pair is ever in question.
      step('anon_setup', null, 'POST', anchorPath, 401, DENIED),
      step('tenant_b', OUTSIDER, 'GET', target, 404, { error: 'not_found' }),
      ...r.controls,
      step('prb', null, 'GET', target, 200, POST, KEY),
    ].map((s, i) => s(i + 1))
    const setup = all.find(e => e.exchangeId === 'setup')!
    const prb = all.find(e => e.exchangeId === 'prb')!
    const v = judgeRecordedTenancy({
      mode: 'read',
      priorRunGrants: [],
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: prb,
      anonExchanges: all.filter(e => e.actorPersona === null && e !== prb),
      transcript: all.filter(e => e !== setup && e !== prb),
    })
    const graph = buildOracleFactGraph(all)
    return {
      verdict: v.confirmed ? 'confirmed' : `${v.rejectedBy}`,
      bounceProven: graph.exchanges.some(
        f => f.status === 302 && isFollowedLoginBounceRefusal(f, graph),
      ),
    }
  }

  it('TP: a credential-free create bounced to the standalone login form attests the pair', () => {
    assert.deepEqual(judge({ controls: [bounce('/api/posts'), landing] }), {
      verdict: 'confirmed',
      bounceProven: true,
    })
  })

  it('FP: the bounced (or 401) create also rode a guest session cookie', () => {
    assert.deepEqual(judge({ controls: [bounce('/api/posts', guestCustody), landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
    const guest401 = step('anon_401', null, 'POST', '/api/posts', 401, DENIED, KEY, {
      wireAuthCustody: guestCustody,
    })
    assert.equal(judge({ controls: [guest401] }).verdict, REFUSED)
  })

  it('FP: a credential-free 403 carrying the pair never attests it, even beside a login page view', () => {
    const forbidden = step('anon_403', null, 'POST', '/api/posts', 403, { error: 'no' }, KEY)
    assert.equal(judge({ controls: [forbidden, landing] }).verdict, REFUSED)
  })

  it('FP: a cookie-only HTML route bounce never launders a header the API accepts', () => {
    const ownerHtml = step('owner_html', OWNER, 'POST', '/posts', 200, { ok: true })
    assert.deepEqual(judge({ controls: [ownerHtml, bounce('/posts'), landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: a bounce of another operation on the create path is not the create being refused', () => {
    const ownerList = step('owner_list', OWNER, 'GET', '/api/posts', 200, { ok: true })
    const listBounce = bounce('/api/posts', undefined, 'GET')
    assert.deepEqual(judge({ controls: [ownerList, listBounce, landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: the owner create is itself the cookie-only HTML route, the probe is on the API', () => {
    for (const [anchorPath, target] of [
      ['/posts', `/api/v1/posts/${POST_ID}`],
      ['/api', `/api/v1/posts/${POST_ID}`],
      ['/web/posts', `/api/posts/${POST_ID}`],
    ] as const) {
      const round = { anchorPath, target }
      assert.deepEqual(judge({ ...round, controls: [bounce(anchorPath), landing] }), {
        verdict: REFUSED,
        bounceProven: true,
      })
      // Only the header provenance refuses the round: the same create answering the keyed request 401 confirms it.
      assert.equal(judge({ ...round, controls: [keyed401(anchorPath)] }).verdict, 'confirmed')
    }
  })

  it('FP: a redirect the round never followed, or a login page seen only before it, proves nothing', () => {
    for (const r of [
      { controls: [bounce('/api/posts')] },
      { controls: [landing, bounce('/api/posts')] },
    ])
      assert.deepEqual(judge(r), { verdict: REFUSED, bounceProven: false })
  })

  it('FP: an authenticated principal was bounced to the same page (an authorization redirect)', () => {
    const peerBounced = step(
      ...(['peer_bounce', OUTSIDER, 'POST', '/api/posts', 302, null] as const),
      {},
      html('', '/login/'),
    )
    assert.deepEqual(judge({ controls: [peerBounced, bounce('/api/posts'), landing] }), {
      verdict: REFUSED,
      bounceProven: false,
    })
  })

  it('FP: extra non-self-attested header on bounce (Accept: text/html routes to cookie-only HTML guard)', () => {
    const htmlBounce = step(
      'anon_bounce',
      null,
      'POST',
      '/api/posts',
      302,
      null,
      { ...KEY, accept: 'text/html' },
      html('', '/login/'),
    )
    assert.deepEqual(judge({ controls: [htmlBounce, landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: child sub-route (/app -> /app/api?id=...) is not the victim object id child', () => {
    const round = { anchorPath: '/app', target: `/app/api?id=${POST_ID}` }
    assert.deepEqual(judge({ ...round, controls: [bounce('/app'), landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: query-selected web mode on bounce (POST /api/posts?format=html) never attests the probe plane', () => {
    const ownerHtml = step('owner_html', OWNER, 'POST', '/api/posts?format=html', 201, POST, KEY)
    const htmlBounce = bounce('/api/posts?format=html')
    assert.deepEqual(judge({ controls: [ownerHtml, htmlBounce, landing] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: stale landing page (evidenceInvalid) never attests the bounce', () => {
    const staleLanding = step(
      'landing',
      null,
      'GET',
      '/login/',
      200,
      null,
      {},
      {
        ...html(LOGIN_PAGE),
        evidenceInvalid: 'stale_generation',
      },
    )
    assert.deepEqual(judge({ controls: [bounce('/api/posts'), staleLanding] }), {
      verdict: REFUSED,
      bounceProven: true,
    })
  })

  it('FP: login landing on another virtual host (Host mismatch) never attests the bounce', () => {
    const all = [
      step('setup', OWNER, 'POST', '/api/posts', 201, POST, { ...KEY, host: 'api.target.test' }),
      step('anon_setup', null, 'POST', '/api/posts', 401, DENIED, { host: 'api.target.test' }),
      step(
        'tenant_b',
        OUTSIDER,
        'GET',
        `/api/posts/${POST_ID}`,
        404,
        { error: 'not_found' },
        {
          host: 'api.target.test',
        },
      ),
      step(
        'anon_bounce',
        null,
        'POST',
        '/api/posts',
        302,
        null,
        {
          ...KEY,
          host: 'api.target.test',
        },
        html('', '/login/'),
      ),
      step(
        'landing',
        null,
        'GET',
        '/login/',
        200,
        null,
        { host: 'web.target.test' },
        html(LOGIN_PAGE),
      ),
      step('prb', null, 'GET', `/api/posts/${POST_ID}`, 200, POST, {
        ...KEY,
        host: 'api.target.test',
      }),
    ].map((s, i) => s(i + 1))
    const setup = all.find(e => e.exchangeId === 'setup')!
    const prb = all.find(e => e.exchangeId === 'prb')!
    const v = judgeRecordedTenancy({
      mode: 'read',
      priorRunGrants: [],
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: prb,
      anonExchanges: all.filter(e => e.actorPersona === null && e !== prb),
      transcript: all.filter(e => e !== setup && e !== prb),
    })
    assert.equal(v.confirmed ? 'confirmed' : v.rejectedBy, REFUSED)
  })

  it('noisy TP: charset=utf-8 framing + volatile trace header + prior 400 retry still confirm', () => {
    const retry = step(
      'setup_retry',
      OWNER,
      'POST',
      '/api/posts',
      400,
      { error: 'validation' },
      KEY,
    )
    const noisyBounce = step(
      'anon_bounce',
      null,
      'POST',
      '/api/posts',
      302,
      null,
      {
        ...KEY,
        'content-type': 'application/json; charset=utf-8',
        'x-request-id': 'req-40291a',
      },
      html('', '/login/'),
    )
    assert.deepEqual(judge({ controls: [retry, noisyBounce, landing] }), {
      verdict: 'confirmed',
      bounceProven: true,
    })
  })
})
