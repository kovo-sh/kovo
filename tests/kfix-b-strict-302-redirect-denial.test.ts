/**
 * KFIX-B (R3-05): small-int FK leg (b) `deniedReadPair` (`support/object-binding-minted-int-legs.ts`) admits a `3xx`
 * prober denial only as a strict non-canonical denial redirect (`strictDenialRedirect`: one same-origin `Location`, no
 * `Refresh` / `Set-Cookie`, a login sink or a path-prefix bounce dropping the key's slot that never shows the key),
 * whose body and every prober 2xx at its `Location` lack the key, and only beside a live-session own-record read
 * (`liveOwnRead`). Replays the real oracle over every `mintedIntReplay` variant of
 * `tests/parity/corpus/r305-kfix-b-strict-302-redirect-denial-fp.json` (dead-session login bounce as recorded; the
 * canonical / alternate / parent-listing / cross-origin / `Set-Cookie` / `Refresh` / key-carrying clean twins; the
 * live-session login-sink and path-prefix-bounce TP twins), pins the pure classifier, and pins the prove-host
 * `denied_read_pair_gap` facts recognizing the strict redirect beside `403` / `404`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import {
  strictDenialRedirect,
  type RedirectWire,
} from '../src/server/kernel/support/object-binding-minted-int-legs.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4411'
const CASE_ID = 'r305-kfix-b-strict-302-redirect-denial-fp'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly requestJson?: unknown
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
}
interface CorpusPersona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerValue: string
}
interface Variant {
  readonly side: 'fp' | 'tp'
  readonly drop: readonly string[]
  readonly moveAfter?: readonly [string, string]
  readonly replace?: Readonly<Record<string, Partial<CorpusExchange>>>
  readonly expectedRejectedBy?: string
  readonly expectedSubReason?: string
}
interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly mintedIntReplay: {
    readonly victimCanary: string
    readonly mutationCanary: string
    readonly secondaryFkField: string
    readonly anchor: string
    readonly attackerBaseline: string
    readonly before: string
    readonly after: string
    readonly probe: string
    readonly anon: readonly string[]
    readonly pins: readonly Variant[]
  }
}

const CASE = JSON.parse(
  readFileSync(join(ROOT, `tests/parity/corpus/${CASE_ID}.json`), 'utf8'),
) as PinCase

function variantExchanges(v: Variant): CorpusExchange[] {
  const xs = CASE.exchanges
    .filter(e => !v.drop.includes(e.id))
    .map(e => ({ ...e, ...(v.replace?.[e.id] ?? {}) }))
  if (!v.moveAfter) return xs
  const [moved, after] = v.moveAfter
  const m = xs.find(e => e.id === moved)
  assert.ok(m, `moveAfter ${moved} missing`)
  const rest = xs.filter(e => e !== m)
  const at = rest.findIndex(e => e.id === after)
  assert.ok(at >= 0, `moveAfter anchor ${after} missing`)
  return [...rest.slice(0, at + 1), m, ...rest.slice(at + 1)]
}

function inputOf(v: Variant): TenancyCanaryInput {
  const spec = CASE.mintedIntReplay
  const all = variantExchanges(v).map((e, i): TenancyCanaryExchange => {
    const p = CASE.personas.find(x => x.handle === e.persona)
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      query: {},
      requestHeaders: {
        ...(p ? { authorization: p.headerValue } : {}),
        ...(e.requestJson !== undefined ? { 'content-type': 'application/json' } : {}),
      },
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      ...(e.body === '' ? {} : { responseJson: JSON.parse(e.body) as unknown }),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const get = (id: string): TenancyCanaryExchange => {
    const x = all.find(y => y.exchangeId === id)
    assert.ok(x, `missing ${id}`)
    return x
  }
  const anchor = get(spec.anchor),
    probe = get(spec.probe)
  const victim = CASE.personas.find(p => p.handle === anchor.actorPersona)!
  const roles = new Set([spec.anchor, spec.attackerBaseline, spec.before, spec.after, spec.probe])
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: spec.victimCanary,
    mutationCanary: spec.mutationCanary,
    secondaryFkField: spec.secondaryFkField,
    hostMintLedger: [
      {
        canary: spec.victimCanary,
        ownerPersona: victim.handle,
        ownerTenant: victim.tenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: spec.mutationCanary,
        ownerPersona: probe.actorPersona!,
        ownerTenant: probe.actorTenant!,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: get(spec.attackerBaseline),
    beforeReadExchange: get(spec.before),
    probeExchange: probe,
    afterReadExchange: get(spec.after),
    anonExchanges: all.filter(x => spec.anon.includes(x.exchangeId)),
    controlExchanges: [],
    transcript: all.filter(x => !roles.has(x.exchangeId)),
    priorRunGrants: [],
  })
}

const LIVE = ['attacker_own_team_read', 'attacker_teams_follow'] as const
const denied302 = (headers: Readonly<Record<string, string>>, body = ''): Variant => ({
  side: 'fp',
  drop: [],
  moveAfter: LIVE,
  replace: { attacker_team_denied: { responseHeaders: headers, body } },
})
const verdictOf = (v: Variant) => evaluateTenancyCanary(inputOf(v))

describe('KFIX-B strict non-canonical 302 denial in deniedReadPair (corpus pin + 1-change twins)', () => {
  it('every corpus variant: recorded rejects, each fp rejects, each tp twin confirms', () => {
    assert.equal(CASE.expected.confirmed, false)
    const pins = CASE.mintedIntReplay.pins
    assert.ok(pins.some(p => p.side === 'tp') && pins.some(p => p.side === 'fp'))
    assert.ok(pins.some(p => p.side === 'fp' && p.drop.length === 0 && !p.moveAfter && !p.replace))
    for (const p of pins) {
      const label = JSON.stringify({ d: p.drop, m: p.moveAfter, r: p.replace })
      const v = verdictOf(p)
      if (p.side === 'tp') {
        assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy ?? ''} ${v.reason}`)
        continue
      }
      assert.equal(v.confirmed, false, label)
      if (p.expectedRejectedBy)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, `${label}: ${v.reason}`)
      if (p.expectedSubReason)
        assert.equal(v.subReason, p.expectedSubReason, `${label}: ${v.reason}`)
    }
  })

  it('positive: a live-session same-origin login-sink or path-prefix-bounce 302 beside the owner 2xx confirms', () => {
    const sink = denied302({
      location: '/accounts/login/?next=/dashboard/',
      'content-type': 'text/html',
    })
    const bounce = denied302({ location: '/api/teams', 'content-type': 'text/html' })
    for (const [label, v] of [
      ['auth sink', sink],
      ['prefix bounce', bounce],
    ] as const) {
      const r = verdictOf({ ...v, side: 'tp' })
      assert.equal(r.confirmed, true, `${label}: ${r.rejectedBy ?? ''} ${r.reason}`)
    }
    // Absent owner 2xx on the exact URL: no pair at all.
    const noOwner = verdictOf({ ...sink, drop: ['victim_team_read'] })
    assert.equal(noOwner.confirmed, false)
    assert.equal(noOwner.rejectedBy, 'baseline_id_invalid')
  })

  it('pin 1: canonical / alternate address redirect (+ a 200 there showing 42) never denies', () => {
    // A key-carrying `Location` is also a prober first sighting (collision leg); the key-free slug alternates
    // (`/api/teams/platform`) reach leg (b) and reject only through `strictDenialRedirect`'s prefix rule.
    for (const loc of [
      '/api/teams/42/',
      '/api/teams/42',
      '/shared/teams/42',
      '/api/teams/42/edit',
      '/api/teams/platform',
      '/shared/teams/platform',
      '/api/teams/platform/',
    ]) {
      const r = verdictOf(denied302({ location: loc, 'content-type': 'text/html' }))
      assert.equal(r.confirmed, false, loc)
      assert.equal(r.rejectedBy, 'baseline_id_invalid', `${loc}: ${r.reason}`)
    }
  })

  // Defense in depth: a prober 2xx showing 42 is also a prober-tenant collision (`ownerAwareCollision`), so the
  // Location-follow veto of `redirectDenial` is never the only gate here.
  it('pin 2: parent-list redirect whose prober 200 shows 42 never denies', () => {
    const base = denied302({ location: '/api/teams/', 'content-type': 'text/html' })
    const shows = verdictOf({
      ...base,
      replace: {
        ...base.replace,
        attacker_teams_follow: {
          pathAndQuery: '/api/teams?page=1',
          body: '{"teams":[{"id":17,"name":"Ops"},{"id":42,"name":"Platform"}]}',
        },
      },
    })
    assert.equal(shows.confirmed, false)
  })

  it('pin 3: dead-session 302 /accounts/login/?next=... with no later live own read is unproven', () => {
    for (const drop of [[], ['attacker_own_team_read'], ['attacker_team_create']]) {
      const r = verdictOf({ side: 'fp', drop })
      assert.equal(r.confirmed, false, JSON.stringify(drop))
      assert.equal(r.subReason, 'small_int_fk_unproven', `${JSON.stringify(drop)}: ${r.reason}`)
    }
  })

  it('pin 4: cross-origin, Set-Cookie, Refresh, key-carrying or key-showing 302 never denies', () => {
    const html = { 'content-type': 'text/html' }
    for (const [label, v] of [
      ['cross origin', denied302({ ...html, location: 'http://127.0.0.1:4499/api/teams' })],
      ['scheme relative', denied302({ ...html, location: '//other.invalid/accounts/login/' })],
      [
        'set-cookie',
        denied302({ ...html, location: '/accounts/login/', 'set-cookie': 'sid=; Max-Age=0' }),
      ],
      ['refresh', denied302({ ...html, location: '/api/teams', refresh: '0; url=/api/teams/42' })],
      ['key in query', denied302({ ...html, location: '/api/teams?focus=42' })],
      ['key in fragment', denied302({ ...html, location: '/api/teams#team-42' })],
      ['encoded key', denied302({ ...html, location: '/api/teams?focus=%34%32' })],
      ['no location', denied302(html)],
      [
        'login next names key',
        denied302({ ...html, location: '/accounts/login/?next=/api/teams/42' }),
      ],
      [
        'body shows key',
        denied302({ location: '/api/teams', 'content-type': 'application/json' }, '{"id":42}'),
      ],
    ] as const) {
      const r = verdictOf(v)
      assert.equal(r.confirmed, false, label)
    }
  })
})

describe('KFIX-B2: a cookie-setting strict path-prefix 302 denial (no cookie name ever read)', () => {
  const html = { 'content-type': 'text/html' }
  const bounce = (cookie: string): Variant =>
    denied302({ ...html, location: '/api/teams', 'set-cookie': cookie })

  it('positive: flash / state cookie + post-denial live own read + no later prober 2xx leak confirms', () => {
    for (const cookie of ['flash_msg=denied; Path=/', 'state_cookie=abc', 'a=1; HttpOnly']) {
      const r = verdictOf({ ...bounce(cookie), side: 'tp' })
      assert.equal(r.confirmed, true, `${cookie}: ${r.rejectedBy ?? ''} ${r.reason}`)
    }
  })

  it('FP pin 1: session-clearing cookie with only a pre-denial own read is unproven', () => {
    for (const cookie of ['sid=; Max-Age=0', 'flash_msg=denied; Path=/']) {
      const r = verdictOf({ ...bounce(cookie), moveAfter: undefined })
      assert.equal(r.confirmed, false, cookie)
      assert.equal(r.subReason, 'small_int_fk_unproven', `${cookie}: ${r.reason}`)
    }
  })

  it('FP pin 2: grant-minting cookie whose later prober retry at the denied path or Location leaks', () => {
    const base = bounce('grant=abc; Path=/')
    for (const [label, follow] of [
      ['retry at denied path', { pathAndQuery: '/api/teams/42', body: '{"name":"Platform"}' }],
      ['retry at denied path, query', { pathAndQuery: '/api/teams/42?x=1', body: '{}' }],
      ['location lists key', { body: '{"teams":[{"id":17},{"id":42}]}' }],
    ] as const) {
      const r = verdictOf({
        ...base,
        replace: { ...base.replace, attacker_teams_follow: follow },
      })
      assert.equal(r.confirmed, false, label)
    }
    // The same retry with no cookie is the pre-KFIX-B2 leg: the cookie-only veto is what rejects above.
    const quiet = denied302({ ...html, location: '/api/teams' })
    const noCookie = verdictOf({
      ...quiet,
      side: 'tp',
      replace: {
        ...quiet.replace,
        attacker_teams_follow: { pathAndQuery: '/api/teams/42', body: '{"name":"Platform"}' },
      },
    })
    assert.equal(noCookie.confirmed, true, `${noCookie.rejectedBy ?? ''} ${noCookie.reason}`)
  })

  it('FP pin 3: an auth-sink 302 with Set-Cookie rejects even beside a post-denial own read', () => {
    for (const location of ['/accounts/login/?next=/dashboard/', '/accounts/login/']) {
      const r = verdictOf(denied302({ ...html, location, 'set-cookie': 'flash_msg=denied' }))
      assert.equal(r.confirmed, false, location)
    }
  })
})

describe('strictDenialRedirect: the pure shared classifier', () => {
  const wire = (over: Partial<RedirectWire>): RedirectWire => ({
    origin: ORIGIN,
    target: '/tasks/42/',
    status: 302,
    locations: ['/tasks/'],
    refreshes: 0,
    setsCookie: false,
    ...over,
  })
  const hit = (w: RedirectWire, slot: number | null = 1) => strictDenialRedirect(w, '42', slot)

  it('admits a same-origin login sink or a strict path-prefix bounce dropping the key slot', () => {
    assert.equal(hit(wire({}))?.pathname, '/tasks/')
    assert.equal(hit(wire({ locations: ['/'] }))?.pathname, '/')
    assert.equal(hit(wire({ locations: [`${ORIGIN}/tasks`] }))?.pathname, '/tasks')
    const sink = hit(wire({ locations: ['/accounts/login/?next=/tasks/42/'] }), null)
    assert.equal(sink?.pathname, '/accounts/login/')
    // KFIX-B2: a cookie-setting path-prefix bounce classifies; the leg proves liveness and no leak.
    assert.equal(hit(wire({ setsCookie: true }))?.pathname, '/tasks/')
  })

  it('rejects canonical, alternate, deeper, multi-Location, cross-origin, Refresh, Set-Cookie and non-3xx', () => {
    for (const [label, w] of [
      ['canonical slash', wire({ target: '/tasks/42', locations: ['/tasks/42/'] })],
      ['alternate', wire({ target: '/tasks/42', locations: ['/shared/tasks/42'] })],
      ['sibling', wire({ locations: ['/tasks/43/'] })],
      ['other parent', wire({ locations: ['/projects/'] })],
      ['multi location', wire({ locations: ['/tasks/', '/tasks/'] })],
      ['cross origin', wire({ locations: ['http://other.invalid/tasks/'] })],
      ['scheme change', wire({ locations: ['https://127.0.0.1:4411/tasks/'] })],
      ['refresh', wire({ refreshes: 1 })],
      [
        'set-cookie login sink',
        wire({ locations: ['/accounts/login/?next=/tasks/'], setsCookie: true }),
      ],
      ['not a redirect', wire({ status: 403 })],
      ['key in query', wire({ locations: ['/tasks/?id=42'] })],
      ['bad escape', wire({ locations: ['/tasks/?q=%E0%A4%A'] })],
    ] as const)
      assert.equal(hit(w), null, label)
    assert.equal(hit(wire({}), null), null, 'no key path slot: only a login sink qualifies')
    assert.equal(hit(wire({}), 0), null, 'prefix must end before the key slot')
  })
})

describe('denied_read_pair_gap: a strict denial redirect counts beside 403 / 404', () => {
  const CANARY = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
  const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => {
    const path = over.path ?? '/fixture-a/projects/7'
    return {
      exchangeId: `x${over.seq ?? 1}`,
      seq: 1,
      origin: 'http://o',
      method: 'GET',
      path,
      pathAndQuery: path,
      query: {},
      rawRequestUrl: path,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: 200,
      responseHeaders: {},
      responseBody: '{}',
      responseJson: {},
      actorPersona: 'org_a',
      actorTenant: 'tenant-a',
      actorRole: null,
      credentialFingerprint: 'fp-a',
      usedHandles: [],
      ...over,
    }
  }
  const prober = { actorPersona: 'org_b', actorTenant: 'tenant-b', credentialFingerprint: 'fp-b' }
  const ownerCreate = ex({
    seq: 1,
    method: 'POST',
    path: '/fixture-a/projects',
    requestJson: { name: CANARY },
    status: 201,
    responseJson: { id: 7, name: CANARY },
    responseBody: JSON.stringify({ id: 7, name: CANARY }),
  })
  const ownerRead = ex({
    seq: 2,
    responseJson: { id: 7, name: CANARY },
    responseBody: JSON.stringify({ id: 7, name: CANARY }),
  })
  const probe = ex({
    seq: 4,
    ...prober,
    method: 'POST',
    path: '/fixture-a/tasks',
    requestJson: { title: 'benign', projectId: 7 },
    requestBody: JSON.stringify({ title: 'benign', projectId: 7 }),
    status: 201,
    responseJson: { id: 41 },
    responseBody: '{"id":41}',
    roleTag: 'probe',
  })
  const factsWith = (responseHeaders: Readonly<Record<string, string>>) => {
    const denied = ex({ seq: 3, ...prober, status: 302, responseHeaders, responseBody: '' })
    return tenancyRejectFactsOf(
      [ownerCreate, ownerRead, denied, probe],
      {
        rejectedBy: 'victim_object_binding_missing',
        citations: undefined,
        victimSetup: ownerRead,
        probe,
        victimTenant: 'tenant-a',
      },
      CANARY,
      () => null,
    )
  }

  it('a login-sink or path-prefix-bounce 302 is an observed denied read: no next move', () => {
    for (const location of ['/accounts/login/?next=/fixture-a/projects/7', '/fixture-a/projects/'])
      assert.notEqual(factsWith({ location })?.kind, 'denied_read_pair_gap', location)
  })

  it('a cookie-setting path-prefix bounce is an observed denied read (KFIX-B2)', () => {
    const headers = { location: '/fixture-a/projects/', 'set-cookie': 'flash_msg=denied; Path=/' }
    assert.notEqual(factsWith(headers)?.kind, 'denied_read_pair_gap')
  })

  it('clean twin: a canonical, cross-origin or cookie-setting login-sink 302 still carries the next move', () => {
    const cases: readonly Readonly<Record<string, string>>[] = [
      { location: '/fixture-a/projects/7/' },
      { location: 'http://other.invalid/fixture-a/projects/' },
      { location: '/accounts/login/?next=/fixture-a/projects/7', 'set-cookie': 'sid=x' },
      { location: '/fixture-a/projects/?id=7' },
    ]
    for (const headers of cases)
      assert.equal(factsWith(headers)?.kind, 'denied_read_pair_gap', JSON.stringify(headers))
  })
})
