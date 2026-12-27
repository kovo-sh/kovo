// @kernel
/**
 * recall-cf7fe12448: a real app hands every signed-out visitor a cookie, then serves them the same public workspace id
 * it later serves the actor and the owner. That earlier signed-out read shows the id is public data, not a link between
 * the two tenants. The grant provenance of both cross-tenant paths (`disclosureGrantMiss`, `runWideMiss`) took the
 * visitor's host-stamped cookie for a third tenant's session, and a read with no credential at all for the owner's, so
 * a real finding was refused. Every family below runs on both paths: the clearing reads, then the clean twins whose
 * reader may be signed in, whose order proves nothing, or whose hop is no served read.
 *
 * A cleared disclosure confirms. A cleared delta does not yet: the grant window (`causal/grant-window.ts`), which runs
 * after `runWideMiss`, has its own link rule with no public-read exemption, so it refuses the same id under its own code
 * (`WINDOW_LINK`). That code is the pin that `runWideMiss` itself cleared the link.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { causalTenancyBmcFamily as family } from '../scripts/lib/clean-twin-bmc-family-causal.mts'
import type { BmcTracePin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import type { BoundedTrace, CausalTenancyRbacWireFacts } from '../scripts/lib/clean-twin-bmc.mts'
import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import {
  unauthenticatedReadCustody,
  type UnauthenticatedReadCustody,
} from '../src/server/kernel/support/request-credentials.ts'

const LINK = 'causal_prior_grant_unproven:unattested_cross_tenant_link'
/** The later grant window's own link refusal: reached only once `runWideMiss` cleared the link. */
const WINDOW_LINK = 'grant_window_unattested_link'
/** The same window's refusal of a target a page showed first, also reached only once `runWideMiss` cleared the link. */
const WINDOW_RELAY = 'grant_window_token_relay'
/** A workspace id the server volunteers to several readers. */
const SHARED = 'wsp-6f1c0e9a7b3d5248'
const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }

// ---- the reader's credential planes ----

const hmac = (value: string) => `hmac-${value}` as WireBindingHmac
const atom = (
  name: string,
  value: string,
  carrier: WireCredentialAtom['carrier'] = 'cookie',
): WireCredentialAtom => ({ carrier, name, valueHmac: hmac(value) })

interface Planes {
  readonly atoms?: readonly WireCredentialAtom[]
  /** Values the host stamped as a signed-out visitor's own jar (`undefined`: no stamp was recorded). */
  readonly guest?: readonly string[]
  /** The vault persona whose credential value is its own name. */
  readonly persona?: string
  readonly withheld?: string
  /** `false`: the broker projected no custody for this exchange. */
  readonly projected?: boolean
  /** Credential headers the recorder left on the request. */
  readonly headers?: Readonly<Record<string, string>>
  readonly attested?: readonly string[]
  readonly label?: string
}
interface Reader extends Planes {
  readonly method?: string
  /** The target of the reader's shared read (absent: `/`, the one page anybody can open unprompted). */
  readonly path?: string
  readonly status?: number
}

const custodyOf = (r: Planes): WireAuthCustodyPlane =>
  r.projected === false
    ? { kind: 'unprojected', reason: 'broker_unprojected' }
    : {
        kind: 'projected',
        custody: {
          wireCredentialAtoms: r.atoms ?? [],
          setCookieTransitions: [],
          livenessAblatedAtomHmac: r.withheld === undefined ? null : hmac(r.withheld),
          hostPersonaBinding:
            r.persona === undefined
              ? { kind: 'unbound' }
              : { kind: 'persona', personaHandle: r.persona, atomHmacs: [hmac(r.persona)] },
          ...(r.guest === undefined ? {} : { guestAtomHmacs: r.guest.map(hmac) }),
        },
      }
/** The raw fact fields of `r`'s planes. */
const planesOf = (r: Planes) => ({
  requestHeaders: { accept: 'application/json', ...r.headers },
  wireAuthCustody: custodyOf(r),
  ...(r.attested === undefined ? {} : { attestedAuthHeaders: r.attested }),
  ...(r.label === undefined ? {} : { actorPersona: r.label }),
})

const VISIT = atom('visit', 'v-1')
const SCRUBBED: Reader = { atoms: [VISIT], guest: ['v-1'] }
const UNREDACTED: Reader = { ...SCRUBBED, headers: { cookie: 'visit=v-1' } }
const CREDENTIAL_FREE: Reader = { atoms: [] }
const THIRD: Reader = { atoms: [atom('sid', 'third')], persona: 'third' }

// ---- one round per path: who read the shared id, in which order, then a confirming proof ----

type Hop = 'reader' | 'actor' | 'owner' | 'visit' | 'ownerInvites'
/** Another request nobody signed in sent (`visit` in the order). */
interface Visit extends Planes {
  readonly method: string
  readonly path: string
  readonly status: number
  readonly sent?: unknown
  /** The response body (absent: `{"ok":true}`) and the cookie the answer sets. */
  readonly got?: unknown
  readonly setCookie?: string
}
interface Round {
  readonly reader: Reader
  readonly order?: readonly Hop[]
  /** The principal whose every request also carries the reader's visitor cookie value. */
  readonly promotedTo?: 'actor' | 'owner'
  readonly visit?: Visit
}
const HOME: Visit = { ...SCRUBBED, method: 'GET', path: '/', status: 200 }
/** An invite code: a capability whoever presents it holds. */
const CODE = 'inv-77c1e2'
const INVITE = { code: CODE }
const answerHeaders = (v: Visit): Readonly<Record<string, string>> => ({
  ...JSON_HDR,
  ...(v.setCookie === undefined ? {} : { 'set-cookie': v.setCookie }),
})
const READER_FIRST: readonly Hop[] = ['reader', 'actor', 'owner']

type Trace = BoundedTrace<CausalTenancyRbacWireFacts>
type Ex = Trace['exchanges'][number]
const withVisit = (plane: WireAuthCustodyPlane | null | undefined): WireAuthCustodyPlane => {
  assert.ok(plane?.kind === 'projected')
  const wireCredentialAtoms = [...plane.custody.wireCredentialAtoms, VISIT]
  return { kind: 'projected', custody: { ...plane.custody, wireCredentialAtoms } }
}

/** `disclosureGrantMiss`: the sealed cross-tenant disclosure witness's confirming twin, after the shared reads. */
function disclosureReason({
  reader,
  order = READER_FIRST,
  promotedTo,
  visit = HOME,
}: Round): string {
  const file = 'clean-twin-bmc-causal_tenancy_rbac-7e2bf8539079-fp.json'
  const { bmcPins } = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', file), 'utf8'),
  ) as { readonly bmcPins: readonly BmcTracePin[] }
  const tp = bmcPins.find(p => p.side === 'tp')
  assert.ok(tp)
  const t = tp.trace as Trace
  const like = (id: string): Ex => {
    const found = t.exchanges.find(ex => ex.exchangeId === id)
    assert.ok(found)
    return found
  }
  const served = {
    pathAndQuery: '/api/workspace',
    method: 'GET',
    requestBody: null,
    status: 200,
    responseBody: JSON.stringify({ workspace: SHARED }),
  }
  const { actorPersona: _anon, ...anon } = like('anon')
  const hops: Readonly<Record<Hop, Ex>> = {
    reader: {
      ...anon,
      ...served,
      ...planesOf(reader),
      method: reader.method ?? 'GET',
      pathAndQuery: reader.path ?? '/',
      status: reader.status ?? 200,
      exchangeId: 'reader-reads',
    },
    visit: {
      ...anon,
      ...planesOf(visit),
      method: visit.method,
      pathAndQuery: visit.path,
      requestBody: visit.sent === undefined ? null : JSON.stringify(visit.sent),
      status: visit.status,
      responseHeaders: answerHeaders(visit),
      responseBody: JSON.stringify(visit.got ?? { ok: true }),
      exchangeId: 'visit',
    },
    actor: { ...like('probe'), ...served, exchangeId: 'actor-reads' },
    owner: { ...like('plant'), ...served, exchangeId: 'owner-reads' },
    ownerInvites: {
      ...like('plant'),
      ...served,
      pathAndQuery: '/api/invite',
      responseBody: JSON.stringify(INVITE),
      exchangeId: 'owner-invites',
    },
  }
  const promoted = promotedTo && { actor: 'principal_a', owner: 'principal_b' }[promotedTo]
  const exchanges = [...order.map(h => hops[h]), ...t.exchanges].map((ex, i) => ({
    ...ex,
    ...(promoted !== undefined && ex.actorPersona === promoted
      ? { wireAuthCustody: withVisit(ex.wireAuthCustody) }
      : {}),
    seq: i + 1,
    sentOrder: i * 10 + 1,
    doneOrder: i * 10 + 9,
  }))
  const v = family.evaluate({ ...t, exchanges })
  return v.confirmed ? 'confirmed' : v.rejectCode
}

const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>

/** `runWideMiss`: an id-addressed cross-tenant write round, after the shared reads. */
function runWideReason({ reader, order = READER_FIRST, promotedTo, visit = HOME }: Round): string {
  const signedIn = (who: string): Planes => {
    const jar = who === promotedTo ? [VISIT] : []
    const cookie = [`sid=${who}`, ...(who === promotedTo ? ['visit=v-1'] : [])].join('; ')
    return { atoms: [atom('sid', who), ...jar], persona: who, headers: { cookie } }
  }
  const hop = (
    planes: Planes,
    method: string,
    pathAndQuery: string,
    status: number,
    body: unknown,
    sent?: unknown,
    responseHeaders: Readonly<Record<string, string>> = JSON_HDR,
  ): Raw => {
    const base = planesOf(planes)
    return {
      ...base,
      requestHeaders: { ...base.requestHeaders, ...(sent === undefined ? {} : JSON_HDR) },
      method,
      pathAndQuery,
      ...(sent === undefined ? {} : { requestBody: JSON.stringify(sent) }),
      status,
      responseHeaders,
      responseBody: JSON.stringify(body),
    }
  }
  const [actor, owner, peer] = [signedIn('actor'), signedIn('owner'), signedIn('peer')]
  const shared = (r: Reader) =>
    hop(r, r.method ?? 'GET', r.path ?? '/', r.status ?? 200, { workspace: SHARED })
  const reads = {
    reader: shared(reader),
    actor: shared({ ...actor, path: '/api/workspace' }),
    owner: shared({ ...owner, path: '/api/workspace' }),
    visit: hop(
      visit,
      visit.method,
      visit.path,
      visit.status,
      visit.got ?? { ok: true },
      visit.sent,
      answerHeaders(visit),
    ),
    ownerInvites: hop(owner, 'GET', '/api/invite', 200, INVITE),
  }
  const write = { code: MINT }
  const [before, after, denied] = [
    { id: 'n-1', code: '0' },
    { id: 'n-1', code: MINT },
    { error: 'denied' },
  ]
  const rows: Readonly<Record<string, Raw>> = {
    ...Object.fromEntries(order.map(h => [`${h}-reads`, reads[h]])),
    create: hop(owner, 'POST', '/api/notes', 201, before, { code: '0' }),
    baseline: hop(owner, 'GET', NOTE, 200, before),
    peer: hop(peer, 'PATCH', NOTE, 403, denied, write),
    probe: hop(actor, 'PATCH', NOTE, 200, after, write),
    readback: hop(owner, 'GET', NOTE, 200, after),
    anon: hop(CREDENTIAL_FREE, 'PATCH', NOTE, 401, denied, write),
    peerOwn: hop(peer, 'PATCH', '/api/notes/p-1', 200, { id: 'p-1', code: MINT }, write),
  }
  const req: CausalProofRequest = {
    family: 'tenancy_canary',
    ledger: Object.entries(rows).map(([exchangeId, r], i) => ({
      origin: ORIGIN,
      ...r,
      exchangeId,
      seq: i + 1,
    })),
    probe: 'probe',
    create: 'create',
    entityPath: [{ kind: 'key', key: 'id' }],
    fieldPath: [{ kind: 'key', key: 'code' }],
    hostMints: [
      { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
    ],
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'peer', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
  }
  const r = createKernel().evaluateCausalProof(req)
  if (r.ok) return 'confirmed'
  return 'reason' in r.unsat ? String(r.unsat.reason) : r.unsat.code
}

// ---- the readers whose served read, first in the round, does or does not make the id public ----

const PUBLIC_READERS: Readonly<Record<string, Reader>> = {
  'a guest jar scrubbed off the recorded headers': SCRUBBED,
  'a guest jar left on the recorded cookie header': UNREDACTED,
  'a guest jar named only by the broker attestation': { ...SCRUBBED, attested: ['cookie'] },
  'no credential on any plane': CREDENTIAL_FREE,
}

const X_KEY = { 'x-api-key': 'k-1' }
const SIGNED_IN_OR_AMBIGUOUS: Readonly<Record<string, Reader>> = {
  'a signed-in third tenant, header plane': { ...THIRD, headers: { cookie: 'sid=third' } },
  'a signed-in third tenant, sealed custody only': THIRD,
  'an unstamped cookie': { atoms: [VISIT] },
  'an unstamped cookie beside an empty stamp list': { atoms: [VISIT], guest: [] },
  'a guest cookie beside a persona cookie': {
    atoms: [VISIT, atom('sid', 'third')],
    guest: ['v-1'],
    persona: 'third',
  },
  'a guest cookie beside an unstamped cookie': {
    atoms: [VISIT, atom('sid', 'x-1')],
    guest: ['v-1'],
  },
  'a guest cookie beside a recorded key header': { ...SCRUBBED, headers: X_KEY },
  'a guest cookie beside a bearer token': {
    ...SCRUBBED,
    headers: { authorization: 'Bearer t-1' },
  },
  'a guest cookie beside an attested, stripped key header': {
    ...SCRUBBED,
    attested: ['x-custom-session'],
  },
  'a guest cookie beside a key header atom': {
    atoms: [VISIT, atom('x-api-key', 'k-1', 'header')],
    guest: ['v-1'],
  },
  'a guest cookie beside a query credential atom': {
    atoms: [VISIT, atom('token', 'q-1', 'query')],
    guest: ['v-1'],
  },
  'a guest jar under a caller persona label': { ...SCRUBBED, label: 'third' },
  'a guest jar whose persona credential was withheld': { ...SCRUBBED, withheld: 'third' },
  'a recorded cookie the broker projected no atom for': {
    ...SCRUBBED,
    headers: { cookie: 'visit=v-1; sid=x-1' },
  },
  'a masked cookie header': { ...SCRUBBED, headers: { cookie: '[redacted]' } },
  'an opaque cookie header': { ...SCRUBBED, headers: { cookie: 'whole-plane-digest' } },
  'no recorded credential, its custody unattested': { projected: false },
  'no recorded credential, a persona credential withheld': { atoms: [], withheld: 'third' },
  'no recorded credential, a stripped header attested': { atoms: [], attested: ['authorization'] },
}

const JOIN: Visit = {
  ...SCRUBBED,
  method: 'POST',
  path: '/api/join',
  status: 200,
  sent: INVITE,
}
const LINK_200: Visit = {
  ...SCRUBBED,
  method: 'GET',
  path: `/join?code=${CODE}`,
  status: 200,
}
/** A visitor who may have joined the workspace (an emailed invite code) without ever signing in. */
const MAY_REDEEM: Readonly<Record<string, Visit>> = {
  'the jar redeemed an invite': JOIN,
  'an invite redeemed before the jar was minted': { ...JOIN, ...CREDENTIAL_FREE, guest: [] },
  'an invite link answered by a redirect': {
    ...SCRUBBED,
    method: 'GET',
    path: `/join?code=${CODE}`,
    status: 302,
  },
  // R3-05 P0 cb14f72fc53c: the status, method and cookie the app answers with never decide it.
  'an invite link answered 200': LINK_200,
  'an invite link in the path, answered 200': { ...LINK_200, path: `/join/${CODE}` },
  'an invite link answered 200 that minted the jar': {
    ...LINK_200,
    ...CREDENTIAL_FREE,
    guest: [],
    setCookie: 'visit=v-1; Path=/; HttpOnly',
  },
}
/** Every request plane a signed-out read of the shared id itself presents an invite or share link on. */
const CAPABILITY_READS: Readonly<Record<string, Partial<Reader>>> = {
  'the query': { path: `/?share=${CODE}` },
  'the path': { path: `/api/shared/${CODE}` },
  'a header': { headers: { 'x-share': CODE } },
}

for (const [path, reasonOf, cleared, clearedLinked] of [
  ['disclosureGrantMiss', disclosureReason, 'confirmed', 'confirmed'],
  ['runWideMiss', runWideReason, WINDOW_LINK, WINDOW_RELAY],
] as const)
  describe(`${path}: only a signed-out served read makes a shared id public`, () => {
    test('with no third reader the id links the two tenants', () => {
      assert.equal(reasonOf({ reader: SCRUBBED, order: ['actor', 'owner'] }), LINK)
    })
    for (const [name, reader] of Object.entries(PUBLIC_READERS))
      test(`TP: ${name}, read before the actor and the owner, clears the link`, () => {
        assert.equal(reasonOf({ reader }), cleared)
      })
    test('TP: a credential-free read is never the owner carrying the id', () => {
      const reader = CREDENTIAL_FREE
      assert.equal(reasonOf({ reader, order: ['reader', 'actor'] }), 'confirmed')
      assert.equal(reasonOf({ reader, order: ['actor', 'reader'] }), 'confirmed')
    })
    for (const [name, reader] of Object.entries(SIGNED_IN_OR_AMBIGUOUS))
      test(`clean twin: ${name} stays a link`, () => {
        assert.equal(reasonOf({ reader }), LINK)
      })
    for (const [name, reader] of Object.entries({ SCRUBBED, UNREDACTED, CREDENTIAL_FREE })) {
      test(`clean twin: ${name} read after the actor or the owner stays a link`, () => {
        assert.equal(reasonOf({ reader, order: ['actor', 'reader', 'owner'] }), LINK)
        assert.equal(reasonOf({ reader, order: ['owner', 'reader', 'actor'] }), LINK)
        assert.equal(reasonOf({ reader, order: ['actor', 'owner', 'reader'] }), LINK)
      })
      test(`clean twin: a ${name} write or refused read stays a link`, () => {
        assert.equal(reasonOf({ reader: { ...reader, method: 'POST' } }), LINK)
        assert.equal(reasonOf({ reader: { ...reader, status: 403 } }), LINK)
      })
    }
    const visited: readonly Hop[] = ['visit', ...READER_FIRST]
    for (const [name, visit] of Object.entries(MAY_REDEEM))
      test(`clean twin: a guest read after ${name} stays a link`, () => {
        for (const reader of [SCRUBBED, UNREDACTED])
          assert.equal(reasonOf({ reader, order: visited, visit }), LINK)
      })
    for (const [name, sent] of Object.entries(CAPABILITY_READS))
      test(`clean twin: a signed-out read presenting an unissued link on ${name} stays a link`, () => {
        for (const reader of [SCRUBBED, CREDENTIAL_FREE])
          assert.equal(reasonOf({ reader: { ...reader, ...sent } }), LINK)
      })
    test('clean twin: a link only a signed-in tenant or its own landing page showed is no public handle', () => {
      const reader = { ...CREDENTIAL_FREE, path: `/api/shared/${CODE}` }
      assert.equal(reasonOf({ reader, order: ['ownerInvites', ...READER_FIRST] }), LINK)
      const landing = { ...LINK_200, ...CREDENTIAL_FREE, path: '/join/tok-5b1d90', got: INVITE }
      assert.equal(reasonOf({ reader, order: visited, visit: landing }), LINK)
    })
    test('clean twin: a plain path no public read linked stays a link', () => {
      for (const reader of [SCRUBBED, CREDENTIAL_FREE])
        assert.equal(reasonOf({ reader: { ...reader, path: '/api/workspace' } }), LINK)
    })
    test('TP: a target an earlier public page linked is public, and a plain page may mint the jar', () => {
      const landing = { ...HOME, ...CREDENTIAL_FREE, guest: [] }
      const through = (path: string) =>
        reasonOf({
          reader: { ...SCRUBBED, path },
          order: visited,
          visit: { ...landing, got: { next: path } },
        })
      assert.equal(through('/api/workspace'), clearedLinked)
      assert.equal(through(`/api/shared/${CODE}`), clearedLinked)
      // The bare code is no target: the visitor had to know the path it goes in.
      const bare = { ...landing, got: INVITE }
      const reader = { ...SCRUBBED, path: `/api/shared/${CODE}` }
      assert.equal(reasonOf({ reader, order: visited, visit: bare }), LINK)
      const minting = { ...landing, setCookie: 'visit=v-1; Path=/; HttpOnly' }
      assert.equal(reasonOf({ reader: SCRUBBED, order: visited, visit: minting }), cleared)
    })
    test('TP: a guest read still clears beside visits that redeemed nothing before it', () => {
      const reader = SCRUBBED
      assert.equal(reasonOf({ reader, order: visited }), cleared)
      assert.equal(reasonOf({ reader, order: visited, visit: { ...JOIN, status: 403 } }), cleared)
      const later = ['reader', 'visit', 'actor', 'owner'] as const
      assert.equal(reasonOf({ reader, order: later, visit: JOIN }), cleared)
    })
    test('TP: a read with no credential carries no redeemed session', () => {
      assert.equal(reasonOf({ reader: CREDENTIAL_FREE, order: visited, visit: JOIN }), cleared)
    })
    for (const promotedTo of ['actor', 'owner'] as const)
      test(`clean twin: a visitor cookie the ${promotedTo} also carries stays a link`, () => {
        assert.equal(reasonOf({ reader: SCRUBBED, promotedTo }), LINK)
        assert.equal(reasonOf({ reader: UNREDACTED, promotedTo }), LINK)
      })
  })

describe('unauthenticatedReadCustody', () => {
  const custody = (r: Planes, ledgerHasProjectedCustody = true): UnauthenticatedReadCustody => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        {
          exchangeId: 'read',
          seq: 1,
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: '/api/workspace',
          status: 200,
          responseHeaders: JSON_HDR,
          responseBody: '{}',
          ...planesOf(r),
        },
      ],
    })
    const fact = graph.exchangesById.get('read')
    assert.ok(fact)
    return unauthenticatedReadCustody(fact, ledgerHasProjectedCustody)
  }
  test('a guest jar is guest-bound, never credential-free', () => {
    assert.equal(custody(SCRUBBED), 'guest_bound')
    assert.equal(custody(UNREDACTED), 'guest_bound')
    assert.equal(custody(CREDENTIAL_FREE), 'credential_free')
  })
  test('absent custody is credential-free only when the whole ledger has none', () => {
    assert.equal(custody({ projected: false }, false), 'credential_free')
    assert.equal(custody({ projected: false }, true), 'credentialed')
    const recorded: Planes = { projected: false, headers: { cookie: 'visit=v-1' } }
    assert.equal(custody(recorded, false), 'credentialed')
  })
  test('every signed-in or ambiguous plane is credentialed', () => {
    for (const [name, reader] of Object.entries(SIGNED_IN_OR_AMBIGUOUS))
      assert.equal(custody(reader), 'credentialed', name)
  })
})
