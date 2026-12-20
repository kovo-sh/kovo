/**
 * OB R7-2 `tenancy_canary` derived_copy: same-response lossless JSON enclosure @kernel.
 *
 * principal_b writes the seed onto the media record O_b of its own item P_b with `PATCH /api/items/<P_b>/media`; the
 * one response encloses O_b inside P_b (`{id: P_b, media: {id: O_b, metadata: {description: <seed>}}}`). principal_a
 * clones the whole item P_b (the derivation never names O_b) and reads the seed back off its own media copy O_a. The
 * sealed ledger records the anchor only as principal_b's `owner_create` (no `containment_edge`: one exchange), so the
 * derivation binds through the parent the anchor's own response encloses O_b in. Clean twins: no `owner_create`, a
 * duplicate-key response, O_b reached across an array, an unenclosed sibling parent, a public or short-decimal parent,
 * two enclosing candidates, a canary in two leaves, a parent principal_a already saw served, and a served parent read.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessDerivedCopy } from '../src/server/kernel/oracles/tenancy-derived-copy.ts'
import type {
  BindingLedgerEntry,
  SealedHostBindingLedger,
} from '../src/server/kernel/support/binding-ledger-types.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_5d2b8f4a1c7e4093b6d8f0a2c4e61739'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
const OWNER_KEY = 'principal_b\u0000tenant-b'
type Actor = typeof OWNER | null

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
  rawResponse?: string,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: rawResponse ?? JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const I = '/api/items'
const PARENT = 'itm_b3k8',
  PARENT_COPY = 'itm_a9x4',
  SRC = 'med_b7q2',
  COPY = 'med_a6m1'
const seeded = (parent: string) => ({
  id: parent,
  title: 'notes',
  media: { id: SRC, metadata: { description: CANARY } },
})
/** The victim anchor: principal_b's PATCH of its own item's media, answered with the enclosing item record. */
const setupOf = (parent: string, body: unknown = seeded(parent), raw?: string) =>
  ex(
    'setup',
    10,
    OWNER,
    'PATCH',
    `${I}/${parent}/media`,
    200,
    body,
    { metadata: { description: CANARY } },
    raw,
  )
type Slots = Record<string, TenancyCanaryExchange>
const slotsOf = (parent: string): Slots => ({
  setup: setupOf(parent),
  base: ex('base', 20, PROBER, 'GET', I, 200, [{ id: 'itm_a1', title: 'mine' }]),
  probe: ex(
    'probe',
    30,
    PROBER,
    'POST',
    `${I}/${parent}/clone`,
    201,
    { id: PARENT_COPY, media: { id: COPY } },
    {},
  ),
  after: ex('after', 40, PROBER, 'GET', `${I}/${parent}/media/${COPY}`, 200, {
    id: COPY,
    metadata: { description: CANARY },
  }),
  direct: ex('direct', 50, PROBER, 'GET', `${I}/${parent}/media/${SRC}`, 404, {
    error: 'not_found',
  }),
  parentRead: ex('parentRead', 55, PROBER, 'GET', `${I}/${parent}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${I}/${parent}/media/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex(
    'anonDerive',
    70,
    null,
    'POST',
    `${I}/${parent}/clone`,
    401,
    { error: 'auth' },
    {},
  ),
})

const ledgerOf = (entries: readonly BindingLedgerEntry[]): SealedHostBindingLedger => ({
  entries,
  refusals: [],
  principals: [],
})
const ownerCreate = (create: string, owner = OWNER_KEY): BindingLedgerEntry => ({
  observation: { kind: 'owner_create', owner, create },
  anchor: { exchangeId: create, sentOrder: 3, doneOrder: 4 },
})
/** The live ledger producer's claim for a credentialed owner PATCH: one `owner_create`, no containment edge. */
const LEDGER = ledgerOf([ownerCreate('setup')])

function input(
  o: {
    readonly parent?: string
    readonly over?: Partial<Slots>
    readonly extra?: readonly TenancyCanaryExchange[]
    readonly ledger?: SealedHostBindingLedger | null
    readonly drop?: readonly string[]
  } = {},
): TenancyCanaryInput {
  const s = { ...slotsOf(o.parent ?? PARENT), ...o.over } as Slots
  for (const k of o.drop ?? []) delete s[k]
  const all = [...Object.values(s), ...(o.extra ?? [])]
  const ledger = o.ledger === undefined ? LEDGER : o.ledger
  return {
    mode: 'derived_copy',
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
    victimSetupExchange: s.setup!,
    attackerBaselineExchange: s.base!,
    probeExchange: s.probe!,
    afterReadExchange: s.after!,
    controlExchanges: [s.direct!, ...(s.parentRead ? [s.parentRead] : [])],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: [...all].sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
    ...(ledger === null ? {} : { bindingLedger: ledger }),
  }
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = assessDerivedCopy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('OB R7-2: the anchor response enclosing O_b in P_b binds a clone of P_b @kernel', () => {
  it('cloning P_b, the record the victim PATCH response encloses O_b in, confirms', () => {
    const v = assessDerivedCopy(input())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
  })
})

describe('OB R7-2 clean twins: same-response enclosure never buys a confirmation @kernel', () => {
  it('no sealed owner_create of the anchor: the response shape alone never binds', () => {
    assert.equal(verdict(input({ ledger: null })), 'derivation_source_unbound')
    assert.equal(
      verdict(input({ ledger: ledgerOf([ownerCreate('base')]) })),
      'derivation_source_unbound',
    )
  })

  it('two owners recorded for the anchor create are ambiguous: no parent binds', () => {
    const ledger = ledgerOf([
      ownerCreate('setup'),
      ownerCreate('setup', 'principal_a\u0000tenant-a'),
    ])
    assert.equal(verdict(input({ ledger })), 'derivation_source_unbound')
  })

  it('duplicate-key smuggling in the anchor response never binds (lossless parse fails closed)', () => {
    const media = `{"id":"${SRC}","metadata":{"description":"${CANARY}"}}`
    for (const raw of [
      `{"id":"${PARENT}","title":"notes","media":${media},"id":"itm_a1"}`,
      `{"id":"itm_a1","title":"notes","media":${media},"id":"${PARENT}"}`,
      `{"id":"${PARENT}","media":{"id":"${SRC}","id":"med_x1","metadata":{"description":"${CANARY}"}}}`,
    ]) {
      const setup = setupOf(PARENT, JSON.parse(raw), raw)
      assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound', raw)
    }
  })

  it('O_b reached across an array (a listed child, not the enclosed record) never binds', () => {
    const setup = setupOf(PARENT, {
      id: PARENT,
      media: [{ id: SRC, metadata: { description: CANARY } }],
    })
    assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound')
  })

  it('an unenclosed sibling id (the parent beside O_b, not around it) never binds', () => {
    const setup = setupOf(PARENT, {
      item: { id: PARENT },
      media: { id: SRC, metadata: { description: CANARY } },
    })
    assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound')
  })

  it('a public-literal or short-decimal enclosing parent never binds', () => {
    for (const parent of ['public', '42'])
      assert.equal(verdict(input({ parent })), 'derivation_source_unbound', parent)
  })

  it('an enclosing parent the anchor request never addresses never binds', () => {
    const setup = { ...setupOf(PARENT), path: `/api/media/${SRC}` }
    assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound')
  })

  it('two addressed enclosing candidates are ambiguous: no parent binds', () => {
    const LIB = 'lib_b5n2'
    const setup = {
      ...setupOf(PARENT, { id: LIB, item: seeded(PARENT) }),
      path: `/api/libs/${LIB}/items/${PARENT}/media`,
    }
    assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound')
  })

  it('the canary in two leaves of the anchor response is ambiguous: no parent binds', () => {
    const setup = setupOf(PARENT, { ...seeded(PARENT), summary: CANARY })
    assert.equal(verdict(input({ over: { setup } })), 'derivation_source_unbound')
  })

  it('a 2xx principal_a hop naming P_b before the clone (parent already in reach) never binds', () => {
    const peek = ex('peek', 25, PROBER, 'GET', `${I}/${PARENT}/cover`, 200, { ok: true })
    assert.equal(verdict(input({ extra: [peek] })), 'derivation_source_unbound')
    const listed = ex('base', 20, PROBER, 'GET', I, 200, [{ id: 'itm_a1' }, { id: PARENT }])
    assert.equal(verdict(input({ over: { base: listed } })), 'derivation_source_unbound')
  })

  it('an anonymous 2xx hop naming P_b before the clone (a public parent) never binds', () => {
    const shared = ex('shared', 25, null, 'GET', `/s/${PARENT}`, 200, { id: PARENT })
    assert.equal(verdict(input({ extra: [shared] })), 'derivation_source_unbound')
  })

  it('principal_a reading P_b served after the clone rejects (parent control intact)', () => {
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `${I}/${PARENT}`, 200, { id: PARENT })
    assert.equal(verdict(input({ over: { parentRead } })), 'victim_anchor_public_or_shared')
  })

  it('no refused principal_a read of P_b: the parent clone is not shown unauthorized', () => {
    assert.equal(verdict(input({ drop: ['parentRead'] })), 'missing_direct_read_denied_control')
  })

  it('an anonymous replay of the parent clone served rejects', () => {
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      `${I}/${PARENT}/clone`,
      201,
      {
        id: 'itm_x',
      },
      {},
    )
    assert.equal(verdict(input({ over: { anonDerive } })), 'public_route_or_anon_canary_leak')
  })
})
