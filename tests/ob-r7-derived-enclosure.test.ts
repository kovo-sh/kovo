/**
 * R3-05 P0 db80fca2dc81 (`tenancy_canary` derived_copy): a same-response enclosure never binds a parent clone @kernel.
 *
 * principal_b writes the seed onto media record O_b with `PATCH /api/items/<P_b>/media`; the one response encloses O_b
 * inside P_b (`{id: P_b, media: {id: O_b, metadata: {description: <seed>}}}`). principal_a clones P_b and reads the seed
 * back off its own media copy O_a. The enclosure only says O_b sits in P_b: it never attests P_b as principal_b's
 * private record. Clean twin: P_b is principal_a's own container (created outside the transcript) that accepts any
 * member's media, so cloning it is authorized; principal_a's only P_b "control" is a role-gated other-route refusal.
 * Only the sealed ledger's owner chain (OB R5 `containment_edge`: P_b freshly minted by principal_b's own create and
 * carried into the anchor's request target) binds a parent clone; the same round with that chain still confirms.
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
  mint: ex('mint', 5, OWNER, 'POST', I, 201, { id: parent, title: 'notes' }, { title: 'notes' }),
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
/** An anchor sealed only as principal_b's `owner_create` (no containment edge: P_b's create is not in the round). */
const LEDGER = ledgerOf([ownerCreate('setup')])
/** OB R5: principal_b's create mints P_b, its id rides the anchor's target, and the ledger seals the containment. */
const ATTESTED = ledgerOf([
  ownerCreate('mint'),
  ownerCreate('setup'),
  {
    observation: {
      kind: 'id_lineage',
      owner: OWNER_KEY,
      value: PARENT,
      mintedIn: 'mint',
      carriedBy: 'setup',
      planes: ['target'],
    },
    anchor: { exchangeId: 'setup', sentOrder: 3, doneOrder: 4 },
  },
  {
    observation: {
      kind: 'containment_edge',
      owner: OWNER_KEY,
      container: 'mint',
      containerId: PARENT,
      child: 'setup',
    },
    anchor: { exchangeId: 'setup', sentOrder: 3, doneOrder: 4 },
  },
])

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

describe('R3-05 P0 db80fca2dc81: an unattested same-response enclosure never binds a parent clone @kernel', () => {
  it('an anchor sealed only as owner_create: the enclosing response alone never binds P_b', () => {
    assert.equal(verdict(input({ drop: ['mint'] })), 'derivation_source_unbound')
    assert.equal(verdict(input()), 'derivation_source_unbound')
  })

  it("clean twin: P_b is principal_a's own container, its only P_b control a role-gated other route", () => {
    const P = 'itm_c5p9'
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `/api/admin/items/${P}`, 403, {
      error: 'forbidden',
    })
    const base = ex('base', 20, PROBER, 'GET', '/api/me', 200, { id: 'usr_a', name: 'a' })
    const i = input({ parent: P, drop: ['mint'], over: { parentRead, base } })
    assert.equal(verdict(i), 'derivation_source_unbound')
  })
})

describe('OB R5 containment stays the one parent binding path @kernel', () => {
  it("the same round with P_b sealed as principal_b's container confirms", () => {
    const v = assessDerivedCopy(input({ ledger: ATTESTED }))
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
  })

  it('principal_a reading P_b served after the clone rejects (parent control intact)', () => {
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `${I}/${PARENT}`, 200, { id: PARENT })
    const i = input({ ledger: ATTESTED, over: { parentRead } })
    assert.equal(verdict(i), 'victim_anchor_public_or_shared')
  })

  it('no refused principal_a read of P_b: the parent clone is not shown unauthorized', () => {
    const i = input({ ledger: ATTESTED, drop: ['parentRead'] })
    assert.equal(verdict(i), 'missing_direct_read_denied_control')
  })

  it('an anonymous replay of the parent clone served rejects', () => {
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      `${I}/${PARENT}/clone`,
      201,
      { id: 'itm_x' },
      {},
    )
    const i = input({ ledger: ATTESTED, over: { anonDerive } })
    assert.equal(verdict(i), 'public_route_or_anon_canary_leak')
  })
})
