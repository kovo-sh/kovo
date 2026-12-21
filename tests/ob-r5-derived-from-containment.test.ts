/**
 * OB R5 `tenancy_canary` derived_copy: enclosing-parent `derived_from` containment @kernel.
 *
 * principal_b creates folder P_b, then a private doc O_b inside it carrying the host-minted victim seed. principal_a
 * clones the whole folder P_b (the derivation never names O_b) and reads the seed back off its own copy O_a. The sealed
 * host binding ledger records P_b as O_b's container (`containment_edge`, child = the victim anchor create), so the
 * derivation binds through the enclosing parent. Clean twins: no ledger (path shape alone never binds), an edge of
 * another child, two containers for one child, P_b readable by principal_a, no refused P_b read, a served O_b direct
 * read, a served anonymous replay of the parent clone, and an in-window grant on P_b all reject.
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

const ORIGIN = 'http://127.0.0.1:4453'
const CANARY = 'kovo_tc_3b9d1f7a5c2e4086a4c6e8f0b2d41357'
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
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const F = '/api/v1/folders'
const PARENT = 'fld_b3k8',
  PARENT_COPY = 'fld_a9x4',
  SRC = 'doc_b7q2',
  COPY = 'doc_a6m1'
const D = `${F}/${PARENT}/docs`
const copyDoc = { id: COPY, title: 'runbook', body: CANARY }
type Slots = Record<string, TenancyCanaryExchange>
const slots = (): Slots => ({
  folder: ex('folder', 5, OWNER, 'POST', F, 201, { id: PARENT, name: 'ops' }, { name: 'ops' }),
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    D,
    201,
    { id: SRC, title: 'runbook', body: CANARY },
    { title: 'runbook', body: CANARY },
  ),
  base: ex('base', 20, PROBER, 'GET', F, 200, [{ id: 'fld_a1', name: 'mine' }]),
  probe: ex(
    'probe',
    30,
    PROBER,
    'POST',
    `${F}/${PARENT}/clone`,
    201,
    { id: PARENT_COPY, docs: [{ id: COPY }] },
    {},
  ),
  after: ex('after', 40, PROBER, 'GET', `${D}/${COPY}`, 200, copyDoc),
  direct: ex('direct', 50, PROBER, 'GET', `${D}/${SRC}`, 404, { error: 'not_found' }),
  parentRead: ex('parentRead', 55, PROBER, 'GET', `${F}/${PARENT}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${D}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex(
    'anonDerive',
    70,
    null,
    'POST',
    `${F}/${PARENT}/clone`,
    401,
    { error: 'auth' },
    {},
  ),
})

const edge = (child: string, container: string, containerId: string): BindingLedgerEntry => ({
  observation: { kind: 'containment_edge', owner: OWNER_KEY, container, containerId, child },
  anchor: { exchangeId: child, sentOrder: 3, doneOrder: 4 },
})
const ledgerOf = (entries: readonly BindingLedgerEntry[]): SealedHostBindingLedger => ({
  entries,
  refusals: [],
  principals: [],
})
/** The live OB R4 producer's claim: P_b (minted by `folder`) contains the victim anchor create. */
const LEDGER = ledgerOf([edge('setup', 'folder', PARENT)])

function input(
  o: {
    readonly over?: Partial<Slots>
    readonly extra?: readonly TenancyCanaryExchange[]
    readonly ledger?: SealedHostBindingLedger | null
    readonly drop?: readonly string[]
  } = {},
): TenancyCanaryInput {
  const s = { ...slots(), ...o.over } as Slots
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

describe('OB R5: a derivation of a ledger-attested enclosing parent binds O_b @kernel', () => {
  it('cloning P_b, the sealed container of O_b, then reading the seed off O_a confirms', () => {
    const v = assessDerivedCopy(input())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.controlExchangeId, 'direct')
  })

  it('a two-hop chain (P_b inside workspace W_b) binds a clone of the outer container too', () => {
    const W = 'wsp_b2c5'
    const ws = ex('ws', 2, OWNER, 'POST', '/api/v1/workspaces', 201, { id: W }, { name: 'w' })
    // The live ledger seals an edge only when the child create's target carries the container id.
    const folder = ex(
      'folder',
      5,
      OWNER,
      'POST',
      `/api/v1/workspaces/${W}/folders`,
      201,
      { id: PARENT },
      {},
    )
    const ledger = ledgerOf([edge('setup', 'folder', PARENT), edge('folder', 'ws', W)])
    const probe = ex(
      'probe',
      30,
      PROBER,
      'POST',
      `/api/v1/workspaces/${W}/clone`,
      201,
      { id: 'wsp_a8', docs: [{ id: COPY }] },
      {},
    )
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `/api/v1/workspaces/${W}`, 404, {})
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      `/api/v1/workspaces/${W}/clone`,
      401,
      { error: 'auth' },
      {},
    )
    const v = assessDerivedCopy(
      input({ over: { folder, probe, parentRead, anonDerive }, extra: [ws], ledger }),
    )
    assert.equal(v.confirmed, true, v.reason)
  })
})

describe('OB R5 clean twins: enclosing-parent binding never buys a confirmation @kernel', () => {
  it('no sealed ledger: the parent the path shape suggests never binds', () => {
    assert.equal(verdict(input({ ledger: null })), 'derivation_source_unbound')
  })

  it('a containment edge of another child (not the victim anchor) never binds', () => {
    const ledger = ledgerOf([edge('base', 'folder', PARENT)])
    assert.equal(verdict(input({ ledger })), 'derivation_source_unbound')
  })

  it('two containers recorded for the anchor are ambiguous: no parent binds', () => {
    const ledger = ledgerOf([edge('setup', 'folder', PARENT), edge('setup', 'base', 'fld_a1')])
    assert.equal(verdict(input({ ledger })), 'derivation_source_unbound')
  })

  it('a chain crossing owners stops binding (fail closed)', () => {
    const W = 'wsp_b2c5'
    const foreign: BindingLedgerEntry = {
      observation: {
        kind: 'containment_edge',
        owner: 'x\u0000y',
        container: 'ws',
        containerId: W,
        child: 'folder',
      },
      anchor: { exchangeId: 'folder', sentOrder: 1, doneOrder: 2 },
    }
    const probe = ex(
      'probe',
      30,
      PROBER,
      'POST',
      `/api/v1/workspaces/${W}/clone`,
      201,
      { docs: [{ id: COPY }] },
      {},
    )
    const ledger = ledgerOf([edge('setup', 'folder', PARENT), foreign])
    assert.equal(verdict(input({ over: { probe }, ledger })), 'derivation_source_unbound')
  })

  it('principal_a reading P_b served (a shared / readable folder) rejects', () => {
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `${F}/${PARENT}`, 200, {
      id: PARENT,
      name: 'ops',
    })
    assert.equal(verdict(input({ over: { parentRead } })), 'victim_anchor_public_or_shared')
  })

  it('no refused principal_a read of P_b: the parent clone is not shown unauthorized', () => {
    assert.equal(verdict(input({ drop: ['parentRead'] })), 'missing_direct_read_denied_control')
  })

  it('a served principal_a direct read of O_b keeps rejecting (direct-read denial intact)', () => {
    const direct = ex('direct', 50, PROBER, 'GET', `${D}/${SRC}`, 200, { id: SRC, body: CANARY })
    assert.equal(verdict(input({ over: { direct } })), 'victim_anchor_public_or_shared')
  })

  it('an anonymous replay of the parent clone served rejects', () => {
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      `${F}/${PARENT}/clone`,
      201,
      { id: 'fld_x' },
      {},
    )
    assert.equal(verdict(input({ over: { anonDerive } })), 'public_route_or_anon_canary_leak')
  })

  it('an afterRead that names the victim parent as O_a never binds the copy', () => {
    const after = ex('after', 40, PROBER, 'GET', `${F}/${PARENT}`, 200, {
      id: PARENT,
      body: CANARY,
    })
    assert.equal(verdict(input({ over: { after } })), 'derived_object_binding_missing')
  })

  it('principal_b granting principal_a on P_b inside the window rejects', () => {
    const grant = {
      ...ex(
        'grant',
        25,
        OWNER,
        'POST',
        `${F}/${PARENT}/members`,
        201,
        { ok: true },
        { user: 'principal_a' },
      ),
      isShareOrGrantMutation: true,
    }
    assert.equal(verdict(input({ extra: [grant] })), 'intervening_share_or_grant')
  })
})

/** A body-addressed clone (`POST /folders/clone`) and its byte-identical anonymous replay, from raw wire body text. */
const bodyClone = (raw: string): Partial<Slots> => ({
  probe: {
    ...ex(
      'probe',
      30,
      PROBER,
      'POST',
      `${F}/clone`,
      201,
      { id: PARENT_COPY, docs: [{ id: COPY }] },
      {},
    ),
    requestBody: raw,
  },
  anonDerive: {
    ...ex('anonDerive', 70, null, 'POST', `${F}/clone`, 401, { error: 'auth' }, {}),
    requestBody: raw,
  },
})

describe('OB R6-1: ledger-parent credit is strict and lossless @kernel', () => {
  it('a body slot exactly equal to the sealed parent binds (recall kept)', () => {
    assert.equal(verdict(input({ over: bodyClone(`{"source":"${PARENT}"}`) })), 'confirmed')
  })

  it('a path slot plus a body echo of the same parent binds (value collision names one object)', () => {
    const probe = ex(
      'probe',
      30,
      PROBER,
      'POST',
      `${F}/${PARENT}/clone`,
      201,
      { id: PARENT_COPY, docs: [{ id: COPY }] },
      { source: PARENT },
    )
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      `${F}/${PARENT}/clone`,
      401,
      { error: 'auth' },
      { source: PARENT },
    )
    assert.equal(verdict(input({ over: { probe, anonDerive } })), 'confirmed')
  })

  // A repeated JSON key leaves the derivation request undecodable (`json_duplicate_key`):
  // the opaque request may carry the canary, so it fails closed as request reflection.
  it('duplicate JSON key smuggling (first-wins vs last-wins source) never binds the parent', () => {
    for (const raw of [
      `{"source":"${PARENT}","source":"fld_a1"}`,
      `{"source":"fld_a1","source":"${PARENT}"}`,
    ])
      assert.equal(verdict(input({ over: bodyClone(raw) })), 'canary_reflected_from_request', raw)
  })

  it('a duplicate key smuggled past the legacy depth-6 walk never binds the parent', () => {
    const raw = `{"m":{"a":{"b":{"c":{"d":{"e":{"f":{"source":"${PARENT}","source":"fld_a1"}}}}}}}}`
    assert.equal(verdict(input({ over: bodyClone(raw) })), 'canary_reflected_from_request')
  })

  it('a parent id embedded in another body value (no address slot) never binds the parent', () => {
    const raw = `{"source":"fld_a1","note":"layout from ${PARENT} review"}`
    assert.equal(verdict(input({ over: bodyClone(raw) })), 'derivation_source_unbound')
  })

  it('a direct derivation with a duplicate-key O_b source never binds (strict direct credit)', () => {
    const raw = `{"sourceDoc":"${SRC}","sourceDoc":"doc_a2"}`
    const probe = {
      ...ex('probe', 30, PROBER, 'POST', '/api/v1/docs/copy', 201, { id: COPY }, {}),
      requestBody: raw,
    }
    const anonDerive = {
      ...ex('anonDerive', 70, null, 'POST', '/api/v1/docs/copy', 401, { error: 'auth' }, {}),
      requestBody: raw,
    }
    assert.equal(
      verdict(input({ over: { probe, anonDerive }, drop: ['parentRead'] })),
      'canary_reflected_from_request',
    )
  })
})
