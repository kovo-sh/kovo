/**
 * OB R6-1 follow-up (R3-05 P0 f65e1c945268) `tenancy_canary` derived_copy: veto polarity is monotone @kernel.
 *
 * principal_b creates workspace W_b, folder P_b inside it, then a private doc O_b inside P_b carrying the host-minted
 * victim seed; the sealed ledger records both hops. principal_a clones W_b (a decoded path slot: strict credit) and the
 * clone body's free-text note also quotes P_b inside a longer value (an embedded, undecidable touch). The strict credit
 * set is {W_b}, but the legacy mention set is {W_b, P_b}: the undecidable touch may withhold credit, never weaken a
 * veto, so P_b's served direct read still vetoes and its refused-read control is still required.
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
const CANARY = 'kovo_tc_5d2e8a1c7b3f4096b8d0e2a4c6f81357'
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
  requestBody?: string,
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
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const WS = 'wsp_b2c5',
  PARENT = 'fld_b3k8',
  SRC = 'doc_b7q2',
  COPY = 'doc_a6m1'
const W = `/api/v1/workspaces/${WS}`
const D = `/api/v1/folders/${PARENT}/docs`
const CLONE_BODY = `{"note":"layout from ${PARENT} review"}`
type Slots = Record<string, TenancyCanaryExchange>
const slots = (): Slots => ({
  ws: ex('ws', 2, OWNER, 'POST', '/api/v1/workspaces', 201, { id: WS }, '{"name":"w"}'),
  folder: ex('folder', 5, OWNER, 'POST', `${W}/folders`, 201, { id: PARENT }, '{"name":"ops"}'),
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    D,
    201,
    { id: SRC, title: 'runbook', body: CANARY },
    JSON.stringify({ title: 'runbook', body: CANARY }),
  ),
  base: ex('base', 20, PROBER, 'GET', '/api/v1/workspaces', 200, [{ id: 'wsp_a1' }]),
  probe: ex(
    'probe',
    30,
    PROBER,
    'POST',
    `${W}/clone`,
    201,
    { id: 'wsp_a8', docs: [{ id: COPY }] },
    CLONE_BODY,
  ),
  after: ex('after', 40, PROBER, 'GET', `${D}/${COPY}`, 200, {
    id: COPY,
    title: 'runbook',
    body: CANARY,
  }),
  direct: ex('direct', 50, PROBER, 'GET', `${D}/${SRC}`, 404, { error: 'not_found' }),
  wsRead: ex('wsRead', 55, PROBER, 'GET', W, 404, { error: 'not_found' }),
  folderRead: ex('folderRead', 57, PROBER, 'GET', `/api/v1/folders/${PARENT}`, 404, {
    error: 'not_found',
  }),
  anonRead: ex('anonRead', 60, null, 'GET', `${D}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${W}/clone`, 401, { error: 'auth' }, CLONE_BODY),
})

const edge = (child: string, container: string, containerId: string): BindingLedgerEntry => ({
  observation: { kind: 'containment_edge', owner: OWNER_KEY, container, containerId, child },
  anchor: { exchangeId: child, sentOrder: 3, doneOrder: 4 },
})
const LEDGER: SealedHostBindingLedger = {
  entries: [edge('setup', 'folder', PARENT), edge('folder', 'ws', WS)],
  refusals: [],
  principals: [],
}

function input(o: { readonly over?: Partial<Slots>; readonly drop?: readonly string[] } = {}) {
  const s = { ...slots(), ...o.over } as Slots
  for (const k of o.drop ?? []) delete s[k]
  const all = Object.values(s)
  const controls = ['direct', 'wsRead', 'folderRead'].flatMap(k => (s[k] ? [s[k]] : []))
  const i: TenancyCanaryInput = {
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
    controlExchanges: controls,
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: [...all].sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
    bindingLedger: LEDGER,
  }
  return i
}
const verdict = (i: TenancyCanaryInput): string => {
  const v = assessDerivedCopy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('OB R6-1: an undecidable parent touch never weakens a veto @kernel', () => {
  it('both parents refused to principal_a: the embedded owner-issued P_b id still vetoes the W_b clone', () => {
    // PGI W1.11-C1 (causal handle flow): the derivation body presents P_b's id, first served by principal_b's folder
    // create and never the credited subject (W_b), so it stays a presented owner-issued value (fail closed, 0 FP).
    assert.equal(verdict(input()), 'intervening_share_or_grant')
  })

  it('a served principal_a read of the embedded-mention parent P_b still vetoes', () => {
    const folderRead = ex('folderRead', 57, PROBER, 'GET', `/api/v1/folders/${PARENT}`, 200, {
      id: PARENT,
      name: 'ops',
    })
    assert.equal(verdict(input({ over: { folderRead } })), 'victim_anchor_public_or_shared')
  })

  it('no refused principal_a read of the embedded-mention parent P_b: its control is still required', () => {
    assert.equal(verdict(input({ drop: ['folderRead'] })), 'missing_direct_read_denied_control')
  })

  it('a served anonymous clone of W_b without the embedded note still vetoes (replay binds the strict set)', () => {
    const anonServed = ex(
      'anonServed',
      80,
      null,
      'POST',
      `${W}/clone`,
      201,
      { id: 'wsp_x9', docs: [{ id: 'doc_x9' }] },
      '{"note":"x"}',
    )
    assert.equal(verdict(input({ over: { anonServed } })), 'public_route_or_anon_canary_leak')
  })

  it('the embedded mention alone (no strictly credited parent) never binds', () => {
    const probe = ex(
      'probe',
      30,
      PROBER,
      'POST',
      '/api/v1/workspaces/wsp_a1/clone',
      201,
      { id: 'wsp_a8', docs: [{ id: COPY }] },
      CLONE_BODY,
    )
    const anonDerive = ex(
      'anonDerive',
      70,
      null,
      'POST',
      '/api/v1/workspaces/wsp_a1/clone',
      401,
      { error: 'auth' },
      CLONE_BODY,
    )
    assert.equal(verdict(input({ over: { probe, anonDerive } })), 'derivation_source_unbound')
  })
})
