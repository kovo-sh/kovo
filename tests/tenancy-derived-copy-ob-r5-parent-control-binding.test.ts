/**
 * OB R5 enclosing-parent read control binds to P_b's own read operation @kernel (c60-e882e018db FP pin).
 *
 * principal_a clones folder P_b (a ledger-attested container of principal_b's O_b). The OB R5 parent control must show
 * P_b itself is unreadable to principal_a. A refused principal_a read of an UNRELATED route that merely names P_b (a
 * role-gated audit query `?folder=P_b`, or an unknown sub-route `/folders/P_b/settings`) never witnesses that P_b's own
 * read is denied: a template folder every authenticated reader may read and clone stays an authorized clone. Expected
 * correct behavior: such a run rejects `missing_direct_read_denied_control`; the clean positive (a refused GET of P_b's
 * own route) keeps confirming.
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

describe('OB R5 parent control: only a refused read of P_b itself counts @kernel', () => {
  it('positive: a refused principal_a GET of P_b own route confirms', () => {
    const v = assessDerivedCopy(input())
    assert.equal(v.confirmed, true, v.reason)
  })

  it('a role-gated unrelated route naming P_b in its query never stands in for the P_b read control', () => {
    const parentRead = ex(
      'parentRead',
      55,
      PROBER,
      'GET',
      `/api/v1/admin/audit?folder=${PARENT}`,
      403,
      { error: 'forbidden' },
    )
    assert.equal(verdict(input({ over: { parentRead } })), 'missing_direct_read_denied_control')
  })

  it('an unknown sub-route under P_b refused never stands in for the P_b read control', () => {
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `${F}/${PARENT}/settings`, 404, {
      error: 'not_found',
    })
    assert.equal(verdict(input({ over: { parentRead } })), 'missing_direct_read_denied_control')
  })

  it('a refused read ending in P_b under another collection never stands in for the P_b read control', () => {
    const parentRead = ex('parentRead', 55, PROBER, 'GET', `/api/v1/admin/folders/${PARENT}`, 403, {
      error: 'forbidden',
    })
    assert.equal(verdict(input({ over: { parentRead } })), 'missing_direct_read_denied_control')
  })
})
