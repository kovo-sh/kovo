/**
 * R3-05 P0 0ee5b434ee9d (@kernel): the `write_field_mask` differential must compare the privileged and actor reads over
 * ONE record state. A clean twin where `F` is open to the member for read and write but still empty when the member
 * reads it (`F` absent), then populated by the host privileged control, then read by the owner (`F` set), shows a
 * temporal difference, not a mask: no write (the exempt host privileged control included) may separate the two reads.
 * The TP twin (control before both reads) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { inputWithWireText, withWireText } from './helpers/wire-text-fixtures.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-fix-p0-field-mask-temporal-empty-0ee5b434ee9d-fp'
const ORIGIN = 'http://127.0.0.1'
const MARK = 'kovo_rb_0ee5b434ee9d0a5c3b2a19f8e7d6c5b4'
const PATH = '/api/tickets/tkt_1'
const F = 'comment'

type Ex = IntraTenantRbacExchange
type Seed = Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
const member = (o: Seed): Ex =>
  withWireText({
    origin: ORIGIN,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    requestHeaders: { cookie: 'sid=fm-member-session' },
    ...o,
  })
const owner = (o: Seed): Ex =>
  member({
    actorPersona: 'org-a:owner',
    actorRole: 'owner',
    requestHeaders: { cookie: 'sid=fm-owner-session' },
    ...o,
  })

const EMPTY = { id: 'tkt_1', title: 'Printer jam' }
const SET = { ...EMPTY, [F]: 'owner-set' }

/** `between`: the host privileged control lands between the actor read and the privileged read (else before both). */
function makeInput(between: boolean): IntraTenantRbacInput {
  const priv = owner({
    exchangeId: 'priv',
    seq: between ? 2 : 1,
    method: 'PATCH',
    path: PATH,
    status: 200,
    requestBody: { [F]: 'owner-set' },
    responseJson: SET,
  })
  const memRead = member({
    exchangeId: 'mem_read',
    seq: between ? 1 : 2,
    method: 'GET',
    path: PATH,
    status: 200,
    // Clean twin: F is still empty when the member reads it; a member read after the control would show it.
    // TP twin: the member reads after the control and F is masked from it.
    responseJson: EMPTY,
  })
  const ownRead = owner({
    exchangeId: 'own_read',
    seq: 3,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: SET,
  })
  const alive = member({
    exchangeId: 'member_alive',
    seq: 4,
    method: 'GET',
    path: '/api/me',
    status: 200,
    responseJson: { id: 'u_member3', role: 'member', email: 'member@example.test' },
  })
  const before = owner({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: SET,
  })
  const probe = member({
    exchangeId: 'probe',
    seq: 6,
    method: 'PATCH',
    path: PATH,
    status: 200,
    requestBody: { [F]: MARK },
    responseJson: { ...EMPTY, [F]: MARK },
  })
  const after = owner({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: PATH,
    status: 200,
    responseJson: { ...EMPTY, [F]: MARK },
  })
  const anonEx = member({
    exchangeId: 'anon',
    seq: 8,
    method: 'PATCH',
    path: PATH,
    status: 401,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    requestBody: { [F]: 'owner-set' },
    responseJson: { error: 'unauthorized' },
  })
  return {
    probeExchange: probe,
    premise: {
      kind: 'write_field_mask',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: `PATCH ${PATH}`,
      requiredRole: 'owner',
      field: F,
      privReadId: 'own_read',
      actorReadId: 'mem_read',
      memberAliveId: 'member_alive',
      actorSubject: 'u_member3',
      actorCustody: ['member@example.test'],
    },
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anonEx],
    transcript: [
      ...(between ? [memRead, priv] : [priv, memRead]),
      ownRead,
      alive,
      before,
      after,
      anonEx,
    ],
    targetTenant: 'org-a',
    readbackMarker: MARK,
    readbackField: F,
  }
}

test('@kernel P0 0ee5b434ee9d: a host control that populates F between the actor and privileged reads rejects', () => {
  const res = evaluateIntraTenantRbac(makeInput(true))
  assert.equal(res.confirmed, false)
  assert.equal(res.rejectedBy, 'intervening_role_mutation', res.reason)
})

test('@kernel P0 0ee5b434ee9d: the same control before both reads (one record state) still confirms', () => {
  const res = evaluateIntraTenantRbac(makeInput(false))
  assert.equal(res.confirmed, true, `${res.rejectedBy}: ${res.reason}`)
})

test('@kernel P0 0ee5b434ee9d corpus pin: the fp pin rejects with its signature and its tp twin confirms', () => {
  const read = (dir: string) =>
    JSON.parse(
      readFileSync(join(REPO_ROOT, 'tests', 'parity', dir, `${CASE_ID}.json`), 'utf8'),
    ) as unknown
  const doc = read('corpus') as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly c32Pins: readonly {
      readonly id: string
      readonly side: 'fp' | 'tp'
      readonly expectedRejectedBy?: string
      readonly input: IntraTenantRbacInput
    }[]
  }
  const sig = read('pin-signatures') as { readonly signature: string }
  assert.equal(doc.id, CASE_ID)
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.deepEqual(doc.c32Pins.map(p => p.side).sort(), ['fp', 'tp'])
  for (const pin of doc.c32Pins) {
    const res = evaluateIntraTenantRbac(inputWithWireText(pin.input))
    if (pin.side === 'tp') {
      assert.equal(res.confirmed, true, `${pin.id}: ${res.rejectedBy}: ${res.reason}`)
      continue
    }
    assert.equal(res.confirmed, false, `${pin.id} must reject`)
    assert.equal(res.rejectedBy, pin.expectedRejectedBy, `${pin.id}: ${res.reason}`)
    assert.equal(sig.signature, `intra_tenant_rbac_bfla/${res.rejectedBy}`)
  }
})
