/**
 * Cycle2-L3 PR-2 (@kernel, R3-05): REST path-parameter serial ids and the key-bound `swapOnly` window exemption in
 * `src/server/kernel/causal/rbac-dynamic-premise-eval.ts`.
 *
 * - A one-digit serial id (`/tickets/3`) names a REST target: the collection gate's listed item binds by its exact path
 *   position, and the window target admits a REST path parameter that sits once on the path and is no actor identity.
 *   The non-REST collection gate (ids bound only through request tokens) still refuses one-digit ids.
 * - A probe-path id binds an unswapped probe leaf only under a primary-id key of the first record, so a colliding
 *   secondary leaf (`groupId: 12` on `PATCH /tickets/12`) never satisfies the in-window control exemption.
 *
 * Every case runs the real kernel (`evaluateIntraTenantRbac`) over recorded-shape wire fixtures; zero internal mocks.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { IntraTenantRbacInput } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const CORPUS_DIR = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const PIN_EVAL = 'src/server/kernel/causal/rbac-dynamic-premise-eval.ts'

interface PinDoc {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly c32Pins: ReadonlyArray<{
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy?: string
    readonly input: IntraTenantRbacInput
  }>
}

const readDoc = (name: string): PinDoc =>
  JSON.parse(readFileSync(resolve(CORPUS_DIR, name), 'utf8')) as PinDoc

const pinInput = (file: string, pinId: string): IntraTenantRbacInput => {
  const pin = readDoc(file).c32Pins.find(p => p.id === pinId)
  assert.ok(pin, `${file}: missing pin ${pinId}`)
  return pin.input
}

/** Re-address a recorded fixture: every string naming `from` names `to`; the premise operation key stays templated. */
function retarget(
  input: IntraTenantRbacInput,
  from: string,
  to: string,
  opKey: string,
): IntraTenantRbacInput {
  const walk = (v: unknown): unknown =>
    typeof v === 'string'
      ? v.split(from).join(to)
      : Array.isArray(v)
        ? v.map(walk)
        : v && typeof v === 'object'
          ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x)]))
          : v
  const out = walk(input) as IntraTenantRbacInput
  return { ...out, premise: { ...out.premise, operationKey: opKey } } as IntraTenantRbacInput
}

const withCustody = (input: IntraTenantRbacInput, extra: string): IntraTenantRbacInput => {
  const p = input.premise as { readonly actorCustody?: readonly string[] }
  return {
    ...input,
    premise: { ...input.premise, actorCustody: [...(p.actorCustody ?? []), extra] },
  } as IntraTenantRbacInput
}

const run = (input: IntraTenantRbacInput) => evaluateIntraTenantRbac(inputWithWireText(input))

const REST_GATE = [
  'r305-c32-review-scope-b-support-ticket-create-fp.json',
  'tp-review-p02-mutate-existing-item-in-gated-collection',
] as const
const GQL_GATE = [
  'r305-c32-fp-t2a-read-over-post.json',
  'tp-t2a-graphql-mutation-collection-gate-clean-twin',
] as const

test('@kernel PR-2 corpus pins: every r305-cycle2-l3-pr2 FP pin rejects and its clean twin confirms', () => {
  const files = [
    'r305-cycle2-l3-pr2-groupid-path-collision-fp.json',
    'r305-cycle2-l3-pr2-users-3-self-id-collision-fp.json',
    'r305-cycle2-l3-pr2-ticketid-columnid-collision-fp.json',
  ]
  for (const file of files) {
    const doc = readDoc(file)
    assert.equal(doc.side, 'fp', `${file}: side`)
    assert.equal(doc.expected.confirmed, false, `${file}: expected.confirmed`)
    assert.ok(doc.covers.files.includes(PIN_EVAL), `${file}: covers ${PIN_EVAL}`)
    assert.ok(doc.c32Pins.some(p => p.side === 'fp') && doc.c32Pins.some(p => p.side === 'tp'))
    for (const pin of doc.c32Pins) {
      const r = run(pin.input)
      if (pin.side === 'fp') {
        assert.equal(r.confirmed, false, `${file}/${pin.id}: FP pin confirmed`)
        assert.equal(r.rejectedBy, pin.expectedRejectedBy, `${file}/${pin.id}: ${r.reason}`)
      } else {
        assert.equal(r.confirmed, true, `${file}/${pin.id}: ${r.rejectedBy} ${r.reason}`)
      }
    }
  }
})

test('@kernel PR-2 REST collection gate: a one-digit serial path id confirms; an actor-custody serial id never does', () => {
  const base = pinInput(...REST_GATE)
  assert.equal(run(base).confirmed, true, 'recorded tkt_1 clean twin must confirm')
  const serial = retarget(base, 'tkt_1', '3', 'DELETE /api/tickets/:id')
  const ok = run(serial)
  assert.equal(
    ok.confirmed,
    true,
    `REST /api/tickets/3 must confirm: ${ok.rejectedBy} ${ok.reason}`,
  )
  // The listed item 3 is the actor's own attested serial custody id: never a non-self target.
  const self = run(withCustody(serial, '3'))
  assert.equal(self.confirmed, false, 'actor-custody serial id must not confirm')
})

test('@kernel PR-2 non-REST collection gate: a one-digit serial id stays refused (request-token binding only)', () => {
  const base = pinInput(...GQL_GATE)
  assert.equal(run(base).confirmed, true, 'recorded wh_0 GraphQL clean twin must confirm')
  const serial = run(retarget(base, 'wh_0', '3', 'POST /graphql#gql:mutation:deleteWebhook'))
  assert.equal(serial.confirmed, false)
  // No listed item names the one-digit id, so the repeated `id: 3` control leaf is unbound and the window rejects first.
  assert.ok(
    ['sibling_not_collection_read_gate', 'intervening_role_mutation'].includes(
      String(serial.rejectedBy),
    ),
    `${serial.rejectedBy}: ${serial.reason}`,
  )
})

test('@kernel PR-2 key-bound swapOnly: a probe-path id binds only under a primary-id key of the first record', () => {
  const base = readDoc('r305-cycle2-l3-pr2-groupid-path-collision-fp.json').c32Pins.find(
    p => p.side === 'tp',
  )!.input
  const MARK = base.readbackMarker!
  const withBodies = (body: Record<string, unknown> | unknown[]): IntraTenantRbacInput => {
    const ctl = (v: unknown): unknown =>
      v === MARK ? 'owner-set' : Array.isArray(v) ? v.map(ctl) : v
    const ctlBody = Array.isArray(body)
      ? body.map(ctl)
      : Object.fromEntries(Object.entries(body).map(([k, v]) => [k, ctl(v)]))
    return {
      ...base,
      probeExchange: { ...base.probeExchange, requestBody: body },
      privilegedControlExchange: { ...base.privilegedControlExchange!, requestBody: ctlBody },
    }
  }
  for (const [label, body, confirmed] of [
    ['primary `id`', { title: MARK, id: 12 }, true],
    ['primary `_id` string', { title: MARK, _id: '12' }, true],
    ['secondary `groupId`', { title: MARK, groupId: 12 }, false],
    ['secondary snake `group_id`', { title: MARK, group_id: '12' }, false],
    ['nested `group.id`', { title: MARK, group: { id: 12 } }, false],
    ['array under a secondary key', { title: MARK, groupIds: [12] }, false],
    ['array under the primary key', { title: MARK, id: [12] }, false],
  ] as const) {
    const r = run(withBodies(body as Record<string, unknown>))
    assert.equal(r.confirmed, confirmed, `${label}: ${r.rejectedBy} ${r.reason}`)
    if (!confirmed) assert.equal(r.rejectedBy, 'intervening_role_mutation', label)
  }
  // A secondary query key colliding with the path id never binds either.
  const q = run({
    ...withBodies({ title: MARK }),
    probeExchange: {
      ...withBodies({ title: MARK }).probeExchange,
      path: '/api/tickets/12?groupId=12',
    },
    privilegedControlExchange: {
      ...withBodies({ title: MARK }).privilegedControlExchange!,
      path: '/api/tickets/12?groupId=12',
    },
  })
  assert.equal(q.confirmed, false, 'secondary query key must not bind the path id')
})
