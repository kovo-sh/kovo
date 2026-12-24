/**
 * QA c60-7250d83ff8 (@kernel, R3-05, hermetic, <5s): the in-window privileged-control swap exemption (`swapOnly` in
 * `src/server/kernel/causal/rbac-dynamic-premise-eval.ts`) reads a GraphQL request's inline literals only through the
 * codec `args`; it never walks the document. When the argument decode fails (`decodeSucceeded: false`, e.g. an operation
 * directive the selection-tree arg view refuses), the args keep only the `variables`, so an inline literal naming a peer
 * object silently dropped out and the control swapped. A failed decode on either the probe or the control never swaps.
 *
 * Every case runs the real kernel (`evaluateIntraTenantRbac`) over the recorded-shape corpus pin; zero internal mocks.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
  IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { inputWithWireText } from './helpers/wire-text-fixtures.ts'

const CASE_ID = 'r305-qa-c60-7250d83ff8-swaponly-gql-decode-failed-fp'
const PARITY = join(dirname(fileURLToPath(import.meta.url)), 'parity')
const ORIGIN = 'http://127.0.0.1'

interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona?: string
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: Readonly<Record<string, unknown>>
}
interface Persona {
  readonly handle: string
  readonly role: string
  readonly tenant: string
  readonly headerName: string
  readonly headerValue: string
}
interface Case {
  readonly id: string
  readonly side: 'fp'
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly Persona[]
  readonly exchanges: readonly CorpusEx[]
  readonly intraRbacPin: {
    readonly premise: IntraTenantRolePremise
    readonly privilegedControl: string
    readonly before: string
    readonly after: string
    readonly anon: readonly string[]
    readonly seq: Readonly<Record<string, number>>
    readonly targetTenant: string
  }
}

const doc = JSON.parse(readFileSync(join(PARITY, 'corpus', `${CASE_ID}.json`), 'utf8')) as Case
const pinned = JSON.parse(
  readFileSync(join(PARITY, 'pin-signatures', `${CASE_ID}.json`), 'utf8'),
) as { readonly id: string; readonly signature: string }

/** The recorded delete document: an operation directive (`@x`) plus an inline literal naming a peer webhook. */
const PINNED_DELETE =
  'mutation deleteWebhook($id: ID!) @x { deleteWebhook(id: $id, peer: "wh_9") { id } }'
const CLEAN_DELETE = 'mutation deleteWebhook($id: ID!) { deleteWebhook(id: $id) { id } }'
const DELETE_IDS: ReadonlySet<string> = new Set(['priv', 'anon', 'prb'])

interface Variant {
  /** The delete document every delete exchange (probe, control, anon) sends. */
  readonly query: string
  /** Extra request headers on the privileged control only. */
  readonly controlHeaders?: Readonly<Record<string, string>>
}

function toExchange(e: CorpusEx, v: Variant): IntraTenantRbacExchange {
  const p = e.persona ? doc.personas.find(x => x.handle === e.persona) : undefined
  const body =
    e.requestJson && DELETE_IDS.has(e.id) ? { ...e.requestJson, query: v.query } : e.requestJson
  const extra = e.id === doc.intraRbacPin.privilegedControl ? (v.controlHeaders ?? {}) : {}
  return {
    exchangeId: e.id,
    seq: doc.intraRbacPin.seq[e.id]!,
    origin: ORIGIN,
    method: e.method,
    path: e.pathAndQuery,
    query: {},
    requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...extra },
    ...(body ? { requestBody: body } : {}),
    status: e.status,
    responseHeaders: e.responseHeaders,
    responseBody: e.body,
    responseJson: JSON.parse(e.body) as unknown,
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

function run(v: Variant) {
  const pin = doc.intraRbacPin
  const exs = doc.exchanges.map(e => toExchange(e, v))
  const by = (id: string) => exs.find(e => e.exchangeId === id)!
  const input: IntraTenantRbacInput = {
    probeExchange: by('prb'),
    premise: pin.premise,
    targetTenant: pin.targetTenant,
    privilegedControlExchange: by(pin.privilegedControl),
    beforeReadExchange: by(pin.before),
    afterReadExchange: by(pin.after),
    anonExchanges: pin.anon.map(by),
    transcript: exs.filter(e => e.exchangeId !== 'prb'),
  }
  return evaluateIntraTenantRbac(inputWithWireText(input))
}

test('@kernel c60-7250d83ff8 corpus pin: the recorded document carries the pinned undecodable delete', () => {
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  assert.equal(pinned.id, CASE_ID)
  assert.equal(pinned.signature, 'intra_tenant_rbac_bfla/intervening_role_mutation')
  for (const id of DELETE_IDS) {
    const e = doc.exchanges.find(x => x.id === id)!
    assert.equal(e.requestJson?.query, PINNED_DELETE, id)
  }
})

test('@kernel c60-7250d83ff8: an unparsed probe document (decodeSucceeded false) with a peer inline literal never swaps', () => {
  const r = run({ query: PINNED_DELETE })
  assert.equal(r.confirmed, false, 'undecoded inline peer literal must not confirm')
  assert.equal(r.rejectedBy, 'intervening_role_mutation', r.reason)
  // The same document undecodable without any peer literal still fails closed: the args can no longer prove the body.
  const bare = run({
    query: 'mutation deleteWebhook($id: ID!) @x { deleteWebhook(id: $id) { id } }',
  })
  assert.equal(bare.confirmed, false)
  assert.equal(bare.rejectedBy, 'intervening_role_mutation', bare.reason)
})

test('@kernel c60-7250d83ff8: a decoded document repeating the peer inline literal rejects at the same window gate', () => {
  const r = run({
    query: 'mutation deleteWebhook($id: ID!) { deleteWebhook(id: $id, peer: "wh_9") { id } }',
  })
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectedBy, 'intervening_role_mutation', r.reason)
})

test('@kernel c60-7250d83ff8: an undecodable control (cf.decodeSucceeded false) never swaps', () => {
  // The probe decodes cleanly; only the in-window control is content-coded, so its argument decode fails.
  const coded: readonly Readonly<Record<string, string>>[] = [
    { 'content-encoding': 'identity' },
    { 'Content-Encoding': 'gzip' },
  ]
  for (const controlHeaders of coded) {
    const r = run({ query: CLEAN_DELETE, controlHeaders })
    assert.equal(r.confirmed, false, JSON.stringify(controlHeaders))
    assert.equal(r.rejectedBy, 'intervening_role_mutation', r.reason)
  }
})

test('@kernel c60-7250d83ff8 clean twin: a decoded document swapping only the bound id still confirms', () => {
  const r = run({ query: CLEAN_DELETE })
  assert.equal(r.confirmed, true, `${r.rejectedBy} ${r.reason}`)
})
