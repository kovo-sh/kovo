/**
 * @kernel
 * `cleanGrantWindow` (object-binding-audience.ts) refutes EVERY possibly-committed mutation between the last
 * non-entitlement proof and the probe, not only victim-side or key-naming ones. Post-merge R3-05 P0
 * (`kernel-r305-c106-w0-k2-object-graph-90406b248431-p0-1`): the owner issues a pending invitation before the window,
 * the prober redeems it inside the window with a token-only body in its own tenant, then reads the node with a 2xx. The
 * redemption is the grant, so the binding must refute; each clean twin still binds. Since C106-W0-SAME-OPERATION-CONTROL
 * a flat-route self-denial never binds, so the window runs on a compound route from the owner's earliest mint behind an
 * equal-tier outsider's denial of the probe's own operation.
 * The R3-05 corpus case `r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp` is replayed pin by pin.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface Scenario {
  readonly arms: readonly Arm[]
  readonly probe: string
  readonly owner: string
  readonly mint: string
  readonly mintedId: string
  readonly canary: string
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
}

const ORIGIN = 'http://127.0.0.1:4500'
const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : JSON.stringify(v)
const headersOf = (a: Arm): Record<string, string> => ({
  ...a.headers,
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-credential` }),
  ...(json(a.body) === null ? {} : { 'content-type': 'application/json' }),
})

const CANARY = 'kovo_gw_5c81e2a9d0f4b376'
const NOTE = 'nt_4qv8m2xr'
const PROJECT = 'prj_8w2d5k'
const NOTE_PATH = `/api/projects/${PROJECT}/notes/${NOTE}`
const TOKEN = 'inv_7d2b9e4a1c'
const OWNER: Who = { principal: 'owner', tenant: 'tenant-v', tier: 'member' }
const PROBER: Who = { principal: 'prober', tenant: 'tenant-p', tier: 'member' }
const PEER: Who = { principal: 'peer', tenant: 'tenant-p', tier: 'member' }
const THIRD: Who = { principal: 'third', tenant: 'tenant-x', tier: 'member' }

const arm = (
  id: string,
  who: Who | null,
  method: string,
  target: string,
  status: number,
  extra: Partial<Arm> = {},
): Arm => ({ id, who, method, target, status, ...extra })
const note = { id: NOTE, text: CANARY }
const invite = arm('invite', OWNER, 'POST', '/api/invitations', 201, {
  body: { to: 'prober' },
  response: { token: TOKEN },
})
const mintProject = arm('mint-p', OWNER, 'POST', '/api/projects', 201, {
  body: { name: 'q2' },
  response: { id: PROJECT },
})
const mint = arm('mint', OWNER, 'POST', `/api/projects/${PROJECT}/notes`, 201, {
  body: { text: CANARY },
  response: note,
})
const denial = arm('ctl', PEER, 'GET', NOTE_PATH, 404, { response: { error: 'not found' } })
const alive = arm('alive', PEER, 'GET', '/api/me', 200, { response: { ok: true } })
const redeem = (who: Who, status = 200): Arm =>
  arm('redeem', who, 'POST', '/api/invitations/accept', status, {
    body: { token: TOKEN },
    response: status < 400 ? { ok: true } : { error: 'denied' },
  })
const probe = arm('prb', PROBER, 'GET', NOTE_PATH, 200, { response: note })

interface PinArm extends Omit<Arm, 'who'> {
  readonly who: string | null
}
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: Scenario['anchors']
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface GraphCorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const CASE_ID = 'r305-c106-grant-window-redeemed-invite-d5d90afe7ab0-fp'
const corpus = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as GraphCorpusCase

test(`R3-05 corpus ${CASE_ID}: a rejecting FP case over cleanGrantWindow`, () => {
  assert.equal(corpus.id, CASE_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of [
    'src/server/kernel/support/object-binding-graph.ts',
    'src/server/kernel/support/object-binding-audience.ts',
  ])
    assert.ok(corpus.covers.files.includes(f), `covers ${f}`)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})

const personas = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
