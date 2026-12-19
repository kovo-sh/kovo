/**
 * Post-merge P0 fix-forward (ab2885574689): the intra-tenant RBAC `>= requiredRole` predicate (`atLeast`, shared by
 * `lowerRoleControlServed`, the K3 privileged control and the dynamic / read premises) never credits a role from one
 * separating lattice cell. A same-tenant control served the probed operation vetoes the premise
 * (`public_operation_veto`) unless its role is the exact required role, or a role other than the probe actor's own that
 * dominates a required-role holder AND was served every exact pre-probe request a required-role holder was served.
 *
 * Drives the two rejecting corpus pins straight through the kernel, plus one-change twins that isolate each gate element:
 * dropping the peer control confirms (the veto is what rejects), and serving the third role the admin holder's own read
 * (positive coverage) confirms, while the same coverage never credits the actor's own role.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'https://app.example.test'
interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface Row {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface Pin {
  side: string
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: Row[]
  intraRbacPin: { readbackMarker: string; controls: string[] }
}

const load = (id: string): Pin =>
  JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as Pin
const PEER = load('r305-wru-k4c-atleast-same-role-peer-ab2885574689-fp')
const THIRD = load('r305-wru-k4c-atleast-unranked-third-role-ab2885574689-fp')

/** The pin through the kernel, with `rows` mutating its exchange list and `controls` its explicit control ids. */
function run(
  pin: Pin,
  rows: (xs: Row[]) => Row[] = xs => xs,
  controls = pin.intraRbacPin.controls,
) {
  const exs = rows(structuredClone(pin.exchanges)).map((e, i): IntraTenantRbacExchange => {
    const p = e.persona ? pin.personas.find(x => x.handle === e.persona) : undefined
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      status: e.status,
      responseHeaders: e.responseHeaders,
      responseBody: e.body,
      responseJson: JSON.parse(e.body),
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  })
  const by = new Map(exs.map(e => [e.exchangeId, e]))
  return evaluateIntraTenantRbac({
    probeExchange: by.get('probe')!,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'PUT /api/apps/t-a/clients/mgr',
      file: 'src/routes/handler.ts',
      line: 12,
      symbol: 'handler',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by.get('priv')!,
    beforeReadExchange: by.get('before')!,
    afterReadExchange: by.get('after')!,
    anonExchanges: [by.get('anon')!],
    controlExchanges: controls.map(id => by.get(id)!),
    transcript: exs.filter(e => e.exchangeId !== 'probe'),
    targetTenant: 'tenant-a',
    readbackMarker: pin.intraRbacPin.readbackMarker,
  })
}

/** `xs` plus `persona` served the admin holder's own role-gated settings read (positive coverage), before the probe. */
const coveredBy =
  (persona: string) =>
  (xs: Row[]): Row[] => {
    const at = xs.findIndex(e => e.id === 'k4c_sep_actor') + 1
    const holder = xs.find(e => e.id === 'k4c_sep_holder')!
    return [...xs.slice(0, at), { ...holder, id: `cover_${persona}`, persona }, ...xs.slice(at)]
  }

test('both pins are rejecting FP pins and reject on the lower-role control veto', () => {
  for (const pin of [PEER, THIRD]) {
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    const v = run(pin)
    assert.equal(
      v.confirmed,
      false,
      'HARD FAIL: one self-scoped cell credited a lower role at or above admin',
    )
    assert.equal(v.rejectedBy, 'public_operation_veto')
  }
})

test('the peer control is what rejects: dropping it confirms', () => {
  for (const pin of [PEER, THIRD]) {
    const twin = run(pin, xs => xs, ['priv'])
    assert.equal(twin.confirmed, true, twin.reason)
  }
})

test('positive coverage credits a third role; the actor own role is never credited', () => {
  const third = run(THIRD, coveredBy('contractor_a'))
  assert.equal(third.confirmed, true, third.reason)
  const peer = run(PEER, coveredBy('member_b'))
  assert.equal(peer.confirmed, false)
  assert.equal(peer.rejectedBy, 'public_operation_veto')
})
