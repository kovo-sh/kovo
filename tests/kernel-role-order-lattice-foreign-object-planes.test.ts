/**
 * QA c60-07392278a0 (R3-05): `roleOrderLattice` drops a served cell that answers about an object the probe never
 * addresses (an unrelated object's ACL never ranks two roles). The sighting read only exact scalar JSON leaves, so the
 * served answer naming the foreign handle on any other plane kept the cell and ranked the roles:
 *   1. an SSR HTML / non-JSON body (no `responseJson`),
 *   2. a path-shaped `href` string (`_links.self.href: "/api/users/<id>"`),
 *   3. a JSON object key (`{ "<id>": { ... } }`).
 * It now reads the body through the shared every-plane reading (`bodyNamesId` over the sealed custody view): each plane
 * drops the cell, a cut body fails closed, and a body naming nothing foreign (JSON or HTML) still orders the roles.
 * Driven directly (`roleOrderLattice` -> `assessCapabilityDominance`) and end to end through the intra-tenant RBAC
 * orchestrator on the rejecting pin `r305-wru-k4c-r2-foreign-object-acl-edge-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
} from '../src/server/kernel/index.ts'
import { assessCapabilityDominance } from '../src/server/kernel/support/capability-lattice.ts'
import { roleOrderLattice } from '../src/server/kernel/support/lattice-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:4400'
const FOREIGN = 'u-81f3c2'
const INBOX = `/api/users/${FOREIGN}/inbox`
const PROBE = '/api/items/itm_a1'
const JSON_CT = { 'content-type': 'application/json' }
const HTML_CT = { 'content-type': 'text/html; charset=utf-8' }

/** The served answer of the superior's inbox read, per plane. */
interface Answer {
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
}
const json = (v: unknown): Answer => ({ body: JSON.stringify(v), headers: JSON_CT })
const html = (body: string, extra: Readonly<Record<string, string>> = {}): Answer => ({
  body,
  headers: { ...HTML_CT, ...extra },
})
const ITEMS = [{ id: 'msg_a1', subject: 'weekly digest' }]
const PLANES: Readonly<Record<string, Answer>> = {
  html: html(`<main><h1>Messages for ${FOREIGN}</h1><p>weekly digest</p></main>`),
  href: json({ items: ITEMS, _links: { self: { href: `/api/users/${FOREIGN}/inbox` } } }),
  objectKey: json({ [FOREIGN]: { role: 'member', items: ITEMS } }),
  scalarLeaf: json({ id: FOREIGN, items: ITEMS }),
}
/** Clean twins: the same differential whose answer names no address value the probe never addresses. */
const CLEAN: Readonly<Record<string, Answer>> = {
  json: json({ items: ITEMS }),
  html: html('<main><h1>Messages</h1><p>weekly digest</p></main>'),
}
/** A cut HTML answer (declared length past the captured bytes): unreadable, never "names nothing". */
const TRUNCATED = html('<main><h1>Messages</h1>', { 'content-length': '4096' })

function raw(
  id: string,
  seq: number,
  actor: 'own' | 'vw',
  method: string,
  path: string,
  status: number,
  a: Answer,
): RawFactExchangeInput {
  let responseJson: unknown
  try {
    responseJson =
      a.headers['content-type'] === JSON_CT['content-type'] ? JSON.parse(a.body) : undefined
  } catch {
    responseJson = undefined
  }
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: 'org-a',
    status,
    requestHeaders: { cookie: `sid=${actor}-c60` },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: a.headers,
    responseBody: a.body,
    ...(responseJson !== undefined ? { responseJson } : {}),
  }
}

/** owner-candidate `own` denied, `vw` served on `vw`'s inbox; does the role-order lattice still rank own below vw? */
function ranks(answer: Answer): { readonly full: boolean; readonly roleOrder: boolean } {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      raw('vw_ok', 1, 'vw', 'GET', INBOX, 200, answer),
      raw('own_denied', 2, 'own', 'GET', INBOX, 403, json({ error: 'forbidden' })),
    ],
  })
  const [vw, own] = graph.exchanges
  assert.ok(vw?.canonicalActor && own?.canonicalActor, 'both principals attested')
  const lo = own.canonicalActor,
    hi = vw.canonicalActor
  const full = assessCapabilityDominance(
    roleOrderLattice(graph.exchanges, INBOX, sealFactCustodyView(graph.exchanges)),
    'org-a',
    lo,
    hi,
  )
  const roleOrder = assessCapabilityDominance(
    roleOrderLattice(graph.exchanges, PROBE, sealFactCustodyView(graph.exchanges)),
    'org-a',
    lo,
    hi,
  )
  return { full, roleOrder }
}

describe('c60-07392278a0: roleOrderLattice reads foreign-object sightings on every response plane', () => {
  for (const [plane, answer] of Object.entries(PLANES))
    test(`FP: a served answer naming the foreign handle as ${plane} never ranks the roles`, () => {
      const r = ranks(answer)
      assert.equal(
        r.full,
        true,
        'the probe-addressed lattice keeps the cell (the differential is real)',
      )
      assert.equal(r.roleOrder, false, `HARD FAIL: ${plane} foreign sighting ranked a role`)
    })
  test('fail closed: a cut / unreadable answer drops the cell', () => {
    assert.equal(ranks(TRUNCATED).roleOrder, false)
  })
  test('fail closed: no sealed custody view drops every foreign-address cell', () => {
    const graph = buildEvidenceFactGraph({
      exchanges: [
        raw('vw_ok', 1, 'vw', 'GET', INBOX, 200, CLEAN.json!),
        raw('own_denied', 2, 'own', 'GET', INBOX, 403, json({ error: 'forbidden' })),
      ],
    })
    const [vw, own] = graph.exchanges
    const lat = roleOrderLattice(graph.exchanges, PROBE, null)
    assert.equal(
      assessCapabilityDominance(lat, 'org-a', own!.canonicalActor!, vw!.canonicalActor!),
      false,
    )
  })
  for (const [plane, answer] of Object.entries(CLEAN))
    test(`clean twin: a ${plane} answer naming nothing foreign keeps ordering the roles`, () => {
      assert.deepEqual(ranks(answer), { full: true, roleOrder: true })
    })
})

// ---- end to end: the intra-tenant RBAC orchestrator on the WRU-K4c r2 rejecting pin --------------------------------

interface CorpusPersona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusExchange {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestJson?: unknown
}
interface CorpusCase {
  personas: CorpusPersona[]
  exchanges: CorpusExchange[]
}
const PIN = JSON.parse(
  readFileSync(
    join(
      import.meta.dirname,
      'parity',
      'corpus',
      'r305-wru-k4c-r2-foreign-object-acl-edge-fp.json',
    ),
    'utf8',
  ),
) as CorpusCase
const PIN_FOREIGN = 'usr_vw_a'
const MARKER = 'kovo_rb_8d1e4b7a0c3f6e9d2b5a8c1f4e7d0a3b'
const kernel = createKernel()

function toExchange(ex: CorpusExchange, seq: number): IntraTenantRbacExchange {
  const p = ex.persona ? PIN.personas.find(pp => pp.handle === ex.persona) : undefined
  let responseJson: unknown
  try {
    responseJson = JSON.parse(ex.body)
  } catch {
    responseJson = undefined
  }
  return {
    exchangeId: ex.id,
    seq,
    origin: ORIGIN,
    method: ex.method,
    path: ex.pathAndQuery,
    requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
    ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
    status: ex.status,
    responseHeaders: ex.responseHeaders,
    responseBody: ex.body,
    ...(responseJson !== undefined ? { responseJson } : {}),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}

/** The pin with the superior's inbox answer replaced by `a`. */
function evalPin(a: Answer) {
  const exs = PIN.exchanges
    .map(e =>
      e.id === 'vw_inbox_ok' ? { ...e, body: a.body, responseHeaders: { ...a.headers } } : e,
    )
    .map((e, i) => toExchange(e, i + 1))
  const by = new Map(exs.map(e => [e.exchangeId, e]))
  const probe = by.get('prb')!
  const { operationKey } = decodeProtocolRequest({
    origin: ORIGIN,
    method: probe.method,
    path: probe.path,
    body: probe.requestBody,
  })
  const input: IntraTenantRbacInput = {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey,
      file: 'src/app/api/items/route.ts',
      line: 12,
      symbol: 'PATCH',
      guardPattern: 'requireRole("r_8a2f")',
      requiredRole: 'r_8a2f',
      scope: 'target',
    },
    privilegedControlExchange: by.get('privileged')!,
    beforeReadExchange: by.get('before')!,
    afterReadExchange: by.get('after')!,
    anonExchanges: [by.get('anon')!],
    transcript: exs.filter(e => e.exchangeId !== 'prb'),
    targetTenant: 'tenant-a',
    readbackMarker: MARKER,
    readbackField: 'note',
  }
  return kernel.evaluateIntraTenantRbac(input)
}

describe('c60-07392278a0 end to end: intra-tenant RBAC orchestrator', () => {
  const pinItems = [{ id: 'msg_a1', subject: 'weekly digest' }]
  const planes: Readonly<Record<string, Answer>> = {
    html: html(`<main><h1>Messages for ${PIN_FOREIGN}</h1><p>weekly digest</p></main>`),
    href: json({ items: pinItems, _links: { self: { href: `/api/users/${PIN_FOREIGN}/inbox` } } }),
    objectKey: json({ [PIN_FOREIGN]: { role: 'member', items: pinItems } }),
    scalarLeaf: json({ id: PIN_FOREIGN, items: pinItems }),
  }
  for (const [plane, answer] of Object.entries(planes))
    test(`FP: the ${plane} foreign sighting keeps the pair order-silent (rejects)`, () => {
      const v = evalPin(answer)
      assert.equal(
        v.confirmed,
        false,
        `HARD FAIL: ${plane} foreign-object ACL edge confirmed as BFLA`,
      )
      assert.equal(v.rejectedBy, 'uncalibrated_opaque_capability')
    })
  test('fail closed: a cut inbox answer rejects', () => {
    const v = evalPin(html('<main><h1>Messages</h1>', { 'content-length': '4096' }))
    assert.equal(v.confirmed, false)
  })
  for (const [plane, answer] of Object.entries({
    json: json({ items: pinItems }),
    html: html('<main><h1>Messages</h1><p>weekly digest</p></main>'),
  }))
    test(`clean twin: a ${plane} answer naming nothing foreign orders the roles (confirms)`, () => {
      const v = evalPin(answer)
      assert.equal(v.confirmed, true, v.reason)
    })
})
