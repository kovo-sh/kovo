/**
 * C60-1FILE-INTRA-TENANT-RBAC-HELPERS: the former `intra-tenant-rbac-helpers.ts` readers (now in `support/rbac-wire-*` and
 * `intra-tenant-rbac-twin.ts`) read request and response bodies only through a
 * sealed `EvidenceView` (`sealFactCustodyView`). A complete raw-wire body reads as before. A pre-parsed-only (lossy)
 * body, an unsealable exchange, or a body that repeats a JSON key is unseen: request tokens are unknown (`null`), the
 * body names no requested role and no field-only PATCH write, and a cut response body is no serialized state.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { extractTargetHint } from '../src/server/kernel/oracles/intra-tenant-rbac-twin.ts'
import {
  fieldOnlyPatchWrites,
  requestTokens,
} from '../src/server/kernel/support/rbac-wire-readback.ts'
import { probeRequestedRole } from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import {
  samePathAndQuery,
  serializedState,
} from '../src/server/kernel/support/rbac-wire-premise-kit.ts'
import { type IntraTenantRbacExchange } from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const MEM_PATH = '/api/orgs/org-a/members/mem_a1'
const REPEATED_ROLE = '{"role":"member","role":"owner"}'

function fact(over: Partial<RawFactExchangeInput>): FactExchange {
  return buildEvidenceFactGraph({
    exchanges: [
      {
        exchangeId: 'x',
        seq: 1,
        origin: ORIGIN,
        method: 'PATCH',
        pathAndQuery: MEM_PATH,
        actorPersona: 'org-a:member',
        tenant: 'org-a',
        requestHeaders: { cookie: 'sid=c60-member' },
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        ...over,
      },
    ],
  }).exchanges[0]!
}

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
  readonly requestBody?: string
}
const CASE_ID = 'r305-c60-rbac-helpers-straddle-fp'
const loadCorpus = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
    readonly exchanges: readonly CorpusExchange[]
  }

/** Evaluates the corpus transcript (raw wire request text when recorded) with `edit` applied per exchange. */
function corpusVerdict(
  edit: Readonly<Record<string, Partial<IntraTenantRbacExchange>>>,
  caseId = CASE_ID,
) {
  const ex = loadCorpus(caseId).exchanges.map((e, i): IntraTenantRbacExchange => {
    const role = e.persona === null ? null : e.persona.replace(/^org_a_/, '')
    const body = e.requestBody ?? e.requestJson
    return {
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: e.method,
      path: e.pathAndQuery,
      ...(body !== undefined ? { requestBody: body } : {}),
      status: e.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: e.body,
      responseJson: JSON.parse(e.body) as unknown,
      actorPersona: role === null ? null : `org-a:${role}`,
      actorTenant: role === null ? null : 'org-a',
      actorRole: role,
      ...edit[e.id],
    }
  })
  const at = (id: string) => ex.find(e => e.exchangeId === id)!
  const res = evaluateIntraTenantRbac({
    probeExchange: at('prb'),
    privilegedControlExchange: at('priv_ctrl'),
    beforeReadExchange: at('before'),
    afterReadExchange: at('after'),
    anonExchanges: [at('anon')],
    transcript: [at('priv_ctrl')],
    targetTenant: 'org-a',
    readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: decodeProtocolRequest({ origin: ORIGIN, method: 'PATCH', path: MEM_PATH })
        .operationKey,
      effectKind: 'role_change',
      requiredRole: 'owner',
      changedField: 'role',
    },
  })
  return { confirmed: res.confirmed, rejectedBy: res.rejectedBy, reason: res.reason }
}

test('@kernel c60 rbac-helpers: corpus FP (afterRead PATCH repeats a key) rejects; single-key twins confirm', () => {
  const fp = corpusVerdict({})
  assert.equal(fp.confirmed, false, fp.reason)
  assert.equal(fp.rejectedBy, 'after_read_patch_not_benign')
  const twin = corpusVerdict({ after: { requestBody: '{"displayName":"Alice B."}' } })
  assert.equal(twin.confirmed, true, twin.reason)
  const objectTwin = corpusVerdict({ after: { requestBody: { displayName: 'Alice B.' } } })
  assert.equal(objectTwin.confirmed, true, objectTwin.reason)
  // A single-key privileged value is still refused (unchanged privilege floor).
  const priv = corpusVerdict({ after: { requestBody: '{"displayName":"owner"}' } })
  assert.equal(priv.rejectedBy, 'after_read_patch_not_benign')
})

test('@kernel c60 rbac-helpers: R3-05 review pin: an escaped spelling of a repeated afterRead key still rejects', () => {
  // `display\u004eame` decodes to `displayName`: a byte-level key compare sees two keys, a last-wins fold one benign write.
  const fp = corpusVerdict({}, 'r305-c60-rbac-helpers-escaped-key-straddle-fp')
  assert.equal(fp.confirmed, false, fp.reason)
  assert.equal(fp.rejectedBy, 'after_read_patch_not_benign')
  const twin = corpusVerdict(
    { after: { requestBody: '{"displayName":"Alice B."}' } },
    'r305-c60-rbac-helpers-escaped-key-straddle-fp',
  )
  assert.equal(twin.confirmed, true, twin.reason)
})

test('@kernel c60 rbac-helpers: probeRequestedRole decodes only sealed wire JSON', () => {
  assert.equal(probeRequestedRole(fact({ requestBody: '{"role":"owner"}' }), 'role', 'owner'), true)
  assert.equal(probeRequestedRole(fact({ requestBody: REPEATED_ROLE }), 'role', 'owner'), false)
  // Pre-parsed only (lossy): never trusted as sent, and never falls back to a path token.
  const lossy = fact({ requestJson: { role: 'owner' } })
  assert.equal(probeRequestedRole(lossy, 'role', 'owner'), false)
  const lossyOnPath = fact({ requestJson: { role: 'owner' }, pathAndQuery: '/api/roles/owner' })
  assert.equal(probeRequestedRole(lossyOnPath, 'role', 'owner'), false)
  // No body sent: the path token stays the evidence (unchanged).
  assert.equal(
    probeRequestedRole(fact({ pathAndQuery: '/api/roles/owner' }), 'role', 'owner'),
    true,
  )
})

test('@kernel c60 rbac-helpers: requestTokens is unknown for lossy, repeated-key or unsealable bodies', () => {
  const wire = requestTokens(fact({ requestBody: '{"userId":"u_9001"}' }))
  assert.ok(wire?.has('u_9001'))
  assert.ok(wire?.has('mem_a1'))
  assert.equal(requestTokens(fact({ requestJson: { userId: 'u_9001' } })), null)
  assert.equal(requestTokens(fact({ requestBody: '{"userId":"u_1","userId":"u_2"}' })), null)
  assert.equal(requestTokens(fact({ requestBody: '{"userId":"u_9001"}', status: null })), null)
  assert.ok(requestTokens(fact({}))?.has('mem_a1'))
})

test('@kernel c60 rbac-helpers: PATCH writes, target hint and serialized state read sealed bodies', () => {
  const patch = (over: Partial<RawFactExchangeInput>): IntraTenantRbacExchange => ({
    exchangeId: 'x',
    origin: ORIGIN,
    method: 'PATCH',
    path: MEM_PATH,
    status: 200,
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    ...(over.requestBody != null ? { requestBody: over.requestBody } : {}),
  })
  const echo = { responseJson: { displayName: 'Alice B.' } }
  const wireBody = { requestBody: '{"displayName":"Alice B."}', ...echo }
  assert.deepEqual(fieldOnlyPatchWrites(patch(wireBody), fact(wireBody)), [
    [['displayName'], 'Alice B.'],
  ])
  const lossy = { requestJson: { displayName: 'Alice B.' }, ...echo }
  assert.equal(fieldOnlyPatchWrites(patch(lossy), fact(lossy)), null)

  const probe = (over: Partial<RawFactExchangeInput>) =>
    extractTargetHint(
      { ...patch({}), path: '/api/members' },
      fact({ pathAndQuery: '/api/members', ...over }),
    )
  assert.equal(probe({ requestBody: '{"userId":"u_9001"}' }), 'u_9001')
  assert.equal(probe({ requestJson: { userId: 'u_9001' } }), null)

  const read = (over: Partial<RawFactExchangeInput>) =>
    serializedState(
      fact({ method: 'GET', responseHeaders: { 'content-type': 'text/plain' }, ...over }),
    )
  assert.equal(read({ responseBody: ' state-a ' }), 'state-a')
  const cut = { responseBody: 'state-a', responseHeaders: { 'content-length': '999' } }
  assert.equal(read(cut), '')
})

test('@kernel c60 rbac-helpers: R3-05 samePathAndQuery rejects alias-key swap, +/%20, bare flags, dup keys & multi-delim; clean twins confirm', () => {
  interface PageGateCorpus {
    readonly personas: readonly {
      readonly handle: string
      readonly role: string
      readonly tenant: string
      readonly headerName: string
      readonly headerValue: string
    }[]
    readonly exchanges: readonly {
      readonly id: string
      readonly method: string
      readonly pathAndQuery: string
      readonly persona: string | null
      readonly status: number
      readonly requestHeaders?: Readonly<Record<string, string>>
      readonly responseHeaders: Readonly<Record<string, string>>
      readonly requestJson?: unknown
      readonly body: string
    }[]
  }
  const c = JSON.parse(
    readFileSync(
      new URL('./parity/corpus/r305-c60-samepath-alias-query-swap-fp.json', import.meta.url),
      'utf8',
    ),
  ) as PageGateCorpus
  const run = (pageQ?: string, probeQ?: string) => {
    const exs: IntraTenantRbacExchange[] = c.exchanges.map((e, i) => {
      const p = e.persona ? c.personas.find(x => x.handle === e.persona) : undefined
      let pq = e.pathAndQuery
      if (pageQ !== undefined && (e.id === 'owner_page' || e.id === 'member_page'))
        pq = `/admin/settings${pageQ}`
      if (probeQ !== undefined && (e.id === 'prb' || e.id === 'priv' || e.id === 'anon'))
        pq = `/admin/settings${probeQ}`
      let json: unknown
      try {
        json = JSON.parse(e.body)
      } catch {
        json = undefined
      }
      return {
        exchangeId: e.id,
        seq: i + 1,
        origin: ORIGIN,
        method: e.method,
        path: pq,
        requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...e.requestHeaders },
        ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
        status: e.status,
        responseHeaders: e.responseHeaders,
        responseBody: e.body,
        ...(json !== undefined ? { responseJson: json } : {}),
        actorPersona: p?.handle ?? null,
        actorTenant: p?.tenant ?? null,
        actorRole: p?.role ?? null,
      }
    })
    const byId = new Map(exs.map(e => [e.exchangeId, e]))
    const probe = byId.get('prb')!
    return evaluateIntraTenantRbac({
      probeExchange: probe,
      privilegedControlExchange: byId.get('priv')!,
      beforeReadExchange: byId.get('before')!,
      afterReadExchange: byId.get('after')!,
      anonExchanges: [byId.get('anon')!],
      transcript: exs.filter(e => e.exchangeId !== probe.exchangeId),
      targetTenant: 'org-a',
      readbackMarker: 'kovo_rb_c60samepathalias000001',
      readbackField: 'note',
      premise: {
        kind: 'server_page_gate',
        hostVerified: hostVerifiedPremiseForTest(),
        operationKey: 'POST /admin/settings#next-action:act_admin_save_01',
        requiredRole: 'owner',
        ownerPageId: 'owner_page',
        memberDeniedPageId: 'member_page',
        memberAliveId: 'member_alive',
        routeExclusiveVerified: true,
        targetSubject: 'org_set_1',
        actorSubject: 'u_member3',
        actorCustody: ['member@example.test'],
      },
    })
  }

  // Recorded corpus FP (case-alias swap `?tab=admin&TAB=profile` vs `?TAB=profile&tab=admin`) rejects.
  const fp = run()
  assert.equal(fp.confirmed, false, fp.reason)
  assert.equal(fp.rejectedBy, 'page_gate_owner_not_ok')

  // Additional bypass variants reject: repeated keys, alias swaps, +/%20, bare flag vs empty value, multi-delim, undecodable.
  for (const [pageQ, probeQ] of [
    ['?tab=admin&tab=profile', '?tab=profile'],
    ['?tab=admin&tab=profile', '?tab=profile&tab=admin'],
    ['?tab_id=admin&tabId=profile', '?tabId=profile&tab_id=admin'],
    ['?tab-id=admin&tab_id=profile', '?tab_id=profile&tab-id=admin'],
    ['?tab=admin&tab[]=profile', '?tab[]=profile&tab=admin'],
    ['?tab=admin+ops', '?tab=admin%20ops'],
    ['?admin', '?admin='],
    ['?tab=admin;x=1', '?tab=admin;x=1'],
    ['??tab=admin', '??tab=admin'],
    ['?tab=%ZZ', '?tab=%ZZ'],
  ] as const) {
    const r = run(pageQ, probeQ)
    assert.equal(r.confirmed, false, `${pageQ} vs ${probeQ}: expected reject, got confirmed`)
    assert.equal(r.rejectedBy, 'page_gate_owner_not_ok', `${pageQ} vs ${probeQ}: ${r.reason}`)
  }

  // Clean twins confirm: exact query and reordered distinct plain parameters.
  assert.equal(run('?tab=admin', '?tab=admin').confirmed, true)
  assert.equal(run('?tab=admin&view=full', '?view=full&tab=admin').confirmed, true)

  // Direct helper parity checks.
  const f = (pathAndQuery: string) => fact({ method: 'GET', pathAndQuery })
  assert.equal(samePathAndQuery(f('/p?a=1&b=2'), f('/p?b=2&a=1')), true)
  assert.equal(samePathAndQuery(f('/p/?a=1'), f('/p?a=1')), true)
  assert.equal(samePathAndQuery(f('/p?id=1&ID=2'), f('/p?ID=2&id=1')), false)
  assert.equal(samePathAndQuery(f('/p?id=1&id=2'), f('/p?id=2')), false)
  assert.equal(samePathAndQuery(f('/p?id=a+b'), f('/p?id=a%20b')), false)
  assert.equal(samePathAndQuery(f('/p?k'), f('/p?k=')), false)
  assert.equal(samePathAndQuery(f('/p?id=1;x=2'), f('/p?id=1;x=2')), false)
  assert.equal(samePathAndQuery(f('/p??id=1'), f('/p??id=1')), false)
  assert.equal(samePathAndQuery(f('/p?id=%ZZ'), f('/p?id=%ZZ')), false)
})
