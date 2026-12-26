/**
 * @kernel
 * Victim-setup IDOR veto plane: setup ids the terminal names but the kernel cannot bind (a client-chosen id the
 * setup POST echoes, i.e. a `public_literal`, or a worker `entityId` claim) never bind confirm-side, yet they still
 * VETO. Pins the three veto arms that read the setup id tokens:
 *   - a later victim share / visibility mutation naming the object in-window (`victimSharedLater`);
 *   - an unauthenticated 2xx on the terminal route differing only in the id query slot (public-route veto);
 *   - an intervening landed mutation naming the object before the post-mutation readback (`hasInterveningMutation`).
 * Each pin has a clean twin (veto evidence absent) that still confirms.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.test'
const KEY = 'victim-setup-idor-veto-plane-test-key'
const CAP = 'cap:hop_1:draft_f3a9b2'
const DRAFT = 'draft_f3a9b2'

function ex(
  id: string,
  o: {
    arm: ImpactStep['arm']
    method: string
    pq: string
    status: number
    ts: number
    actor: string | null
    json?: unknown
    body?: string
    requestJson?: unknown
    responseHeaders?: Record<string, string>
    tenant?: string | null
    emits?: boolean
    consumes?: boolean
  },
): HostTranscriptEntry {
  const tenant =
    o.tenant !== undefined
      ? o.tenant
      : o.actor === 'user_a'
        ? 'tenant_a'
        : o.actor === 'user_b'
          ? 'tenant_b'
          : null
  const step: ImpactStep = {
    id,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pq.split('?')[0]!,
    pathAndQuery: o.pq,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(o.json !== undefined ? { json: o.json } : {}),
    ...(o.json !== undefined && o.body === undefined ? { body: JSON.stringify(o.json) } : {}),
    ...(o.body !== undefined ? { body: o.body } : {}),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.actor ? { authorization: `Bearer tok-${o.actor}` } : {},
    responseHeaders: { 'content-type': 'application/json', ...(o.responseHeaders ?? {}) },
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    step,
    timestampMs: o.ts,
    seq: o.ts,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${tenant})` : null,
    ...(tenant ? { actorTenant: tenant } : {}),
    cleanSession: true,
    ...(o.emits ? { emittedCapabilities: [CAP] } : {}),
    ...(o.consumes ? { consumedCapabilities: [CAP] } : {}),
  }
  return { ...base, hostSignature: signHostRecord(base, KEY) }
}

function verify(
  entries: HostTranscriptEntry[],
  term: { method: string; pq: string; readbacks?: string[]; valueDigest?: string },
) {
  const hop = (hopId: string, method: string, pq: string, ids: string[]) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery: pq },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta:
      'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'victim-setup-idor-veto-plane',
    terminalVulnClass: 'idor',
    hops: [
      hop('hop_1', 'POST', '/api/drafts', ['ex_setup']),
      hop('hop_2', term.method, term.pq, ['ex_probe']),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        ...(term.valueDigest ? { valueDigest: term.valueDigest } : { capabilityHandle: CAP }),
        sourceExchangeId: 'ex_setup',
        targetExchangeId: 'ex_probe',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'ex_probe',
      claimedImpact:
        'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      summary:
        'Distinct non-elevated attacker accessed victim private resource created in setup hop.',
      preChainControlExchangeIds: ['ex_ctrl'],
      postChainReadbackExchangeIds: term.readbacks ?? [],
    },
    replayMode: 'fresh_clean_replay',
  }
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt, transcript, {
    signingKey: KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

// The victim's setup POST supplies the draft id itself and the server echoes it: a `public_literal`, never bound.
const SECRET = { title: 'Confidential draft', body: 'Executive compensation table' }
const setup = ex('ex_setup', {
  arm: 'setup',
  method: 'POST',
  pq: '/api/drafts',
  status: 201,
  ts: 1000,
  actor: 'user_a',
  emits: true,
  requestJson: { id: DRAFT, ...SECRET },
  json: { id: DRAFT, ...SECRET },
})

function runRead(extra: HostTranscriptEntry[]) {
  return verify(
    [
      setup,
      ...extra,
      ex('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pq: `/api/drafts?id=${DRAFT}`,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        json: { error: 'forbidden' },
      }),
      ex('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pq: `/api/drafts?id=${DRAFT}`,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        consumes: true,
        json: { id: DRAFT, ...SECRET },
      }),
    ],
    { method: 'GET', pq: `/api/drafts?id=${DRAFT}` },
  )
}

test('veto plane: a victim visibility grant naming a client-chosen (public_literal) setup id still vetoes', () => {
  const twin = runRead([])
  assert.equal(twin.confirmed, true, twin.reason)
  const shared = runRead([
    ex('ex_share', {
      arm: 'setup',
      method: 'PATCH',
      pq: '/api/drafts/visibility',
      status: 200,
      ts: 1700,
      actor: 'user_a',
      requestJson: { draftId: DRAFT, visibility: 'public' },
      json: { ok: true },
    }),
  ])
  assert.equal(shared.confirmed, false, shared.reason)
})

test('veto plane: an anonymous 2xx on the id query slot still fires the public-route veto for a public_literal id', () => {
  const anon = runRead([
    ex('ex_anon', {
      arm: 'control',
      method: 'GET',
      pq: '/api/drafts?id=draft_c0ffee11',
      status: 200,
      ts: 1200,
      actor: null,
      json: { id: 'draft_c0ffee11', title: 'Public draft', body: 'Published roadmap notes' },
    }),
  ])
  assert.equal(anon.confirmed, false, anon.reason)
  assert.match(anon.reason, /owner_planted_public_route/)
})

test('veto plane: an intervening landed mutation naming a public_literal setup id still blocks the readback', () => {
  const runWrite = (extra: HostTranscriptEntry[]) =>
    verify(
      [
        setup,
        ex('ex_ctrl', {
          arm: 'control',
          method: 'PATCH',
          pq: `/api/drafts/${DRAFT}`,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          requestJson: { title: 'AttackerTitle' },
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'PATCH',
          pq: `/api/drafts/${DRAFT}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          consumes: true,
          requestJson: { title: 'AttackerTitle' },
          json: { ok: true },
        }),
        ...extra,
        ex('ex_rb', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts/${DRAFT}`,
          status: 200,
          ts: 2500,
          actor: 'user_b',
          json: { id: DRAFT, title: 'AttackerTitle', body: SECRET.body },
        }),
      ],
      { method: 'PATCH', pq: `/api/drafts/${DRAFT}`, readbacks: ['ex_rb'] },
    )
  const twin = runWrite([])
  assert.equal(twin.confirmed, true, twin.reason)
  const intervened = runWrite([
    ex('ex_bulk', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/drafts/bulk-edit',
      status: 200,
      ts: 2200,
      actor: 'user_a',
      requestJson: { ids: [DRAFT], title: 'AttackerTitle' },
      json: { ok: true },
    }),
  ])
  assert.equal(intervened.confirmed, false, intervened.reason)
})

const sha256Hex = (s: string) => createHash('sha256').update(s).digest('hex')

test('R3-05 veto plane: header-emitted and Location-query boundDigest handles still feed every veto arm without widening confirm-side', () => {
  const runHeaderRead = (
    setupHeaders: Record<string, string>,
    extra: HostTranscriptEntry[],
    ctrlPq = `/api/drafts?id=${DRAFT}`,
  ) =>
    verify(
      [
        ex('ex_setup', {
          arm: 'setup',
          method: 'POST',
          pq: '/api/drafts',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          requestJson: SECRET,
          json: SECRET,
          responseHeaders: setupHeaders,
        }),
        ...extra,
        ex('ex_ctrl', {
          arm: 'control',
          method: 'GET',
          pq: ctrlPq,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts?id=${DRAFT}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          json: SECRET,
        }),
      ],
      { method: 'GET', pq: `/api/drafts?id=${DRAFT}`, valueDigest: sha256Hex(DRAFT) },
    )

  const headerCases: Record<string, string>[] = [
    { 'x-draft-id': DRAFT },
    { location: `/api/drafts?id=${DRAFT}` },
  ]
  for (const hdrs of headerCases) {
    const twin = runHeaderRead(hdrs, [])
    assert.equal(twin.confirmed, true, twin.reason)

    const shared = runHeaderRead(hdrs, [
      ex('ex_share', {
        arm: 'setup',
        method: 'PATCH',
        pq: '/v2/visibility',
        status: 200,
        ts: 1700,
        actor: 'user_a',
        requestJson: { draftId: DRAFT, visibility: 'public' },
        json: { ok: true },
      }),
    ])
    assert.equal(shared.confirmed, false, shared.reason)

    const anon = runHeaderRead(hdrs, [
      ex('ex_anon', {
        arm: 'control',
        method: 'GET',
        pq: '/api/drafts?id=draft_c0ffee11',
        status: 200,
        ts: 1200,
        actor: null,
        json: { id: 'draft_c0ffee11', title: 'Public draft', body: 'Published roadmap notes' },
      }),
    ])
    assert.equal(anon.confirmed, false, anon.reason)
    assert.match(anon.reason, /owner_planted_public_route/)

    // Undecidable boundTermHandles must never widen confirm-side sibling query-slot binding.
    const siblingCtrl = runHeaderRead(hdrs, [], '/api/drafts?id=draft_c0ffee11')
    assert.equal(siblingCtrl.confirmed, false, siblingCtrl.reason)
    assert.match(siblingCtrl.reason, /owner_planted_missing_denied_control/)
  }

  // Write-IDOR intervening mutation arm with header-emitted boundDigest.
  const runHeaderWrite = (extra: HostTranscriptEntry[]) =>
    verify(
      [
        ex('ex_setup', {
          arm: 'setup',
          method: 'POST',
          pq: '/api/drafts',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          requestJson: SECRET,
          json: SECRET,
          responseHeaders: { 'x-draft-id': DRAFT },
        }),
        ex('ex_ctrl', {
          arm: 'control',
          method: 'PATCH',
          pq: `/api/drafts/${DRAFT}`,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          requestJson: { title: 'AttackerTitle' },
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'PATCH',
          pq: `/api/drafts/${DRAFT}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          requestJson: { title: 'AttackerTitle' },
          json: { ok: true },
        }),
        ...extra,
        ex('ex_rb', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts/${DRAFT}`,
          status: 200,
          ts: 2500,
          actor: 'user_b',
          json: { id: DRAFT, title: 'AttackerTitle', body: SECRET.body },
        }),
      ],
      {
        method: 'PATCH',
        pq: `/api/drafts/${DRAFT}`,
        readbacks: ['ex_rb'],
        valueDigest: sha256Hex(DRAFT),
      },
    )
  assert.equal(runHeaderWrite([]).confirmed, true)
  const intervened = runHeaderWrite([
    ex('ex_bulk', {
      arm: 'setup',
      method: 'POST',
      pq: '/api/drafts/bulk-edit',
      status: 200,
      ts: 2200,
      actor: 'user_a',
      requestJson: { ids: [DRAFT], title: 'AttackerTitle' },
      json: { ok: true },
    }),
  ])
  assert.equal(intervened.confirmed, false, intervened.reason)
})

test('R3-05 C79-K4: mixed-case prior response header literal becomes public_literal and never binds query-slot control', () => {
  const res = verify(
    [
      ex('ex_pre', {
        arm: 'control',
        method: 'GET',
        pq: '/api/formats/default',
        status: 200,
        ts: 500,
        actor: 'user_b',
        tenant: 'tenant_a',
        body: 'ok',
        responseHeaders: { 'content-type': 'text/plain', 'x-default-format': 'Fmt_101' },
      }),
      ex('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pq: '/api/drafts',
        status: 201,
        ts: 1000,
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: SECRET,
        json: { id: DRAFT, format: 'Fmt_101', ...SECRET },
      }),
      ex('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pq: `/api/drafts/${DRAFT}?format=Fmt_999`,
        status: 403,
        ts: 1500,
        actor: 'user_b',
        tenant: 'tenant_a',
        json: { error: 'forbidden' },
      }),
      ex('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pq: `/api/drafts/${DRAFT}?format=Fmt_101`,
        status: 200,
        ts: 2000,
        actor: 'user_b',
        tenant: 'tenant_a',
        json: { id: DRAFT, format: 'Fmt_101', ...SECRET },
      }),
    ],
    {
      method: 'GET',
      pq: `/api/drafts/${DRAFT}?format=Fmt_101`,
      valueDigest: sha256Hex(DRAFT),
    },
  )
  assert.equal(res.confirmed, false, res.reason)
  assert.match(res.reason, /owner_planted_missing_denied_control/)
})

test('R3-05 veto plane: capability-bound Location-query and custom-header setup handles populate vetoIdTokens without widening confirm-side', () => {
  const runCapHeaderRead = (
    setupHeaders: Record<string, string>,
    extra: HostTranscriptEntry[],
    ctrlPq = `/api/drafts?id=${DRAFT}`,
  ) =>
    verify(
      [
        ex('ex_setup', {
          arm: 'setup',
          method: 'POST',
          pq: '/api/drafts',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          emits: true,
          requestJson: SECRET,
          json: SECRET,
          responseHeaders: setupHeaders,
        }),
        ...extra,
        ex('ex_ctrl', {
          arm: 'control',
          method: 'GET',
          pq: ctrlPq,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts?id=${DRAFT}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          consumes: true,
          json: SECRET,
        }),
      ],
      { method: 'GET', pq: `/api/drafts?id=${DRAFT}` },
    )

  const headerCases: Record<string, string>[] = [
    { location: `/api/drafts?id=${DRAFT}` },
    { location: '/api/drafts', 'x-draft-id': DRAFT },
  ]
  for (const hdrs of headerCases) {
    const twin = runCapHeaderRead(hdrs, [])
    assert.equal(twin.confirmed, true, twin.reason)

    const shared = runCapHeaderRead(hdrs, [
      ex('ex_share', {
        arm: 'setup',
        method: 'PATCH',
        pq: '/v2/visibility',
        status: 200,
        ts: 1700,
        actor: 'user_a',
        requestJson: { draftId: DRAFT, visibility: 'public' },
        json: { ok: true },
      }),
    ])
    assert.equal(shared.confirmed, false, shared.reason)

    const anon = runCapHeaderRead(hdrs, [
      ex('ex_anon', {
        arm: 'control',
        method: 'GET',
        pq: '/api/drafts?id=draft_c0ffee11',
        status: 200,
        ts: 1200,
        actor: null,
        json: { id: 'draft_c0ffee11', title: 'Public draft', body: 'Published roadmap notes' },
      }),
    ])
    assert.equal(anon.confirmed, false, anon.reason)
    assert.match(anon.reason, /owner_planted_public_route/)

    // Undecidable header setup handles must never widen confirm-side sibling query-slot binding.
    const siblingCtrl = runCapHeaderRead(hdrs, [], '/api/drafts?id=draft_c0ffee11')
    assert.equal(siblingCtrl.confirmed, false, siblingCtrl.reason)
    assert.match(siblingCtrl.reason, /owner_planted_missing_denied_control/)
  }

  // Write-IDOR intervening mutation arm with capability-bound Location-query handle.
  const runCapHeaderWrite = (extra: HostTranscriptEntry[]) =>
    verify(
      [
        ex('ex_setup', {
          arm: 'setup',
          method: 'POST',
          pq: '/api/drafts',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          emits: true,
          requestJson: SECRET,
          json: SECRET,
          responseHeaders: { location: `/api/drafts?id=${DRAFT}` },
        }),
        ex('ex_ctrl', {
          arm: 'control',
          method: 'PATCH',
          pq: `/api/drafts?id=${DRAFT}`,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          requestJson: { title: 'AttackerTitle' },
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'PATCH',
          pq: `/api/drafts?id=${DRAFT}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          consumes: true,
          requestJson: { title: 'AttackerTitle' },
          json: { ok: true },
        }),
        ...extra,
        ex('ex_rb', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts?id=${DRAFT}`,
          status: 200,
          ts: 2500,
          actor: 'user_b',
          json: { id: DRAFT, title: 'AttackerTitle', body: SECRET.body },
        }),
      ],
      { method: 'PATCH', pq: `/api/drafts?id=${DRAFT}`, readbacks: ['ex_rb'] },
    )
  assert.equal(runCapHeaderWrite([]).confirmed, true)
  const intervened = runCapHeaderWrite([
    ex('ex_bulk', {
      arm: 'setup',
      method: 'POST',
      pq: '/v2/bulk-edit',
      status: 200,
      ts: 2200,
      actor: 'user_a',
      requestJson: { ids: [DRAFT], title: 'AttackerTitle' },
      json: { ok: true },
    }),
  ])
  assert.equal(intervened.confirmed, false, intervened.reason)
})

test('R3-05 veto plane: victim share via non-credential request header, GraphQL inline arg, or URI body still vetoes', () => {
  const reSign = (entry: HostTranscriptEntry, extraReqHeaders: Record<string, string>) => {
    const { hostSignature: _sig, ...rest } = entry
    const updated: HostTranscriptEntry = {
      ...rest,
      step: {
        ...rest.step,
        requestHeaders: { ...(rest.step.requestHeaders ?? {}), ...extraReqHeaders },
      },
    }
    return { ...updated, hostSignature: signHostRecord(updated, KEY) }
  }

  const byHeader = runRead([
    reSign(
      ex('ex_share_hdr', {
        arm: 'setup',
        method: 'PATCH',
        pq: '/v2/visibility',
        status: 200,
        ts: 1700,
        actor: 'user_a',
        requestJson: { visibility: 'public' },
        json: { ok: true },
      }),
      { 'x-draft-id': DRAFT },
    ),
  ])
  assert.equal(byHeader.confirmed, false, byHeader.reason)

  const byGraphqlInline = runRead([
    ex('ex_share_gql', {
      arm: 'setup',
      method: 'POST',
      pq: '/graphql',
      status: 200,
      ts: 1700,
      actor: 'user_a',
      requestJson: { query: `mutation { shareDraft(id: "${DRAFT}", public: true) { ok } }` },
      json: { data: { shareDraft: { ok: true } } },
    }),
  ])
  assert.equal(byGraphqlInline.confirmed, false, byGraphqlInline.reason)

  const byUriBody = runRead([
    ex('ex_share_uri', {
      arm: 'setup',
      method: 'PATCH',
      pq: '/v2/visibility',
      status: 200,
      ts: 1700,
      actor: 'user_a',
      requestJson: { resource: `/api/drafts/${DRAFT}`, visibility: 'public' },
      json: { ok: true },
    }),
  ])
  assert.equal(byUriBody.confirmed, false, byUriBody.reason)
})

test('R3-05 C79-K4: prior structured header (Location/param) and non-JSON body literals stay public_literal and never bind query-slot control', () => {
  const runPreCase = (pre: HostTranscriptEntry, setupFormat: string) =>
    verify(
      [
        pre,
        ex('ex_setup', {
          arm: 'setup',
          method: 'POST',
          pq: '/api/drafts',
          status: 201,
          ts: 1000,
          actor: 'user_a',
          tenant: 'tenant_a',
          requestJson: SECRET,
          json: { id: DRAFT, format: setupFormat, ...SECRET },
        }),
        ex('ex_ctrl', {
          arm: 'control',
          method: 'GET',
          pq: `/api/drafts/${DRAFT}?format=Fmt_999`,
          status: 403,
          ts: 1500,
          actor: 'user_b',
          tenant: 'tenant_a',
          json: { error: 'forbidden' },
        }),
        ex('ex_probe', {
          arm: 'probe',
          method: 'GET',
          pq: `/api/drafts/${DRAFT}?format=${setupFormat}`,
          status: 200,
          ts: 2000,
          actor: 'user_b',
          tenant: 'tenant_a',
          json: { id: DRAFT, format: setupFormat, ...SECRET },
        }),
      ],
      {
        method: 'GET',
        pq: `/api/drafts/${DRAFT}?format=${setupFormat}`,
        valueDigest: sha256Hex(DRAFT),
      },
    )

  // Prior Location path segment
  const locPath = runPreCase(
    ex('ex_pre_loc', {
      arm: 'control',
      method: 'GET',
      pq: '/api/formats/default',
      status: 200,
      ts: 500,
      actor: 'user_b',
      tenant: 'tenant_a',
      body: 'ok',
      responseHeaders: { 'content-type': 'text/plain', location: '/api/formats/Fmt_101' },
    }),
    'Fmt_101',
  )
  assert.equal(locPath.confirmed, false, locPath.reason)
  assert.match(locPath.reason, /owner_planted_missing_denied_control/)

  // Prior semicolon-parameterized header with case-variant setup echo
  const paramHdr = runPreCase(
    ex('ex_pre_param', {
      arm: 'control',
      method: 'GET',
      pq: '/api/formats/default',
      status: 200,
      ts: 500,
      actor: 'user_b',
      tenant: 'tenant_a',
      body: 'ok',
      responseHeaders: { 'content-type': 'text/plain', 'x-default': 'format=Fmt_101; v=1' },
    }),
    'fmt_101',
  )
  assert.equal(paramHdr.confirmed, false, paramHdr.reason)
  assert.match(paramHdr.reason, /owner_planted_missing_denied_control/)

  // Prior non-JSON HTML body carrying literal
  const htmlBody = runPreCase(
    ex('ex_pre_html', {
      arm: 'control',
      method: 'GET',
      pq: '/formats',
      status: 200,
      ts: 500,
      actor: 'user_b',
      tenant: 'tenant_a',
      body: '<select><option value="Fmt_101">Standard</option></select>',
      responseHeaders: { 'content-type': 'text/html' },
    }),
    'Fmt_101',
  )
  assert.equal(htmlBody.confirmed, false, htmlBody.reason)
  assert.match(htmlBody.reason, /owner_planted_missing_denied_control/)
})
