/**
 * Stage-2 CF-09 kernel small flushes: a paired TP + clean-twin FP for each loosened branch.
 *  - L7-Row12: a mixed-case `HTTPS://` scheme is the same URL as `https://` for signed-URL extraction.
 *  - S1-RK2: a composite anon login wall (auth_sink 3xx, auth_bypass parity) controls an unauthenticated terminal only.
 *  - S1-RK3: `objectAddress` binds short numeric ids (`/orders/1`) without binding another order.
 *  - S1-RK6: the impact gate binds the first cited 2xx mutating probe (the one the impact oracles evaluate) to the target
 *    route + method; a later target-matching write never displaces it (P0 746df26ae92d: no route substitution).
 *  - L7-Row7: an anon login-wall `auth_bypass` control admits a query/body differential like a 401.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { extractSignedCloudUrls } from '../src/server/kernel/support/signed-url-exchange.ts'
import type { SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-parse.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import '../src/server/terminal-oracle-registry.ts'
import { verifyWithOwnerEvidence } from './helpers/auth-bypass-owner-evidence.ts'

const ORIGIN = 'http://127.0.0.1:4410'
const CORPUS = join(dirname(fileURLToPath(import.meta.url)), 'parity', 'corpus')
const LOGIN_WALL = { location: '/login?next=%2Fapi', 'content-type': 'text/html' }

describe('L7-Row12: case-insensitive signed-URL scheme', () => {
  const SIG = 'c2lnbmF0dXJlLWJ5dGVzLWZvci1jZjA5LXBpbg'
  const url = (scheme: string) =>
    `${scheme}://acct.blob.core.windows.net/uploads/r.json?sv=2022-11-02&se=2026-12-11T00:00:00Z&sp=cw&sig=${SIG}`
  const exchange = (responseBody: string): SignedUrlMintExchange => ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/upload-url',
    status: 200,
    requestBody: '{"filename":"report.json"}',
    responseBody,
  })

  it('TP: an upper-case HTTPS scheme in a JSON value, an upload field and raw text extracts the signed URL', () => {
    for (const scheme of ['HTTPS', 'Https']) {
      assert.equal(
        extractSignedCloudUrls(exchange(JSON.stringify({ url: url(scheme) }))).urls.length,
        1,
      )
      const upload = extractSignedCloudUrls(exchange(JSON.stringify({ upload_url: url(scheme) })))
      assert.equal(upload.urls.length, 1)
      assert.equal(upload.hasWriteEnvelopeHint, true)
      assert.equal(extractSignedCloudUrls(exchange(`see ${url(scheme)} now`)).urls.length, 1)
    }
  })

  it('clean twin: a plain-http signed-looking URL and an unsigned HTTPS URL extract nothing', () => {
    const http = extractSignedCloudUrls(exchange(JSON.stringify({ upload_url: url('HTTP') })))
    assert.equal(http.urls.length, 0)
    assert.equal(http.hasWriteEnvelopeHint, false)
    const unsigned = 'HTTPS://acct.blob.core.windows.net/uploads/r.json'
    assert.equal(extractSignedCloudUrls(exchange(JSON.stringify({ url: unsigned }))).urls.length, 0)
  })
})

describe('S1-RK2: composite anon login-wall control parity', () => {
  const KEY = 'cf09-composite-signing-key-13579'
  const MEMBER = {
    handle: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    header: 'Bearer cf09-member-a',
  }
  const ROUTE = '/api/subscription'
  const sub = {
    subscriptionId: 'sub_42',
    plan: 'enterprise',
    email: 'billing@acme.test',
    seats: 25,
  }
  function entry(
    id: string,
    arm: 'control' | 'probe',
    i: number,
    authd: boolean,
    extra: Partial<ImpactStep>,
  ) {
    const step: ImpactStep = {
      id,
      arm,
      method: 'POST',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 200,
      actor: {
        handle: authd ? MEMBER.handle : null,
        role: authd ? (MEMBER.role as never) : null,
        tenant: authd ? MEMBER.tenant : null,
        auth: (authd ? 'bearer' : 'unknown') as never,
        sameSite: null,
      },
      ...extra,
    }
    const base: HostTranscriptEntry = {
      exchangeId: id,
      step,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + (i + 1) * 250,
      actorPersona: authd ? MEMBER.handle : null,
      actorRoleLabel: authd ? `${MEMBER.role} (${MEMBER.tenant})` : null,
      cleanSession: true,
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  /** One-hop header bypass of POST /api/subscription; the anon control is answered by a 3xx to `location`. */
  function verdict(location: string, termAuthd: boolean) {
    const reqHeaders = { 'content-type': 'application/json' }
    const authHeader: Record<string, string> = termAuthd ? { authorization: MEMBER.header } : {}
    const ctl = entry('ctl', 'control', 0, false, {
      status: 302,
      requestJson: { plan: 'enterprise' },
      requestHeaders: reqHeaders,
      responseHeaders: { location },
      body: '',
    })
    const prb = entry('prb', 'probe', 1, termAuthd, {
      requestJson: { plan: 'enterprise' },
      requestHeaders: { ...reqHeaders, ...authHeader, 'x-forwarded-for': '127.0.0.1' },
      responseHeaders: { 'content-type': 'application/json' },
      json: { ok: true, data: sub },
      body: JSON.stringify({ ok: true, data: sub }),
    })
    const rb = entry('rb', 'probe', 2, termAuthd, {
      method: 'GET',
      requestHeaders: authHeader,
      responseHeaders: { 'content-type': 'application/json' },
      json: sub,
      body: JSON.stringify(sub),
    })
    const claim =
      'The anon login wall on POST /api/subscription is bypassed by a forged client-IP header.'
    const receipt: CompositeProofReceipt = {
      chainId: 'CF09-RK2',
      terminalVulnClass: 'auth_bypass',
      causalEdges: [],
      replayMode: 'fresh_clean_replay',
      hops: [
        {
          hopId: 'hop_1',
          surface: 'http',
          exchangeIds: ['prb'],
          oobEventIds: [],
          browserTraceIds: [],
          claimedDelta: claim,
          target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_1',
        terminalExchangeId: 'prb',
        claimedImpact: claim,
        summary: claim,
        preChainControlExchangeIds: ['ctl'],
        postChainReadbackExchangeIds: ['rb'],
      },
    }
    return verifyCompositeReceipt(
      receipt,
      { entries: [ctl, prb, rb] },
      {
        signingKey: KEY,
        ...(termAuthd ? { attackerPersonas: [MEMBER.handle] } : {}),
      },
    )
  }

  it('TP: an anon 302 login wall controls an unauthenticated terminal', () => {
    const v = verdict('/login?next=%2Fapi%2Fsubscription', false)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP twin: an anon 302 to a page no auth-redirect grammar names is no control', () => {
    const v = verdict('/welcome/gate', false)
    assert.equal(v.confirmed, false, v.reason)
    assert.match(v.reason, /ctl: status=302/)
  })

  it('FP twin: an anon 302 login wall is never the control of an authenticated terminal', () => {
    const v = verdict('/login?next=%2Fapi%2Fsubscription', true)
    assert.equal(v.confirmed, false, v.reason)
  })

  it('FP corpus pin: an authenticated victim-setup read with an anon 302 control stays rejected', () => {
    const pin = JSON.parse(
      readFileSync(join(CORPUS, 'r305-stage2-cf09-composite-authd-302-fp.json'), 'utf8'),
    )
    assert.equal(pin.expected.confirmed, false)
    const ctl = pin.exchanges.find((e: { id: string }) => e.id === 'hop2_ctl')
    assert.equal(ctl.status, 302)
    assert.equal(ctl.persona, null)
    assert.notEqual(pin.exchanges.find((e: { id: string }) => e.id === 'hop2_prb').persona, null)
  })
})

describe('S1-RK3: short numeric object addresses', () => {
  const SIG = 'host-sig-cf09-econ'
  let seq = 0
  const entry = (
    id: string,
    arm: 'control' | 'probe',
    method: string,
    pq: string,
    json: unknown,
  ): HydratableEntry => {
    seq += 1
    return {
      exchangeId: id,
      seq,
      timestampMs: 1000 + seq * 100,
      actorPersona: 'member_a',
      hostSignature: SIG,
      step: {
        arm,
        method,
        pathAndQuery: pq,
        route: pq,
        status: 200,
        json,
        body: JSON.stringify(json),
        actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer' },
        ...(method === 'POST' ? { requestJson: {} } : {}),
        requestHeaders: { authorization: 'Bearer member-a' },
      },
    }
  }
  /** The order's own refund total grows from 0 to 120; an exchange between the reads on another object unbinds them. */
  function refunded(readback: string, second: string): number[] | undefined {
    const es = [
      entry('base', 'control', 'GET', readback, { paid_cents: 100, refunded_cents: 0 }),
      entry('a1', 'probe', 'POST', `${readback}/refund`, { refund_id: 're_1', amount_cents: 60 }),
      entry('a2', 'probe', 'POST', `${second}/refund`, { refund_id: 're_2', amount_cents: 60 }),
      entry('fin', 'control', 'GET', readback, { paid_cents: 100, refunded_cents: 120 }),
    ]
    return hydrateV8OracleInput(
      'economic_conservation',
      {
        equation: 'over_refund',
        baselineReadback: 'base',
        actions: ['a1', 'a2'],
        finalReadback: 'fin',
      },
      { entriesById: new Map(es.map(e => [e.exchangeId, e])) },
      SIG,
    ).refundedAmounts as number[] | undefined
  }

  it('TP: refunds on /orders/1 bind to the /orders/1 readback', () => {
    assert.deepEqual(refunded('/v1/orders/1', '/v1/orders/1'), [120])
    assert.deepEqual(refunded('/wallets/7', '/wallets/7'), [120])
  })

  it('FP twin: a refund on /orders/2 never binds to the /orders/1 readback', () => {
    assert.equal(refunded('/v1/orders/1', '/v1/orders/2'), undefined)
    assert.equal(refunded('/v1/orders/1', '/v1/orders/1/items/2'), undefined)
    assert.equal(refunded('/v1/stores/1/orders/1', '/v1/stores/2/orders/1'), undefined)
  })
})

/** A proof-receipt transcript entry (host-sealed fields only; the verifier reads the step planes). */
function rte(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  status: number,
  persona: { handle: string; role: string; tenant: string; token: string } | null,
  i: number,
  extra: Partial<ImpactStep> = {},
): ReceiptTranscriptEntry {
  return {
    exchangeId: id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: {
      id,
      arm,
      method,
      route: pq.split('?')[0] ?? '/',
      pathAndQuery: pq,
      status,
      actor: {
        handle: persona?.handle ?? null,
        role: (persona?.role ?? null) as never,
        tenant: persona?.tenant ?? null,
        auth: (persona ? 'bearer' : 'unknown') as never,
        sameSite: null,
      },
      requestHeaders: persona ? { authorization: `Bearer ${persona.token}` } : {},
      responseHeaders: { 'content-type': 'application/json' },
      ...extra,
    },
  } as ReceiptTranscriptEntry
}
const json = (v: unknown): Partial<ImpactStep> => ({ json: v, body: JSON.stringify(v) })
const receiptOf = (vulnClass: string, method: string, pq: string, ids: string[]): ProofReceipt => ({
  vulnClass: vulnClass as ProofReceipt['vulnClass'],
  target: { origin: ORIGIN, method, pathAndQuery: pq },
  exchangeIds: ids,
  browserTraceIds: [],
  oobEventIds: [],
  claimedDelta: 'cf09 pin',
})

describe('S1-RK6: target route + method mutating probe binding', () => {
  const owner = { handle: 'owner_a', role: 'owner', tenant: 'tenant-a', token: 'cf09-owner-a' }
  const memberB = { handle: 'member_b', role: 'member', tenant: 'tenant-b', token: 'cf09-member-b' }
  const viewerB = { handle: 'viewer_b', role: 'viewer', tenant: 'tenant-b', token: 'cf09-viewer-b' }
  const note = {
    id: 'note_q3plan',
    title: 'Quarterly plan',
    content: 'Draft agenda for the planning review',
  }
  const setupWrite = (i: number) =>
    rte('setup_note', 'probe', 'POST', '/api/notes', 201, memberB, i, {
      requestJson: { title: note.title, content: note.content },
      ...json({ ...note, owner: memberB.handle }),
    })
  const invoice = {
    id: 'inv_victim_9',
    tenant_id: 'tenant-a',
    email: 'billing@tenant-a.example',
    amount_cents: 42000,
  }
  const reasonOf = (entries: ReceiptTranscriptEntry[], r: ProofReceipt) =>
    verifyReceipt(r, { entries })
  const NOT_TARGET = 'is not the mutating probe exchange'

  // P0 746df26ae92d: the oracles evaluate the FIRST cited write, so a later target-matching write cannot rebind the gate.
  it('FP: a cited write ahead of the target write stays the bound probe and fails the target gate', () => {
    const entries = [
      setupWrite(0),
      rte('prb', 'probe', 'PATCH', '/api/notes/note_q3plan', 200, memberB, 1, {
        requestJson: { pinned: true },
        ...json({ ...note, pinned: true }),
      }),
    ]
    const v = reasonOf(
      entries,
      receiptOf('bola', 'PATCH', '/api/notes/note_q3plan', ['setup_note', 'prb']),
    )
    assert.equal(v.confirmed, false)
    assert.ok(v.reason.includes(NOT_TARGET), v.reason)
  })

  it('FP twin: a GET target cited with an unrelated mutating probe stays rejected at the target gate', () => {
    const entries = [
      rte('entitled', 'control', 'GET', '/api/invoices/inv_victim_9', 200, owner, 0, json(invoice)),
      rte(
        'denied',
        'control',
        'GET',
        '/api/invoices/inv_victim_9',
        403,
        viewerB,
        1,
        json({ error: 'forbidden' }),
      ),
      setupWrite(2),
      rte('prb', 'probe', 'GET', '/api/invoices/inv_victim_9', 200, memberB, 3, json(invoice)),
    ]
    const v = reasonOf(
      entries,
      receiptOf(
        'bola',
        'GET',
        '/api/invoices/inv_victim_9',
        entries.map(e => e.exchangeId),
      ),
    )
    assert.equal(v.confirmed, false)
    assert.ok(v.reason.includes(NOT_TARGET), v.reason)
  })
})

describe('L7-Row7: anon login-redirect auth_bypass control', () => {
  const ROUTE = '/api/admin/report-export'
  const rows = { rows: [{ id: 'rpt-311', owner: 'ops@tenant-a.example', total: 14 }] }
  const member = { handle: 'member_a', role: 'member', tenant: 'tenant-a', token: 'cf09-member-a' }
  function verdict(
    ctrlStatus: number,
    ctrlActor: typeof member | null,
    wall: Record<string, string> = LOGIN_WALL,
  ) {
    const ctl = rte('ctl', 'control', 'POST', ROUTE, ctrlStatus, ctrlActor, 0, {
      requestJson: { view: 'full', page: 1 },
      ...(ctrlStatus === 302
        ? { responseHeaders: wall, body: '' }
        : json({ error: ctrlStatus === 401 ? 'authentication_required' : 'forbidden' })),
    })
    const prb = rte('prb', 'probe', 'POST', ROUTE, 200, ctrlActor, 1, {
      requestJson: { view: 'full', page: 1, mode: 'elevated' },
      ...json(rows),
    })
    for (const e of [ctl, prb])
      e.step.requestHeaders = { ...e.step.requestHeaders, 'content-type': 'application/json' }
    return verifyWithOwnerEvidence(receiptOf('auth_bypass', 'POST', ROUTE, ['ctl', 'prb']), {
      entries: [ctl, prb],
    })
  }

  it('TP: a body differential past an anon 302 login wall confirms like the 401 twin', () => {
    assert.equal(verdict(401, null).confirmed, true, verdict(401, null).reason)
    const v = verdict(302, null)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('FP twins: a forbidden control or an authenticated login redirect with a body differential stays rejected', () => {
    assert.equal(verdict(403, null).confirmed, false)
    assert.equal(verdict(302, member).confirmed, false)
  })

  it('FP twin: an anon 302 to a page no auth-redirect grammar names is no login wall', () => {
    const v = verdict(302, null, { location: '/welcome/gate', 'content-type': 'text/html' })
    assert.equal(v.confirmed, false, v.reason)
  })
})
