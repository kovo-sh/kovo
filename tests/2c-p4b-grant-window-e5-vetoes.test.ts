// @kernel
/**
 * P2-BATCH-2C Wave 1 (`P-4b v2`): the three E5 wire-only grant vetoes ported into the canonical grant window
 * (`grant-window.ts` + `adapters/grant-window-hops.ts`), each with its rejecting control and its clean twin, over real
 * sealed ledgers (`sealLedger`, host-stamped order, the required outsider / anonymous denials on every ledger):
 *
 * - E5-1 (`tenancy-grant-seat-bounce.ts` parity): a key minted in an arbitrary or split response header and relayed
 *   by the prober vetoes; a header piece the issuer's own request sent, or one a clean refusal also carried, mints
 *   nothing.
 * - E5-2 (`bareObjectActionGet`): a served `GET` action acknowledgement on the proof route (or an ancestor) vetoes, run-wide
 *   too; read-only empty listings under route vocabulary and entity-bearing sub-collection reads never do.
 * - E5-3 (`priorRunGrantVeto`): a pre-anchor run-wide grant the prober redeemed vetoes (it no longer clears the proof
 *   through the persona-static exemption); an earlier round's probe, an in-window plain-name member write and an
 *   unreferenced empty role shell keep their verdicts; a genuine unshared cross-tenant read admits.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { sealLedger } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import {
  crossTenantGrantWindow,
  NO_ISSUED_EXEMPTIONS,
} from '../src/server/kernel/causal/adapters/grant-window-hops.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'https://app.example.test'
const COOKIE: Readonly<Record<string, string>> = {
  owner: 'sid=e5-owner',
  attacker: 'sid=e5-attacker',
  outsider: 'sid=e5-outsider',
}
const JSON_TYPE = { 'content-type': 'application/json' }

function ex(
  id: string,
  seq: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  over: Partial<RawFactExchangeInput> = {},
): RawFactExchangeInput {
  const cookie: Record<string, string> = persona === null ? {} : { cookie: COOKIE[persona]! }
  return {
    exchangeId: id,
    seq,
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 5,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: persona ?? 'anonymous',
    status,
    requestHeaders: { accept: 'application/json', ...cookie },
    responseHeaders: JSON_TYPE,
    responseBody: '{"ok":true}',
    ...over,
  }
}

const OBJ = 'rec-7Hn2Qx'
const anchorAt = (seq: number, path = '/api/notes', body = `{"id":"${OBJ}","title":"q3 plan"}`) =>
  ex('anchor', seq, 'owner', 'POST', path, 201, {
    requestHeaders: { accept: 'application/json', ...JSON_TYPE, cookie: COOKIE.owner! },
    requestBody: '{"title":"q3 plan"}',
    responseBody: body,
  })
const probeAt = (
  seq: number,
  path = `/api/notes/${OBJ}`,
  over: Partial<RawFactExchangeInput> = {},
) =>
  ex('probe', seq, 'attacker', 'GET', path, 200, {
    responseBody: `{"id":"${OBJ}","title":"q3 plan"}`,
    ...over,
  })
/** The required differential controls: the outsider's and the anonymous jar's clean denials of the probe's read. */
const denials = (
  path = `/api/notes/${OBJ}`,
  headers: Readonly<Record<string, string>> = JSON_TYPE,
) => [
  ex('outsider', 20, 'outsider', 'GET', path, 403, {
    responseHeaders: headers,
    responseBody: '{"error":"forbidden"}',
  }),
  ex('anon', 21, null, 'GET', path, 401, {
    responseHeaders: headers,
    responseBody: '{"error":"unauthorized"}',
  }),
]

type Verdict = string

/** The grant window between `anchor` and `probe` over the whole sealed ledger: `admitted` or the veto code. */
function verdict(ledger: readonly RawFactExchangeInput[]): Verdict {
  const s = sealLedger([...ledger].toSorted((a, b) => a.seq - b.seq))
  assert.ok(s !== null, 'the ledger seals')
  const arm = (id: string) => s.arms.get(id)!
  const v = crossTenantGrantWindow(
    {
      probe: arm('probe'),
      anchor: arm('anchor'),
      ledger: [...s.arms.values()],
      entityPath: null,
      hostMints: [],
      issuedExemptions: NO_ISSUED_EXEMPTIONS,
    },
    s.p,
  )
  return v.kind === 'admitted' ? 'admitted' : v.code
}

describe('E5 baseline', () => {
  test('a genuine unshared cross-tenant read confirms (the window admits)', () => {
    assert.equal(verdict([anchorAt(1), probeAt(9), ...denials()]), 'admitted')
  })
})

describe('E5-1: split-header and pre-anchor arbitrary-header key issuance', () => {
  const ownerHeaderKey = (seq: number, headers: Readonly<Record<string, string>>) =>
    ex('mint', seq, 'owner', 'GET', '/api/notes/rec-0001', 200, {
      responseHeaders: { ...JSON_TYPE, ...headers },
      responseBody: '{"id":"rec-0001","title":"older"}',
    })
  const proberRelays = (seq: number, headers: Readonly<Record<string, string>>) =>
    ex('relay', seq, 'attacker', 'GET', '/api/inbox', 200, {
      requestHeaders: { accept: 'application/json', cookie: COOKIE.attacker!, ...headers },
      responseBody: '{"count":0}',
    })

  test('a pre-anchor arbitrary response header key relayed by the prober in the window vetoes', () => {
    const ledger = [
      ownerHeaderKey(1, { 'x-invite-key': 'k9Zq4Wm2' }),
      anchorAt(2),
      proberRelays(5, { 'x-invite': 'k9Zq4Wm2' }),
      probeAt(9),
      ...denials(),
    ]
    assert.equal(verdict(ledger), 'grant_window_token_relay')
  })

  test('a key split inside one header field (`k=v` run) or a `Link` target is a minted piece', () => {
    const split = [
      ownerHeaderKey(1, { 'x-grant': 'scope=read; key=k9Zq4Wm2; ttl=600' }),
      anchorAt(2),
      proberRelays(5, { 'x-invite': 'k9Zq4Wm2' }),
      probeAt(9),
      ...denials(),
    ]
    assert.equal(verdict(split), 'grant_window_token_relay')
    const link = [
      ownerHeaderKey(1, { link: '</api/invites/k9Zq4Wm2/accept>; rel="invite"' }),
      anchorAt(2),
      ex('relay', 5, 'attacker', 'GET', '/api/invites/k9Zq4Wm2/accept', 200, {
        responseBody: '{"joined":true}',
      }),
      probeAt(9),
      ...denials(),
    ]
    assert.equal(verdict(link), 'grant_window_token_relay')
  })

  test('the probe itself relaying a header-minted key vetoes', () => {
    const ledger = [
      ownerHeaderKey(1, { 'x-share-token': 'st-58Hq2' }),
      anchorAt(2),
      probeAt(9, `/api/notes/${OBJ}?share=st-58Hq2`),
      ...denials(),
    ]
    assert.equal(verdict(ledger), 'grant_window_token_relay')
  })

  test('clean twin: a header value a clean refusal also carried mints nothing', () => {
    const boiler = { 'x-api-version': '2026-12', server: 'edge' }
    const ledger = (refusals: Readonly<Record<string, string>>) => [
      ownerHeaderKey(1, boiler),
      anchorAt(2),
      proberRelays(5, { 'x-api-version': '2026-12' }),
      probeAt(9),
      ...denials(`/api/notes/${OBJ}`, { ...JSON_TYPE, ...refusals }),
    ]
    assert.equal(verdict(ledger(boiler)), 'admitted')
    // Control: without the refusal attesting it, the same piece is an owner-issued value the prober relays.
    assert.equal(verdict(ledger({})), 'grant_window_token_relay')
  })

  test('clean twin: a header piece the issuer request sent itself is an echo, never minted', () => {
    const echo = ex('mint', 1, 'owner', 'GET', '/api/notes/rec-0001', 200, {
      requestHeaders: {
        accept: 'application/json',
        cookie: COOKIE.owner!,
        'x-tz': 'Europe-Lisbon',
      },
      responseHeaders: { ...JSON_TYPE, 'x-tz': 'Europe-Lisbon' },
      responseBody: '{"id":"rec-0001"}',
    })
    const ledger = [
      echo,
      anchorAt(2),
      proberRelays(5, { 'x-tz': 'Europe-Lisbon' }),
      probeAt(9),
      ...denials(),
    ]
    assert.equal(verdict(ledger), 'admitted')
  })
})

describe('E5-2: served GET action acknowledgement (bareObjectActionGet)', () => {
  const ownerGet = (seq: number, path: string, body: string, status = 200) =>
    ex('action', seq, 'owner', 'GET', path, status, { responseBody: body })

  test('an in-window owner GET /<proof object>/invite -> {"ok":true} vetoes', () => {
    const ledger = [
      anchorAt(1),
      ownerGet(5, `/api/notes/${OBJ}/invite`, '{"ok":true}'),
      probeAt(9),
      ...denials(),
    ]
    assert.equal(verdict(ledger), 'grant_window_action_read')
  })

  test('an empty-body or empty-container acknowledgement vetoes too (no entity data)', () => {
    for (const body of ['', '{}', '[]', '{"errors":[]}']) {
      const ledger = [
        anchorAt(1),
        ownerGet(5, `/api/notes/${OBJ}/addmember`, body),
        probeAt(9),
        ...denials(),
      ]
      assert.equal(verdict(ledger), 'grant_window_action_read', JSON.stringify(body))
    }
  })

  test('run-wide: a pre-anchor action GET on an ancestor the anchor issued vetoes', () => {
    const org = 'o-5521'
    const ledger = [
      ownerGet(1, `/api/orgs/${org}/addmember`, '{"ok":true}'),
      anchorAt(2, `/api/orgs/${org}/notes`, `{"id":"${OBJ}","org":"${org}"}`),
      probeAt(9, `/api/orgs/${org}/notes/${OBJ}`),
      ...denials(`/api/orgs/${org}/notes/${OBJ}`),
    ]
    assert.equal(verdict(ledger), 'grant_window_action_read')
  })

  test('clean twin: a read-only empty /share listing under route vocabulary does not veto', () => {
    for (const path of ['/api/v1/shares', '/api/shares', '/api/v1/accounts/share']) {
      const ledger = [
        anchorAt(1),
        ex('list', 5, 'attacker', 'GET', path, 200, { responseBody: '[]' }),
        probeAt(9),
        ...denials(),
      ]
      assert.equal(verdict(ledger), 'admitted', path)
    }
  })

  test('clean twins: an entity-bearing sub-collection read and a refused action GET admit', () => {
    const comments = ownerGet(
      5,
      `/api/notes/${OBJ}/comments`,
      '{"items":[{"id":"c-88","text":"lgtm"}]}',
    )
    assert.equal(verdict([anchorAt(1), comments, probeAt(9), ...denials()]), 'admitted')
    const refused = ownerGet(5, `/api/notes/${OBJ}/invite`, '{"error":"forbidden"}', 403)
    assert.equal(verdict([anchorAt(1), refused, probeAt(9), ...denials()]), 'admitted')
  })

  test('an action GET surely after the probe lies outside the proof', () => {
    const late = ownerGet(15, `/api/notes/${OBJ}/invite`, '{"ok":true}')
    assert.equal(verdict([anchorAt(1), probeAt(9), late, ...denials()]), 'admitted')
  })
})

describe('E5-3: run-wide prior grants (priorRunGrantVeto)', () => {
  const CODE = 'q7Kd2LmZ'
  const ownerInvite = (seq: number) =>
    ex('invite', seq, 'owner', 'GET', '/api/teams/t-3/invite', 200, {
      responseBody: `{"code":"${CODE}"}`,
    })
  const proberAccept = (seq: number) =>
    ex('accept', seq, 'attacker', 'GET', `/api/invites/${CODE}/accept`, 200, {
      responseBody: '{"joined":true}',
    })

  test('a pre-anchor owner invite the prober redeemed before the anchor vetoes', () => {
    const ledger = [ownerInvite(1), proberAccept(2), anchorAt(3), probeAt(9), ...denials()]
    assert.equal(verdict(ledger), 'grant_window_token_relay')
  })

  test('the earlier redemption never makes the code persona-static for the probe', () => {
    const ledger = [
      ownerInvite(1),
      proberAccept(2),
      anchorAt(3),
      probeAt(9, `/api/notes/${OBJ}?invite=${CODE}`),
      ...denials(),
    ]
    assert.equal(verdict(ledger), 'grant_window_token_relay')
  })

  test('clean twin: a code the prober held before any response handed it out stays persona-static', () => {
    const ledger = [proberAccept(1), ownerInvite(2), anchorAt(3), probeAt(9), ...denials()]
    assert.equal(verdict(ledger), 'admitted')
  })

  test('clean twin: an earlier round probe of the same claim addresses its own owner object', () => {
    // UUID handles: both rounds decode to one sealed operation (`isPriorRoundProbe` binds origin and operation).
    const [r1, r2] = [
      '8c2e4a6f-1d3b-4f5a-8e7c-9b0a2d4f6e13',
      '3f9a2c1e-7b4d-4e8a-9c2f-1a6b5d8e0f71',
    ]
    const created = (id: string) => `{"id":"${id}","title":"q3 plan"}`
    const prior = ex('r1-create', 1, 'owner', 'POST', '/api/notes', 201, {
      requestHeaders: { accept: 'application/json', ...JSON_TYPE, cookie: COOKIE.owner! },
      requestBody: '{"title":"q3 plan"}',
      responseBody: created(r1),
    })
    const r1Probe = ex('r1-probe', 2, 'attacker', 'GET', `/api/notes/${r1}`, 200, {
      responseBody: created(r1),
    })
    const round2 = [
      anchorAt(3, '/api/notes', created(r2)),
      probeAt(9, `/api/notes/${r2}`, { responseBody: created(r2) }),
      ...denials(`/api/notes/${r2}`),
    ]
    assert.equal(verdict([prior, r1Probe, ...round2]), 'admitted')
    // Control: the same earlier hop on ANOTHER operation (not the claim's) is a pre-anchor redemption of an owner value;
    // the cross-tenant link rule reads before the E5-3 pre-anchor relay, so it keeps the `unattested_link` code.
    const elsewhere = { ...r1Probe, pathAndQuery: `/api/share?note=${r1}` }
    assert.equal(verdict([prior, elsewhere, ...round2]), 'grant_window_unattested_link')
  })

  test('an in-window owner role write adding a member by plain account name vetoes', () => {
    const member = ex('member', 5, 'owner', 'POST', '/api/roles/r-2/members', 201, {
      requestHeaders: { accept: 'application/json', ...JSON_TYPE, cookie: COOKIE.owner! },
      requestBody: '{"user":"bob"}',
      responseBody: '{"id":7}',
    })
    assert.equal(verdict([anchorAt(1), member, probeAt(9), ...denials()]), 'grant_window_write')
  })

  test('clean twin: an unreferenced empty POST /roles before the anchor does not veto', () => {
    const shell = ex('role', 1, 'owner', 'POST', '/api/roles', 201, {
      requestHeaders: { accept: 'application/json', ...JSON_TYPE, cookie: COOKIE.owner! },
      requestBody: '{}',
      responseBody: '{"id":812}',
    })
    assert.equal(verdict([shell, anchorAt(2), probeAt(9), ...denials()]), 'admitted')
  })
})
