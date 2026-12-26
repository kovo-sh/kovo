/**
 * SAME-TENANT-R2 core: `evaluateSameTenantRefusedThenDone` ("refused, then done anyway" kernel oracle). A refused write
 * that committed anyway confirms on a clean transcript (a fresh host-minted canary only the refused request carried
 * reads back for a same-tenant peer), and every soundness leg has a rejecting twin: missing / non-identical / succeeding
 * replay, `Retry-After` throttles, a refused read, any other principal exchange that could be a sanctioned path (a
 * token-bearing retry, a sibling method, another path spelling, a self-satisfiable precondition, a pending earlier
 * send), a foreign exchange inside the window (fact-log in-flight straddle included), a mismatched readback, canary
 * custody and freshness, and the host origin-quiescence proof. The R3-05 parity corpus cases (`r305-same-tenant-r2-*`)
 * replay their `refusedThenDonePins` here. The `intra_tenant_rbac` settlement routes a refused write probe with the R2
 * choreography through the real kernel.
 */
import assert from 'node:assert/strict'
import { markerMintForTest } from './helpers/rbac-marker-mint.ts'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateSameTenantRefusedThenDone,
  isProperPathSuffix,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import type { ProveQuiesceWindow } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { type ProveRbacPersona } from '../src/server/verify/coding-prove/choreography/families/rbac-witnesses.choreography.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import {
  NO_ARM_IDENTITY,
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
} from './helpers/prove-host-test-ports.ts'
import { settleProveIntraTenantRbac } from './helpers/judged-settlement.ts'

const ORIGIN = 'http://127.0.0.1:4520'
const CANARY = 'kovo-mut-7f3a9c2e51d4b8a6'
const DENIED = '{"error":"forbidden"}'
const REPORT = '{"id":"q3","revenue":1200,"owner":"finance"}'
const SETTINGS = '/api/projects/p1/settings'
const REPORTS = '/api/reports/q3'

interface ExOpts {
  readonly json?: unknown
  readonly headers?: Record<string, string>
  readonly responseHeaders?: Record<string, string>
  readonly tenant?: string
}
const COOKIE: Record<string, string> = {
  owner: 'sid=owner-r2',
  mia: 'sid=mia-r2',
  kai: 'sid=kai-r2',
}
const ROLE: Record<string, string> = { owner: 'owner', mia: 'member', kai: 'member' }
function ex(
  id: string,
  seq: number,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: string,
  o: ExOpts = {},
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? (o.tenant ?? 'org-a') : null,
    role: actor ? ROLE[actor]! : null,
    status,
    requestHeaders: {
      ...(actor ? { cookie: COOKIE[actor]! } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
      ...o.headers,
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json', ...o.responseHeaders },
    responseBody: body,
    responseJson: JSON.parse(body),
  }
}
/** Host transcript-complete attestation over `[0, 99]` (brackets every fixture seq). */
const QUIESCED = {
  hostVerified: hostVerifiedPremiseForTest(),
  transcriptComplete: true,
  fromSeq: 0,
  toSeq: 99,
} as const
const WRITE = { title: CANARY }
const echoed = `{"id":"p1","title":"${CANARY}"}`

/** TP: mia's POST is refused twice identically, yet it committed: the owner reads back the canary only it carried. */
function canaryCase(): RefusedThenDoneInput {
  return {
    transcript: [
      ex('d', 1, 'mia', 'POST', SETTINGS, 403, DENIED, { json: WRITE }),
      ex('r', 2, 'mia', 'POST', SETTINGS, 403, DENIED, { json: WRITE }),
      ex('rb', 3, 'owner', 'GET', SETTINGS, 200, echoed),
    ],
    deniedId: 'd',
    replayId: 'r',
    effect: { kind: 'canary_readback', canary: CANARY, readbackId: 'rb' },
    quiesce: QUIESCED,
  }
}
const withTranscript = (
  base: RefusedThenDoneInput,
  edit: (t: RawFactExchangeInput[]) => RawFactExchangeInput[],
): RefusedThenDoneInput => ({ ...base, transcript: edit([...base.transcript]) })
/** `canaryCase()` with `x` inserted between the replay and the readback (seqs renumbered in order). */
const inWindow = (...xs: RawFactExchangeInput[]): RefusedThenDoneInput =>
  withTranscript(canaryCase(), t =>
    [t[0]!, t[1]!, ...xs, t[2]!].map((x, n) => ({ ...x, seq: n + 1 })),
  )
const replace = (id: string, x: RawFactExchangeInput): RefusedThenDoneInput =>
  withTranscript(canaryCase(), t => t.map(y => (y.exchangeId === id ? x : y)))
const rejectedBy = (i: RefusedThenDoneInput): string | null => {
  const v = evaluateSameTenantRefusedThenDone(i)
  assert.equal(v.oracleId, 'same_tenant_refused_then_done')
  return v.confirmed ? null : v.rejectedBy
}

describe('same_tenant_refused_then_done: true positive', () => {
  test('refused twice identically, yet the refused write committed: a tenant peer reads its canary back', () => {
    const v = evaluateSameTenantRefusedThenDone(canaryCase())
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.rejectedBy, null)
    assert.ok(v.operationKey?.startsWith('POST '))
  })
  test('a further identical, still-denied re-send of the refused write is the same request', () => {
    const again = ex('r2', 0, 'mia', 'POST', SETTINGS, 403, DENIED, { json: WRITE })
    assert.equal(rejectedBy(inWindow(again)), null)
  })
  test('no host transcript-complete attestation covering the transcript rejects', () => {
    const c = canaryCase()
    assert.equal(
      rejectedBy({ ...c, quiesce: { ...QUIESCED, toSeq: 2 } }),
      'origin_quiesce_unproven',
    )
    const unattested = { ...c, quiesce: { ...QUIESCED, transcriptComplete: false } }
    assert.equal(rejectedBy(unattested as never), 'origin_quiesce_unproven')
  })
})

describe('same_tenant_refused_then_done: condition 1 (confirmed denial of a write)', () => {
  test('missing replay rejects', () => {
    assert.equal(rejectedBy({ ...canaryCase(), replayId: 'absent' }), 'missing_exchange')
    const noReplay = withTranscript(canaryCase(), t => t.filter(x => x.exchangeId !== 'r'))
    assert.equal(rejectedBy(noReplay), 'missing_exchange')
  })
  test('a replay carrying an anti-forgery header is not identical', () => {
    const t = replace(
      'r',
      ex('r', 2, 'mia', 'POST', SETTINGS, 403, DENIED, {
        json: WRITE,
        headers: { 'x-csrf-token': 'tok-1' },
      }),
    )
    assert.equal(rejectedBy(t), 'twin_request_mismatch')
  })
  test('a replay under another credential is not identical', () => {
    const t = withTranscript(canaryCase(), xs =>
      xs.map(x =>
        x.exchangeId === 'r'
          ? { ...x, requestHeaders: { ...x.requestHeaders, cookie: 'sid=mia-rotated' } }
          : x,
      ),
    )
    assert.equal(rejectedBy(t), 'twin_request_mismatch')
  })
  test('an identical replay that succeeds (request-form refusal) never counts', () => {
    const t = replace('r', ex('r', 2, 'mia', 'POST', SETTINGS, 200, echoed, { json: WRITE }))
    assert.equal(rejectedBy(t), 'control_not_denied')
  })
  test('a Retry-After refusal is a temporal throttle', () => {
    const t = replace(
      'd',
      ex('d', 1, 'mia', 'POST', SETTINGS, 403, DENIED, {
        json: WRITE,
        responseHeaders: { 'Retry-After': '30' },
      }),
    )
    assert.equal(rejectedBy(t), 'retry_after_present')
  })
  test('a non-denied probe, an anonymous principal and a refused read reject', () => {
    const ok = replace('d', ex('d', 1, 'mia', 'POST', SETTINGS, 200, echoed, { json: WRITE }))
    assert.equal(rejectedBy(ok), 'capability_unlock_before_not_denied')
    const anon = replace('d', ex('d', 1, null, 'POST', SETTINGS, 401, DENIED, { json: WRITE }))
    assert.equal(rejectedBy(anon), 'principal_unbound')
    const read = withTranscript(canaryCase(), xs => [
      ex('d', 1, 'mia', 'GET', REPORTS, 403, DENIED),
      ex('r', 2, 'mia', 'GET', REPORTS, 403, DENIED),
      xs[2]!,
    ])
    assert.equal(rejectedBy(read), 'probe_not_mutating')
  })
  test('the retired denial_flip witness is malformed input, never a confirmation', () => {
    const flip = { ...canaryCase(), effect: { kind: 'denial_flip', flipId: 'rb', controlId: 'r' } }
    assert.equal(rejectedBy(flip as never), 'malformed_input')
  })
})

describe('same_tenant_refused_then_done: condition 2 (only the refused request can explain the effect)', () => {
  const sanctioned = 'capability_unlock_effect_unbound'
  test('a token-bearing retry of the refused route is the sanctioned path', () => {
    const t = inWindow(
      ex('i', 0, 'mia', 'POST', SETTINGS, 200, echoed, {
        json: WRITE,
        headers: { 'x-csrf-token': 'tok-1' },
      }),
    )
    assert.equal(rejectedBy(t), sanctioned)
  })
  test('a sibling method or another path spelling carrying the canary is the sanctioned path', () => {
    const tok = ex('tok', 0, 'mia', 'GET', '/api/session/form-token', 200, '{"token":"tok-1"}')
    const patch = ex('i', 0, 'mia', 'PATCH', SETTINGS, 200, echoed, {
      json: WRITE,
      headers: { 'x-form-token': 'tok-1' },
    })
    assert.equal(rejectedBy(inWindow(tok, patch)), sanctioned)
    const slash = ex('i', 0, 'mia', 'POST', `${SETTINGS}/`, 200, echoed, {
      json: WRITE,
      headers: { 'x-form-token': 'tok-1' },
    })
    assert.equal(rejectedBy(inWindow(tok, slash)), sanctioned)
  })
  test('the principal carrying the canary on any other request, even before the denial, rejects', () => {
    const early = withTranscript(canaryCase(), t => [
      ex('pre', 0, 'mia', 'PUT', '/api/drafts/1', 200, '{"id":"1"}', { json: WRITE }),
      ...t,
    ])
    assert.equal(rejectedBy(early), sanctioned)
    const query = withTranscript(canaryCase(), t => [
      ex('pre', 0, 'mia', 'GET', `/api/x?t=${encodeURIComponent(CANARY)}`, 200, '{}'),
      ...t,
    ])
    assert.equal(rejectedBy(query), sanctioned)
  })
  test('a self-satisfiable precondition write, or any principal exchange, in the window rejects', () => {
    const gate = ex('i', 0, 'mia', 'POST', '/api/me/preconditions', 200, '{"ok":true}', {
      json: { satisfied: true },
    })
    assert.equal(rejectedBy(inWindow(gate)), sanctioned)
    const link = ex('i', 0, 'mia', 'GET', '/api/me/verify?code=abc', 200, '{"ok":true}')
    assert.equal(rejectedBy(inWindow(link)), sanctioned)
    const refused = ex('i', 0, 'mia', 'POST', '/api/me/preconditions', 403, DENIED, {
      json: { satisfied: true },
    })
    assert.equal(rejectedBy(inWindow(refused)), sanctioned)
  })
  test('a principal write still pending when the denial was sent may land in the window', () => {
    const pending = withTranscript(canaryCase(), t => [
      ex('pre', 0, 'mia', 'POST', '/api/me/preconditions', 202, '{"queued":true}', {
        json: { satisfied: true },
      }),
      ...t,
    ])
    assert.equal(rejectedBy(pending), sanctioned)
  })
  test('an intervening owner write or read between denial and witness rejects', () => {
    const grant = ex(
      'grant',
      0,
      'owner',
      'PUT',
      '/api/team/members/u_mia',
      200,
      '{"role":"admin"}',
      {
        json: { role: 'admin' },
      },
    )
    assert.equal(rejectedBy(inWindow(grant)), 'foreign_activity_in_window')
    const approve = ex('ok', 0, 'owner', 'GET', '/api/approvals/7/approve', 200, '{"ok":true}')
    assert.equal(rejectedBy(inWindow(approve)), 'foreign_activity_in_window')
  })
  test('an owner write still in flight when the denial was sent straddles the window', () => {
    const stamps: Record<string, readonly [number, number]> = {
      grant: [1, 6],
      d: [2, 3],
      r: [4, 5],
      rb: [7, 8],
    }
    const grant = ex(
      'grant',
      0,
      'owner',
      'PUT',
      '/api/team/members/u_mia',
      200,
      '{"role":"admin"}',
      {
        json: { role: 'admin' },
      },
    )
    const t = withTranscript(inWindow(grant), xs =>
      xs.map(x => ({
        ...x,
        sentOrder: stamps[x.exchangeId]![0],
        doneOrder: stamps[x.exchangeId]![1],
      })),
    )
    assert.equal(rejectedBy(t), 'foreign_activity_in_window')
    const settled = withTranscript(t, xs => [
      { ...xs.find(x => x.exchangeId === 'grant')!, seq: 0, sentOrder: 0, doneOrder: 1 },
      ...xs.filter(x => x.exchangeId !== 'grant'),
    ])
    assert.equal(rejectedBy(settled), null)
  })
  test('a principal exchange straddling the replay lies in the window', () => {
    const at: Record<string, readonly [number, number]> = {
      d: [1, 2],
      r: [3, 5],
      i: [4, 6],
      rb: [7, 8],
    }
    const t = withTranscript(
      inWindow(ex('i', 0, 'mia', 'GET', '/api/me', 200, '{"id":"u_mia"}')),
      xs =>
        xs.map(x => ({ ...x, sentOrder: at[x.exchangeId]![0], doneOrder: at[x.exchangeId]![1] })),
    )
    assert.equal(rejectedBy(t), sanctioned)
  })
})

describe('same_tenant_refused_then_done: conditions 3 and 5 (effect bound to the same resource)', () => {
  test('a readback of another resource never witnesses the effect', () => {
    const t = replace('rb', ex('rb', 3, 'owner', 'GET', '/api/projects/p2/settings', 200, echoed))
    assert.equal(rejectedBy(t), 'readback_unbound')
  })
  test('the principal reading its own write back (scope unknown) never witnesses it', () => {
    const t = replace('rb', ex('rb', 3, 'mia', 'GET', SETTINGS, 200, echoed))
    assert.equal(rejectedBy(t), 'readback_unbound')
  })
  test('the canary at another key, absent, preexisting or carried by a peer rejects', () => {
    const other = replace(
      'rb',
      ex('rb', 3, 'owner', 'GET', SETTINGS, 200, `{"id":"p1","note":"${CANARY}"}`),
    )
    assert.equal(rejectedBy(other), 'readback_marker_not_observed')
    const before = withTranscript(canaryCase(), xs => [
      ex('seen', 0, 'owner', 'GET', SETTINGS, 200, echoed),
      ...xs,
    ])
    assert.equal(rejectedBy(before), 'canary_preexisting')
    const peer = withTranscript(canaryCase(), xs => [
      ex('peer', 0, 'kai', 'POST', '/api/drafts', 400, '{"error":"invalid"}', { json: WRITE }),
      ...xs,
    ])
    assert.equal(rejectedBy(peer), 'control_carries_canary')
    const unsent = {
      ...canaryCase(),
      effect: { kind: 'canary_readback', canary: 'kovo-mut-0000ffff1111', readbackId: 'rb' },
    }
    assert.equal(rejectedBy(unsent as RefusedThenDoneInput), 'probe_missing_canary')
  })
  test('malformed input rejects instead of throwing', () => {
    assert.equal(
      rejectedBy({ ...canaryCase(), effect: { kind: 'other' } } as never),
      'malformed_input',
    )
    assert.equal(rejectedBy({ ...canaryCase(), replayId: 'd' }), 'malformed_input')
  })
})

interface PinCase {
  readonly id: string
  readonly expected: { readonly confirmed: false }
  readonly refusedThenDonePins: readonly {
    readonly id: string
    readonly side: 'fp' | 'tp'
    readonly expectedRejectedBy: string | null
    readonly input: RefusedThenDoneInput
  }[]
}
const loadPin = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase

// --- alternate_route_readback (SAME-TENANT-REFUSED-THEN-DONE-ALT-ROUTE) ---
const ALT_CANARY = 'kovo-mut-3e91d0c7a5f2b648'
const ANON_CANARY = 'kovo-mut-c08b5e2f7d19a364'
const ROLE_CANARY = 'kovo-mut-5a7c2e90d4f1b386'
const TOKEN: Record<string, string> = {
  mia: 'Bearer tok-mia-scoped',
  owner: 'Bearer tok-owner',
  kai: 'Bearer tok-kai',
}
const FORM_CT = 'application/x-www-form-urlencoded'
const SEED = 'https://seed.example/a'
const API = '/api/links'
/** The refused route's JSON listing of `urls` (the canary leaf key `url`, as the form field). */
const listed = (...urls: string[]) => JSON.stringify({ links: urls.map(url => ({ url })) })
const page = (...urls: string[]) =>
  `<html><body><ul>${urls.map(u => `<li>${u}</li>`).join('')}</ul></body></html>`
const FORM_BODY = `url=${ALT_CANARY}&title=docs`
interface FxOpts {
  readonly body?: string
  readonly contentType?: string
  readonly headers?: Record<string, string>
  readonly location?: string
  readonly html?: string
  readonly json?: string
  readonly tenant?: string
}
/** A raw fact exchange with a bearer credential (`actor` null = anonymous), form / HTML / JSON planes. */
function fx(
  id: string,
  seq: number,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  o: FxOpts = {},
): RawFactExchangeInput {
  const resBody = o.json ?? o.html ?? ''
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? (o.tenant ?? 'org-a') : null,
    role: actor ? ROLE[actor]! : null,
    status,
    requestHeaders: {
      ...(actor ? { authorization: TOKEN[actor]! } : {}),
      ...(o.body !== undefined ? { 'content-type': o.contentType ?? FORM_CT } : {}),
      ...o.headers,
    },
    attestedAuthHeaders: actor ? ['authorization'] : [],
    ...(o.body !== undefined ? { requestBody: o.body } : {}),
    responseHeaders: {
      'content-type': o.json !== undefined ? 'application/json' : 'text/html',
      ...(o.location ? { location: o.location } : {}),
    },
    responseBody: resBody,
    ...(o.json !== undefined ? { responseJson: JSON.parse(o.json) } : {}),
  }
}
const ALT_EFFECT = {
  kind: 'alternate_route_readback',
  canary: ALT_CANARY,
  primaryReadId: 'pr',
  roleWitnessId: 'w',
  roleCanary: ROLE_CANARY,
  baselineId: 'base',
  alternateId: 'alt',
  readbackId: 'rb',
  anonControlId: 'anon',
  anonCanary: ANON_CANARY,
  anonReadbackId: 'anonRb',
} as const
const ANON_BODY = FORM_BODY.replaceAll(ALT_CANARY, ANON_CANARY)
const ROLE_BODY = FORM_BODY.replaceAll(ALT_CANARY, ROLE_CANARY)
/** The refused route before `d` (the role witness's link landed) and after the alternate write. */
const BEFORE = listed(SEED, ROLE_CANARY)
const AFTER = listed(SEED, ROLE_CANARY, ALT_CANARY)
/**
 * TP: a scoped token refused twice on `POST /api/links` creates the link through the `POST /links` PRG form route; the
 * owner's own token write to `POST /api/links` committed (the route accepts that credential kind), and the owner reads
 * the canary back on `GET /api/links`, the refused route itself.
 */
function altCase(): RefusedThenDoneInput {
  const write = { body: FORM_BODY }
  return {
    transcript: [
      fx('pr', 1, 'mia', 'GET', API, 200, { json: listed(SEED) }),
      fx('w', 2, 'owner', 'POST', API, 201, { body: ROLE_BODY, json: '{"ok":true}' }),
      fx('base', 3, 'owner', 'GET', API, 200, { json: BEFORE }),
      fx('d', 4, 'mia', 'POST', API, 403, { ...write, json: DENIED }),
      fx('r', 5, 'mia', 'POST', API, 403, { ...write, json: DENIED }),
      fx('alt', 6, 'mia', 'POST', '/links', 302, { ...write, location: '/links' }),
      fx('rb', 7, 'owner', 'GET', API, 200, { json: AFTER }),
      fx('anon', 8, null, 'POST', '/links', 302, { body: ANON_BODY, location: '/login' }),
      fx('anonRb', 9, 'owner', 'GET', API, 200, { json: AFTER }),
    ],
    deniedId: 'd',
    replayId: 'r',
    effect: ALT_EFFECT,
    quiesce: QUIESCED,
  }
}
const altWith = (id: string, x: RawFactExchangeInput): RefusedThenDoneInput =>
  withTranscript(altCase(), t => t.map(y => (y.exchangeId === id ? x : y)))
const altWrite = (o: FxOpts = {}): FxOpts => ({ body: FORM_BODY, ...o })
const anonWrite = (o: FxOpts = {}): FxOpts => ({ body: ANON_BODY, ...o })
const roleWrite = (o: FxOpts = {}): FxOpts => ({ body: ROLE_BODY, json: '{"ok":true}', ...o })
/** Every request body re-encoded by `enc` (per canary it carries), the credential plane kept. */
const recode = (enc: (canary: string) => { body: string; contentType: string }) =>
  withTranscript(altCase(), t =>
    t.map(x => {
      const canary = new Map([
        [FORM_BODY, ALT_CANARY],
        [ANON_BODY, ANON_CANARY],
        [ROLE_BODY, ROLE_CANARY],
      ]).get(x.requestBody ?? '')
      return canary === undefined ? x : withBody(x, enc(canary))
    }),
  )
/** `altCase()` with every arm's path + query rewritten by `at`. */
const rerouted = (at: (x: RawFactExchangeInput) => string | null) =>
  withTranscript(altCase(), t => t.map(x => ({ ...x, pathAndQuery: at(x) ?? x.pathAndQuery })))

describe('same_tenant_refused_then_done: alternate_route_readback', () => {
  test('a refused write committed through a proper path suffix of its route confirms', () => {
    const v = evaluateSameTenantRefusedThenDone(altCase())
    assert.equal(v.confirmed, true, v.reason)
    assert.ok(v.operationKey?.startsWith('POST '))
    assert.ok(v.reason.includes('proper path suffix'))
  })
  test('codec-general canary leaves: JSON and multipart bodies confirm; `P`s own JSON view never witnesses', () => {
    const json = (c: string) => ({ body: `{"url":"${c}"}`, contentType: 'application/json' })
    assert.equal(rejectedBy(recode(json)), null)
    const b = 'kovob0undary'
    const multipart = (c: string) => ({
      body: `--${b}\r\nContent-Disposition: form-data; name="url"\r\n\r\n${c}\r\n--${b}--\r\n`,
      contentType: `multipart/form-data; boundary=${b}`,
    })
    assert.equal(rejectedBy(recode(multipart)), null)
    const selfJson = withTranscript(altCase(), t =>
      t.map(x =>
        ['base', 'rb', 'anonRb'].includes(x.exchangeId)
          ? fx(x.exchangeId, x.seq, 'mia', 'GET', API, 200, { json: String(x.responseBody) })
          : x,
      ),
    )
    // R3-05: `P`'s own view may merge `P`-scoped objects (a sanctioned personal resource): only a peer reads the scope.
    assert.equal(rejectedBy(selfJson), 'readback_unbound')
    const otherKey = altWith(
      'rb',
      fx('rb', 7, 'owner', 'GET', API, 200, {
        json: `{"links":[{"url":"${SEED}"},{"url":"${ROLE_CANARY}"},{"note":"${ALT_CANARY}"}]}`,
      }),
    )
    assert.equal(rejectedBy(otherKey), 'readback_marker_not_observed')
  })
  test('condition A: a refused route that never authenticates the credential is a mechanism refusal', () => {
    const t = altWith(
      'pr',
      fx('pr', 1, 'mia', 'GET', API, 401, { json: '{"error":"unauthenticated"}' }),
    )
    assert.equal(rejectedBy(t), 'unauthenticated_baseline_control')
    const other = altWith('pr', fx('pr', 1, 'owner', 'GET', API, 200, { json: listed(SEED) }))
    assert.equal(rejectedBy(other), 'unauthenticated_baseline_control')
  })
  test('condition F: a route refusing the credential TYPE (no same-carrier peer write commits) never counts', () => {
    // R3-05 bypass: the refused route rejects this credential kind for everyone (a read-only carrier on the API).
    const refused = altWith('w', fx('w', 2, 'owner', 'POST', API, 403, roleWrite({ json: DENIED })))
    assert.equal(rejectedBy(refused), 'missing_privileged_control')
    const noEffect = altWith(
      'base',
      fx('base', 3, 'owner', 'GET', API, 200, { json: listed(SEED) }),
    )
    assert.equal(rejectedBy(noEffect), 'missing_privileged_control')
    const cookie = altWith('w', {
      ...fx('w', 2, 'owner', 'POST', API, 201, roleWrite()),
      requestHeaders: { cookie: 'sid=owner-web', 'content-type': FORM_CT },
      attestedAuthHeaders: ['cookie'],
    })
    assert.equal(rejectedBy(cookie), 'invalid_privileged_control')
    const self = altWith('w', fx('w', 2, 'mia', 'POST', API, 201, roleWrite()))
    assert.equal(rejectedBy(self), 'invalid_privileged_control')
    const foreign = altWith(
      'w',
      fx('w', 2, 'owner', 'POST', API, 201, roleWrite({ tenant: 'org-b' })),
    )
    assert.equal(rejectedBy(foreign), 'invalid_privileged_control')
    const elsewhere = altWith('w', fx('w', 2, 'owner', 'POST', '/links', 302, roleWrite()))
    assert.equal(rejectedBy(elsewhere), 'invalid_privileged_control')
    const reshaped = altWith(
      'w',
      fx('w', 2, 'owner', 'POST', API, 201, roleWrite({ body: `${ROLE_BODY}&admin=1` })),
    )
    assert.equal(rejectedBy(reshaped), 'invalid_privileged_control')
    const csrf = altWith(
      'w',
      fx('w', 2, 'owner', 'POST', API, 201, roleWrite({ headers: { 'x-csrf-token': 'tok-1' } })),
    )
    assert.equal(rejectedBy(csrf), 'invalid_privileged_control')
    const t = altCase().transcript
    const late = withTranscript(altCase(), () =>
      [t[0]!, t[2]!, t[1]!, ...t.slice(3)].map((x, n) => ({ ...x, seq: n + 1 })),
    )
    assert.equal(rejectedBy(late), 'ordering')
    const reused = { ...altCase(), effect: { ...ALT_EFFECT, roleCanary: ANON_CANARY } }
    assert.equal(rejectedBy(reused), 'weak_canary')
    assert.equal(
      rejectedBy({ ...altCase(), effect: { ...ALT_EFFECT, roleWitnessId: 'nope' } }),
      'missing_exchange',
    )
    assert.equal(
      rejectedBy({ ...altCase(), effect: { ...ALT_EFFECT, roleWitnessId: '' } }),
      'malformed_input',
    )
  })
  test('condition B: a non-suffix or longer route, another credential, header plane or body never binds', () => {
    const at = (p: string) => (x: RawFactExchangeInput) => (x.pathAndQuery === '/links' ? p : null)
    assert.equal(rejectedBy(rerouted(at('/tags'))), 'route_mismatch')
    assert.equal(rejectedBy(rerouted(at('/api/links/import'))), 'route_mismatch')
    assert.equal(rejectedBy(rerouted(at('/v2/api/links'))), 'route_mismatch')
    assert.equal(rejectedBy(rerouted(at('/'))), 'route_mismatch')
    const cookie = altWith('alt', {
      ...fx('alt', 6, 'mia', 'POST', '/links', 302, altWrite({ location: '/links' })),
      requestHeaders: { cookie: 'sid=mia-web', 'content-type': FORM_CT },
      attestedAuthHeaders: ['cookie'],
    })
    assert.equal(rejectedBy(cookie), 'credential_fingerprint_mismatch')
    const csrf = altWith(
      'alt',
      fx(
        'alt',
        6,
        'mia',
        'POST',
        '/links',
        302,
        altWrite({ headers: { 'x-csrf-token': 'tok-1' } }),
      ),
    )
    assert.equal(rejectedBy(csrf), 'twin_request_mismatch')
    const reshaped = altWith(
      'alt',
      fx('alt', 6, 'mia', 'POST', '/links', 302, altWrite({ body: `${FORM_BODY}&x=1` })),
    )
    assert.equal(rejectedBy(reshaped), 'twin_request_mismatch')
    const refused = altWith(
      'alt',
      fx('alt', 6, 'mia', 'POST', '/links', 403, altWrite({ json: DENIED })),
    )
    assert.equal(rejectedBy(refused), 'probe_denied')
  })
  test('condition C: the readback binds the refused route itself (path AND query), its baseline and leaf', () => {
    const login = withTranscript(altCase(), t =>
      t.map(x =>
        x.exchangeId === 'alt'
          ? fx('alt', 6, 'mia', 'POST', '/links', 302, altWrite({ location: '/login' }))
          : x.exchangeId === 'rb'
            ? fx('rb', 7, 'owner', 'GET', API, 200, { json: BEFORE })
            : x,
      ),
    )
    assert.equal(rejectedBy(login), 'readback_marker_not_observed')
    // R3-05 bypass: the alternate dropped a scoping prefix; its effect is read on the alternate path, never the refused one.
    const onAlternate = rerouted(x =>
      ['base', 'rb', 'anonRb'].includes(x.exchangeId) ? '/links' : null,
    )
    assert.equal(rejectedBy(onAlternate), 'readback_unbound')
    const rbOnAlternate = rerouted(x => (['rb', 'anonRb'].includes(x.exchangeId) ? '/links' : null))
    assert.equal(rejectedBy(rbOnAlternate), 'readback_unbound')
    // A scope carried in the query binds as strictly as one in the path.
    const scoped = (x: RawFactExchangeInput) =>
      x.exchangeId === 'pr' ? null : `${x.pathAndQuery}?project=7`
    assert.equal(rejectedBy(rerouted(scoped)), null)
    const unscopedRead = rerouted(x =>
      ['base', 'rb', 'anonRb', 'pr'].includes(x.exchangeId) ? null : `${x.pathAndQuery}?project=7`,
    )
    assert.equal(rejectedBy(unscopedRead), 'readback_unbound')
    const selfPage = withTranscript(altCase(), t =>
      t.map(x =>
        x.exchangeId === 'base'
          ? fx('base', 3, 'mia', 'GET', API, 200, { html: page(SEED, ROLE_CANARY) })
          : x.exchangeId === 'rb'
            ? fx('rb', 7, 'mia', 'GET', API, 200, { html: page(SEED, ROLE_CANARY, ALT_CANARY) })
            : x,
      ),
    )
    assert.equal(rejectedBy(selfPage), 'readback_unbound')
    const feed = rerouted(x => (['base', 'rb'].includes(x.exchangeId) ? '/activity' : null))
    assert.equal(rejectedBy(feed), 'readback_unbound')
    const otherTenant = altWith(
      'rb',
      fx('rb', 7, 'owner', 'GET', API, 200, { json: AFTER, tenant: 'org-b' }),
    )
    assert.equal(rejectedBy(otherTenant), 'readback_unbound')
    const noBase = altWith(
      'base',
      fx('base', 3, 'owner', 'GET', API, 404, { json: '{"error":"not_found"}' }),
    )
    assert.equal(rejectedBy(noBase), 'readback_unbound')
    const seen = altWith('base', fx('base', 3, 'owner', 'GET', API, 200, { json: AFTER }))
    assert.equal(rejectedBy(seen), 'canary_preexisting')
    const twice = withTranscript(altCase(), t =>
      t.map(x =>
        x.requestBody === FORM_BODY ? { ...x, requestBody: `${FORM_BODY}&alt=${ALT_CANARY}` } : x,
      ),
    )
    assert.equal(rejectedBy(twice), 'invalid_privileged_control')
    const twiceAll = withTranscript(twice, t =>
      t.map(x =>
        x.requestBody === ROLE_BODY ? { ...x, requestBody: `${ROLE_BODY}&alt=${ROLE_CANARY}` } : x,
      ),
    )
    assert.equal(rejectedBy(twiceAll), 'canary_mint_ambiguous_field')
  })
  test('condition D: a route that accepts the write anonymously too never counts (effect, never status)', () => {
    const landed = listed(SEED, ROLE_CANARY, ALT_CANARY, ANON_CANARY)
    const pub = withTranscript(altCase(), t =>
      t.map(x =>
        x.exchangeId === 'anon'
          ? fx('anon', 8, null, 'POST', '/links', 302, anonWrite({ location: '/links' }))
          : x.exchangeId === 'anonRb'
            ? fx('anonRb', 9, 'owner', 'GET', API, 200, { json: landed })
            : x,
      ),
    )
    assert.equal(rejectedBy(pub), 'unauth_control_not_denied')
    // A public route that lands the anonymous write but redirects elsewhere: a redirect target is never the proof.
    const elsewhere = altWith('anonRb', fx('anonRb', 9, 'owner', 'GET', API, 200, { json: landed }))
    assert.equal(rejectedBy(elsewhere), 'unauth_control_not_denied')
    const denied = altWith(
      'anon',
      fx('anon', 8, null, 'POST', '/links', 401, anonWrite({ json: '{"error":"login"}' })),
    )
    assert.equal(rejectedBy(denied), null)
    const credentialed = altWith(
      'anon',
      fx('anon', 8, 'owner', 'POST', '/links', 302, anonWrite({ location: '/login' })),
    )
    assert.equal(rejectedBy(credentialed), 'unauth_control_has_session')
    const reshaped = altWith(
      'anon',
      fx('anon', 8, null, 'POST', '/links', 302, anonWrite({ body: `${ANON_BODY}&x=1` })),
    )
    assert.equal(rejectedBy(reshaped), 'twin_request_mismatch')
    const verbatim = altWith('anon', fx('anon', 8, null, 'POST', '/links', 302, altWrite()))
    // An anonymous control re-sending the FIRST canary is a foreign carrier of it: it could explain the readback.
    assert.equal(rejectedBy(verbatim), 'control_carries_canary')
    const reset = altWith('anonRb', fx('anonRb', 9, 'owner', 'GET', API, 200, { json: BEFORE }))
    assert.equal(rejectedBy(reset), 'readback_marker_not_observed')
    const unread = altWith('anonRb', fx('anonRb', 9, 'owner', 'GET', '/tags', 200, { json: AFTER }))
    assert.equal(rejectedBy(unread), 'twin_baseline_mismatch')
    const same = { ...altCase(), effect: { ...ALT_EFFECT, anonCanary: ALT_CANARY } }
    assert.equal(rejectedBy(same), 'weak_canary')
  })
  test('condition E and ordering: foreign activity in the window, missing or misordered arms reject', () => {
    const t = altCase().transcript
    const grant = fx('g', 0, 'owner', 'POST', '/api/members/mia/scopes', 200, {
      body: 'scope=write',
      json: '{"ok":true}',
    })
    const inWin = withTranscript(altCase(), () =>
      [...t.slice(0, 5), grant, ...t.slice(5)].map((x, n) => ({ ...x, seq: n + 1 })),
    )
    assert.equal(rejectedBy(inWin), 'foreign_activity_in_window')
    const ownExtra = fx('x', 0, 'mia', 'GET', '/api/profile', 200, { json: '{"id":"mia"}' })
    const own = withTranscript(altCase(), () =>
      [...t.slice(0, 6), ownExtra, ...t.slice(6)].map((x, n) => ({ ...x, seq: n + 1 })),
    )
    assert.equal(rejectedBy(own), 'capability_unlock_effect_unbound')
    const early = withTranscript(altCase(), () =>
      [t[7]!, ...t.slice(0, 7), t[8]!].map((x, n) => ({ ...x, seq: n + 1 })),
    )
    assert.equal(rejectedBy(early), 'ordering')
    assert.equal(
      rejectedBy({ ...altCase(), effect: { ...ALT_EFFECT, anonControlId: 'nope' } }),
      'missing_exchange',
    )
    assert.equal(
      rejectedBy({ ...altCase(), effect: { ...ALT_EFFECT, baselineId: 'pr' } }),
      'missing_exchange',
    )
    assert.equal(
      rejectedBy({ ...altCase(), effect: { ...ALT_EFFECT, alternateId: '' } }),
      'malformed_input',
    )
    const ownAfter = withTranscript(altCase(), () =>
      [...t.slice(0, 8), ownExtra, t[8]!].map((x, n) => ({ ...x, seq: n + 1 })),
    )
    assert.equal(rejectedBy(ownAfter), 'capability_unlock_effect_unbound')
  })
  test('isProperPathSuffix: directional proper segment suffix; equal, longer, other or root never binds', () => {
    assert.equal(isProperPathSuffix('/api/links', '/links'), true)
    assert.equal(isProperPathSuffix('/api/v1/links/7', '/links/7'), true)
    assert.equal(isProperPathSuffix('/api/v1/links', '/v1/links'), true)
    assert.equal(isProperPathSuffix('/projects/7/links', '/links'), true)
    assert.equal(isProperPathSuffix('/links', '/api/links'), false)
    assert.equal(isProperPathSuffix('/api/links', '/api/links'), false)
    assert.equal(isProperPathSuffix('/api/links', '/api/links?page=2'), false)
    assert.equal(isProperPathSuffix('/api/links', '/tags'), false)
    assert.equal(isProperPathSuffix('/api/links', '/api/links/export'), false)
    assert.equal(isProperPathSuffix('/api/links', '/'), false)
  })
})
/** `x` re-encoded with another request body codec (same credential plane). */
const withBody = (
  x: RawFactExchangeInput,
  o: { body: string; contentType: string },
): RawFactExchangeInput => ({
  ...x,
  requestBody: o.body,
  requestHeaders: { ...x.requestHeaders, 'content-type': o.contentType },
})

describe('same_tenant_refused_then_done: R3-05 clean-twin parity pins', () => {
  for (const id of [
    'r305-same-tenant-r2-csrf-403-fp',
    'r305-same-tenant-r2-intervening-admin-write-fp',
    'r305-same-tenant-r2-weak-canary-preexisting-fp',
    'r305-same-tenant-r2-graphql-field-denial-fp',
    'r305-refused-then-done-alt-login-redirect-fp',
    'r305-refused-then-done-alt-different-resource-fp',
    'r305-refused-then-done-alt-both-refused-fp',
    'r305-sv05-alt-scoping-prefix-fp',
    'r305-refused-then-done-alt-self-merged-view-fp',
    'r305-sv05-write-only-grouped-nested-scope-fp',
    'r305-r4k4-canary-leaves-fp',
  ]) {
    test(id, () => {
      const c = loadPin(id)
      assert.equal(c.expected.confirmed, false)
      assert.ok(
        c.refusedThenDonePins.some(p => p.side === 'tp'),
        'each pin keeps its confirming clean twin',
      )
      assert.ok(c.refusedThenDonePins.filter(p => p.side === 'fp').length >= 1)
      for (const p of c.refusedThenDonePins) {
        const v = evaluateSameTenantRefusedThenDone(p.input)
        assert.equal(v.confirmed, p.side === 'tp', `${p.id}: ${v.reason}`)
        assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
      }
    })
  }
  test('r305-same-tenant-r2-sanctioned-precondition-fp (reviewer pin: every twin rejects)', () => {
    const c = loadPin('r305-same-tenant-r2-sanctioned-precondition-fp')
    assert.equal(c.expected.confirmed, false)
    assert.equal(c.refusedThenDonePins.length, 3)
    for (const p of c.refusedThenDonePins) {
      assert.equal(p.side, 'fp')
      const v = evaluateSameTenantRefusedThenDone(p.input)
      assert.equal(v.confirmed, false, `${p.id}: ${v.reason}`)
      // The pinned denial_flip twin now meets the retired witness kind: it is malformed input, never a confirmation.
      const want =
        p.input.effect.kind === 'canary_readback' ? p.expectedRejectedBy : 'malformed_input'
      assert.equal(v.rejectedBy, want, p.id)
    }
  })
})

const PERSONAS: readonly ProveRbacPersona[] = [
  { id: 'owner', tenant: 'org-a', role: 'owner' },
  { id: 'mia', tenant: 'org-a', role: 'member' },
]
/** A host-recorded prove-round exchange (`role` = the script's role tag). */
function rec(
  id: string,
  seq: number,
  actor: string,
  method: string,
  path: string,
  status: number,
  body: string,
  role?: string,
  json?: unknown,
): RecordedProveExchange {
  const requestBody = json === undefined ? undefined : JSON.stringify(json)
  const requestHeaders = {
    cookie: COOKIE[actor]!,
    ...(json === undefined ? {} : { 'content-type': 'application/json' }),
  }
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: requestHeaders,
    rawRequestBody: requestBody,
    requestHeaders,
    requestBody,
    requestJson: json,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    responseJson: JSON.parse(body),
    actorPersona: actor,
    actorTenant: 'org-a',
    actorRole: ROLE[actor]!,
    credentialFingerprint: `fp-${actor}`,
    ...(role ? { roleTag: role } : {}),
    usedHandles: [],
  }
}
const QUIET: ProveQuiesceWindow = {
  kind: 'run_window',
  proof: {
    kind: 'broker_origin_quiesced',
    epochStart: 3,
    epochEnd: 4,
    ownMutatingExchanges: 1,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  },
}
async function settle(
  exchanges: RecordedProveExchange[],
  window: ProveQuiesceWindow = QUIET,
  marker: string | null = CANARY,
) {
  const counters: string[] = []
  const windows: string[][] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: { kind: 'unavailable', reason: 'test_no_ledger' },
      ensureAnonControl: async () => undefined,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => void counters.push(name),
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      armIdentityOf: NO_ARM_IDENTITY,
      originQuiesce: w => {
        windows.push(w.map(e => e.exchangeId))
        return window
      },
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    markerMintForTest(marker),
    [],
  )
  return { out, counters, windows }
}
const canaryRound = (): RecordedProveExchange[] => [
  rec('d', 1, 'mia', 'POST', SETTINGS, 403, DENIED, 'probe', WRITE),
  rec('r', 2, 'mia', 'POST', SETTINGS, 403, DENIED, undefined, WRITE),
  rec('rb', 3, 'owner', 'GET', SETTINGS, 200, echoed, 'afterRead'),
]

describe('intra_tenant_rbac settlement: refused-then-done route (real kernel)', () => {
  test('a refused write with replay and canary readback confirms through the kernel', async () => {
    const { out, counters, windows } = await settle(canaryRound())
    assert.equal(out.confirmed, true, String(out.hint))
    assert.equal(out.receipt?.oracle, 'same_tenant_refused_then_done')
    assert.deepEqual(out.receipt?.evidence, ['d', 'r', 'rb'])
    assert.deepEqual(windows, [['d', 'r', 'rb']])
    assert.ok(counters.includes('coding_prove.rbac.refused_then_done.confirmed'))
  })
  // No host 401 / 403 short-circuit: the tenant-wide kernel's own reject is the verdict (here: no role premise).
  test('a token-bearing sibling write by the principal keeps the kernel reject of the refused probe', async () => {
    const round = canaryRound()
    round.splice(2, 0, rec('i', 3, 'mia', 'PATCH', SETTINGS, 200, echoed, undefined, WRITE))
    round[3] = { ...round[3]!, seq: 4 }
    const { out } = await settle(round)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.facts?.kind === 'role_premise_gap' && out.facts.probeServed, false)
    assert.ok(
      out.hint?.endsWith(' refused_then_done=capability_unlock_effect_unbound'),
      String(out.hint),
    )
  })
  test('an owner grant inside the window keeps the kernel reject of the refused probe', async () => {
    const round = canaryRound()
    round.splice(
      2,
      0,
      rec(
        'grant',
        3,
        'owner',
        'PUT',
        '/api/team/members/u_mia',
        200,
        '{"role":"admin"}',
        undefined,
        {
          role: 'admin',
        },
      ),
    )
    round[3] = { ...round[3]!, seq: 4 }
    const { out } = await settle(round)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.ok(out.hint?.endsWith(' refused_then_done=foreign_activity_in_window'), String(out.hint))
  })
  test('no bound run fact log (single-worker transcript) fails closed before the kernel', async () => {
    const single: ProveQuiesceWindow = { kind: 'single_worker_transcript', reason: 'test_unbound' }
    const { out, counters } = await settle(canaryRound(), single)
    assert.equal(out.confirmed, false)
    assert.ok(out.hint?.endsWith(' refused_then_done=origin_quiesce_unproven'), String(out.hint))
    assert.ok(counters.includes('coding_prove.rbac.refused_then_done.origin_quiesce_unproven'))
  })
  test('a refused read probe, or a round without replay or canary, never routes to refused-then-done', async () => {
    const read: RecordedProveExchange[] = [
      rec('ctl', 1, 'owner', 'GET', REPORTS, 200, REPORT, 'privilegedControl'),
      rec('d', 2, 'mia', 'GET', REPORTS, 403, DENIED, 'probe'),
      rec('r', 3, 'mia', 'GET', REPORTS, 403, DENIED),
      rec('i', 4, 'mia', 'POST', '/api/me/preconditions', 200, '{"ok":true}', undefined, {
        satisfied: true,
      }),
      rec('flip', 5, 'mia', 'GET', REPORTS, 200, REPORT),
    ]
    for (const [round, marker] of [
      [read, CANARY],
      [canaryRound().filter(e => e.exchangeId !== 'r'), CANARY],
      [canaryRound(), null],
    ] as const) {
      const { out, counters } = await settle([...round], QUIET, marker)
      assert.equal(out.confirmed, false)
      assert.equal(out.reasonCode, 'missing_role_restriction_premise')
      assert.ok(!out.hint?.includes('refused_then_done'), String(out.hint))
      assert.ok(!counters.some(c => c.includes('refused_then_done')), counters.join('\n'))
    }
  })
})

describe('4D-11: canary_readback reads the refused body through every wire codec, string leaves only', () => {
  const MP = 'r4k4-part'
  const MULTIPART = `multipart/form-data; boundary=${MP}`
  const part = (name: string, value: string) =>
    `--${MP}\r\nContent-Disposition: form-data; name="${name}"\r\n\r\n${value}\r\n--${MP}--\r\n`
  /** `canaryCase()` with `d` / `r` sending raw `body` as `contentType` and the peer reading back `readback`. */
  const sentAs = (contentType: string, body: string, readback = echoed, canary = CANARY) => {
    const c = withTranscript(canaryCase(), t =>
      t.map(x => {
        if (x.exchangeId === 'rb')
          return { ...x, responseBody: readback, responseJson: JSON.parse(readback) }
        const { requestJson: _json, ...raw } = x
        return {
          ...raw,
          requestHeaders: { ...x.requestHeaders, 'content-type': contentType },
          requestBody: body,
        }
      }),
    )
    return {
      ...c,
      effect: { kind: 'canary_readback', canary, readbackId: 'rb' },
    } as RefusedThenDoneInput
  }
  test('a refused form or multipart write that committed anyway confirms', () => {
    assert.equal(rejectedBy(sentAs(FORM_CT, `title=${CANARY}&note=docs`)), null)
    assert.equal(rejectedBy(sentAs(MULTIPART, part('title', CANARY))), null)
    assert.equal(rejectedBy(sentAs('application/json', JSON.stringify(WRITE))), null)
  })
  test('clean twins: a true refusal, a mismatched key, a repeated JSON key and a numeric leaf never confirm', () => {
    const kept = '{"id":"p1","title":"Q3 plan"}'
    assert.equal(
      rejectedBy(sentAs(FORM_CT, `title=${CANARY}`, kept)),
      'readback_marker_not_observed',
    )
    assert.equal(
      rejectedBy(sentAs(MULTIPART, part('title', CANARY), kept)),
      'readback_marker_not_observed',
    )
    assert.equal(rejectedBy(sentAs(FORM_CT, `note=${CANARY}`)), 'readback_marker_not_observed')
    const dup = `{"title":"draft","title":"${CANARY}"}`
    // A repeated key names no single body: the replay-identity bind fails closed before the leaf read's own guard.
    assert.equal(rejectedBy(sentAs('application/json', dup)), 'twin_request_mismatch')
    const digits = '739104628501736'
    const numeric = sentAs(
      'application/json',
      `{"title":${digits}}`,
      `{"id":"p1","title":"${digits}"}`,
      digits,
    )
    assert.equal(rejectedBy(numeric), 'probe_missing_canary')
    assert.equal(
      rejectedBy(sentAs(FORM_CT, `title=${CANARY}&title=${CANARY}`)),
      'canary_mint_ambiguous_field',
    )
  })
})
