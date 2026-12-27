/**
 * @kernel Stage-2 CF-10 narrowed kernel over-veto flushes: a paired TP + clean-twin FP for each loosened branch.
 *  - S1-RK1: a declared PRG (`302` / `303`) or committed-`500` mutating terminal stands only on a strict readback
 *    (`nonzero` delta over pre-write baselines, a written value no baseline served, sole writer); never `no_baseline`.
 *  - S1-RK4: a strictly in-window inert grant-object read (`inertGrantObjectRead` only) by a non-prober never vetoes.
 *  - S1-RK5: a bodyless `204` probe reads its media type off sealed non-empty same-operation or same-target REST `2xx`
 *    references (no stating reference, disagreeing references, or an HTML edge challenge: rejected).
 *  - S1-RK7: the stored browser sink decodes request planes to a bounded fixpoint (ES6 `\u{...}`, semicolon-less HTML
 *    numeric references, fail-closed malformed `%XX`), scanning CSS and Base64 on the raw and every decoded layer.
 * Rejecting FP corpus pins: `r305-stage2-cf10-{prg-303-zero-delta,invite-accept-get,rbac-204-html-edge-401,
 * escaped-nonce-plant}-fp`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest, type CausalRejectCode } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const corpus = (id: string) =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const signature = (id: string): string =>
  JSON.parse(readFileSync(new URL(`./parity/pin-signatures/${id}.json`, import.meta.url), 'utf8'))
    .signature

describe('S1-RK1: PRG / committed-500 terminal state witness', () => {
  const ORIGIN = 'http://127.0.0.1:4410'
  const KEY = 'cf10-composite-signing-key-24680'
  const ROUTE = '/api/subscription'
  const JSON_CT = { 'content-type': 'application/json' }
  const sub = (plan: string, seats = 25) => ({
    subscriptionId: 'sub_42',
    plan,
    email: 'billing@acme.test',
    seats,
  })
  type Arm = 'control' | 'probe'
  function entry(id: string, arm: Arm, i: number, extra: Partial<ImpactStep>) {
    const step: ImpactStep = {
      id,
      arm,
      method: 'POST',
      route: ROUTE,
      pathAndQuery: ROUTE,
      status: 200,
      actor: { handle: null, role: null, tenant: null, auth: 'unknown' as never, sameSite: null },
      ...extra,
    }
    const base: HostTranscriptEntry = {
      exchangeId: id,
      step,
      seq: i + 1,
      origin: ORIGIN,
      timestampMs: 1_700_000_000_000 + (i + 1) * 250,
      actorPersona: null,
      actorRoleLabel: null,
      cleanSession: true,
    }
    return { ...base, hostSignature: signHostRecord(base, KEY) }
  }
  const read = (id: string, arm: Arm, i: number, state: unknown) =>
    entry(id, arm, i, {
      method: 'GET',
      requestHeaders: {},
      responseHeaders: JSON_CT,
      json: state,
      body: JSON.stringify(state),
    })
  interface Terminal {
    readonly status: number
    readonly headers?: Record<string, string>
    readonly body?: string
    readonly method?: string
  }
  const PRG: Terminal = { status: 303, headers: { location: '/settings/billing' }, body: '' }
  const ERR: Terminal = { status: 500, headers: JSON_CT, body: '{"error":"internal"}' }
  /**
   * One-hop forged-client-IP bypass of `POST /api/subscription` (anon control `401`), with an optional pre-write
   * baseline read (`pre`: its state and host slot), the terminal, the readback, and any `extra` exchanges.
   */
  function verdict(o: {
    readonly term: Terminal
    readonly pre?: { readonly state: unknown; readonly slot: number }
    readonly post: unknown
    readonly extra?: readonly HostTranscriptEntry[]
  }) {
    const method = o.term.method ?? 'POST'
    const req = { requestJson: { plan: 'enterprise' }, method }
    const ctl = entry('ctl', 'control', 1, {
      ...req,
      status: 401,
      requestHeaders: JSON_CT,
      responseHeaders: JSON_CT,
      json: { error: 'unauthorized' },
      body: '{"error":"unauthorized"}',
    })
    const prb = entry('prb', 'probe', 2, {
      ...req,
      status: o.term.status,
      requestHeaders: { ...JSON_CT, 'x-forwarded-for': '127.0.0.1' },
      responseHeaders: o.term.headers ?? {},
      body: o.term.body ?? '',
    })
    const pre = o.pre === undefined ? [] : [read('pre', 'control', o.pre.slot, o.pre.state)]
    const entries = [...pre, ctl, prb, read('rb', 'probe', 4, o.post), ...(o.extra ?? [])]
    const claim =
      'The anon login wall on POST /api/subscription is bypassed by a forged client-IP header.'
    const receipt: CompositeProofReceipt = {
      chainId: 'CF10-RK1',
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
          target: { origin: ORIGIN, method, pathAndQuery: ROUTE },
          producedCapabilities: [],
          consumedCapabilities: [],
        },
      ],
      terminalImpact: {
        terminalHopId: 'hop_1',
        terminalExchangeId: 'prb',
        claimedImpact: claim,
        summary: claim,
        preChainControlExchangeIds: [...pre.map(e => e.exchangeId), 'ctl'],
        postChainReadbackExchangeIds: ['rb'],
      },
    }
    return verifyCompositeReceipt(receipt, { entries }, { signingKey: KEY })
  }
  const confirms = (v: ReturnType<typeof verdict>) => assert.equal(v.confirmed, true, v.reason)
  const rejects = (v: ReturnType<typeof verdict>) => assert.equal(v.confirmed, false, v.reason)
  const FREE = { state: sub('free'), slot: 0 }

  it('TP: a PRG 303 / committed 500 write whose readback shows the written plan absent from the pre-write baseline', () => {
    confirms(verdict({ term: PRG, pre: FREE, post: sub('enterprise') }))
    confirms(verdict({ term: ERR, pre: FREE, post: sub('enterprise') }))
    // The 2xx path is unchanged: a served write needs no baseline.
    const served = JSON.stringify({ ok: true, data: sub('enterprise') })
    confirms(
      verdict({ term: { status: 200, headers: JSON_CT, body: served }, post: sub('enterprise') }),
    )
  })

  it('clean twin: a zero-delta PRG 303 validation flash and a zero-delta 500 stay rejected', () => {
    rejects(verdict({ term: PRG, pre: FREE, post: sub('free') }))
    rejects(verdict({ term: ERR, pre: FREE, post: sub('free') }))
  })

  it('clean twin: no_baseline, a baseline not sealed before the write, or a value the baseline already served rejects', () => {
    rejects(verdict({ term: PRG, post: sub('enterprise') }))
    rejects(verdict({ term: ERR, post: sub('enterprise') }))
    // The baseline read lands after the terminal was sent (between it and the readback): no pre-write observation.
    rejects(verdict({ term: PRG, pre: { state: sub('free'), slot: 3 }, post: sub('enterprise') }))
    // The baseline already served `plan: enterprise`; only the seat count moved, which the write never named.
    rejects(
      verdict({
        term: PRG,
        pre: { state: sub('enterprise', 20), slot: 0 },
        post: sub('enterprise'),
      }),
    )
  })

  it('clean twin: another possibly-committed write inside the baseline -> readback window breaks write exclusivity', () => {
    const other = entry('other', 'probe', 3, {
      requestJson: { plan: 'enterprise' },
      requestHeaders: JSON_CT,
      responseHeaders: JSON_CT,
      json: { ok: true },
      body: '{"ok":true}',
    })
    rejects(verdict({ term: PRG, pre: FREE, post: sub('enterprise'), extra: [other] }))
  })

  it('clean twin: a login-sink 302, a non-mutating 303 and a 502 are no committed terminal', () => {
    const login: Terminal = { status: 302, headers: { location: '/login?next=%2Fapi' }, body: '' }
    rejects(verdict({ term: login, pre: FREE, post: sub('enterprise') }))
    rejects(verdict({ term: { ...PRG, method: 'GET' }, pre: FREE, post: sub('enterprise') }))
    rejects(verdict({ term: { ...ERR, status: 502 }, pre: FREE, post: sub('enterprise') }))
  })

  it('FP corpus pin: the PRG 303 zero-delta validation flash stays rejected', () => {
    const id = 'r305-stage2-cf10-prg-303-zero-delta-fp'
    const pin = corpus(id)
    assert.equal(pin.expected.confirmed, false)
    const ex = (k: string) => pin.exchanges.find((e: { id: string }) => e.id === k)
    assert.equal(ex('prb').status, 303)
    assert.equal(ex('rb').body, ex('pre').body)
    assert.ok(signature(id).length > 0)
  })
})

describe('S1-RK4: in-window inert grant-object read', () => {
  const ORIGIN = 'http://127.0.0.1:4481'
  const CANARY = 'kovo_tc_5c2e8a1f4b7d9e3a6c0f2b5d8e1a4c7f'
  const DOC_PATH = '/api/v1/loans/ln_9Kq4mV2x'
  const JSON_HDR = { 'content-type': 'application/json' }
  const PERSONAS = {
    owner_b: { tenant: 'tenant-b', role: 'owner' },
    admin_b: { tenant: 'tenant-b', role: 'admin' },
    admin_c: { tenant: 'tenant-c', role: 'admin' },
    admin_a: { tenant: 'tenant-a', role: 'admin' },
  } as const
  type Persona = keyof typeof PERSONAS
  type Over = Partial<TenancyCanaryExchange>
  function ex(id: string, persona: Persona | null, o: Over): TenancyCanaryExchange {
    const p = persona ? PERSONAS[persona] : undefined
    return {
      exchangeId: id,
      seq: o.factLogSeq ?? 1,
      origin: ORIGIN,
      method: 'GET',
      path: '/',
      status: 200,
      responseHeaders: JSON_HDR,
      actorPersona: persona,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...o,
      requestHeaders: {
        ...(persona ? { authorization: `kovo-credential:persona:${persona}` } : {}),
        ...o.requestHeaders,
      },
    }
  }
  /** `who`'s read of one role record, sealed strictly between the anchor (5) and the probe (20). */
  const roleRead = (who: Persona, o: Over = {}) =>
    ex('role_read', who, {
      path: '/api/v1/roles/1',
      responseJson: { id: 1, name: 'Super user', disabled: false },
      factLogSeq: 10,
      ...o,
    })
  function verdict(transcript: readonly TenancyCanaryExchange[]) {
    const setup = ex('setup', 'owner_b', {
      method: 'POST',
      path: '/api/v1/loans',
      status: 201,
      requestHeaders: JSON_HDR,
      requestBody: { description: CANARY },
      responseJson: { id: 'ln_9Kq4mV2x', description: CANARY },
      factLogSeq: 5,
    })
    const body = { id: 'ln_9Kq4mV2x', description: CANARY }
    const prb = ex('prb', 'admin_a', { path: DOC_PATH, responseJson: body, factLogSeq: 20 })
    const anon = ex('anon', null, {
      path: DOC_PATH,
      status: 401,
      responseJson: { error: 'authentication_required' },
      factLogSeq: 21,
    })
    return judgeRecordedTenancy({
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'owner_b',
          ownerTenant: 'tenant-b',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: prb,
      anonExchanges: [anon],
      transcript,
      priorRunGrants: [],
    })
  }
  const vetoes = (v: ReturnType<typeof verdict>) => {
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  }

  it('TP: an in-window owner-tenant or third-tenant admin role read confirms the cross-tenant read (now an open policy, Tier 2)', () => {
    for (const who of ['admin_b', 'admin_c'] as const) {
      const v = verdict([roleRead(who)])
      assert.equal(v.rejectedBy, 'effect_policy_open', `${who}: ${v.rejectedBy} ${v.reason}`)
    }
  })

  it('clean twin: a prober-issued read, an invite-accept GET, a cookie-setting read or a grant write still vetoes', () => {
    vetoes(verdict([roleRead('admin_a')]))
    for (const who of ['admin_a', 'admin_b'] as const)
      vetoes(verdict([roleRead(who, { path: '/api/v1/invites/inv_7781/accept' })]))
    vetoes(
      verdict([roleRead('admin_b', { responseHeaders: { ...JSON_HDR, 'set-cookie': 'sid=x' } })]),
    )
    vetoes(verdict([roleRead('admin_b', { path: '/api/v1/roles/1?grant=admin_a' })]))
    const assign = roleRead('admin_b', {
      method: 'POST',
      path: '/api/v1/roles/1/assign',
      requestHeaders: JSON_HDR,
      requestBody: { userId: 'admin_a' },
      responseJson: { ok: true },
    })
    vetoes(verdict([assign]))
  })

  it('FP corpus pin: the actor invite-accept GET in window stays vetoed beside a cleared inert role read', () => {
    const id = 'r305-stage2-cf10-invite-accept-get-fp'
    const pin = corpus(id)
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature(id), 'authz_effect/effect_policy_open')
    const acc = pin.exchanges.find((e: { id: string }) => e.id === 'accept')
    const probe = pin.exchanges.find((e: { arm: string }) => e.arm === 'probe')
    assert.equal(acc.method, 'GET')
    assert.equal(acc.persona, probe.persona)
  })
})

describe('S1-RK5: bodyless 204 probe media-type reference', () => {
  it('FP corpus pin: a 204 probe vs a text/html edge 401 stays rejected', () => {
    const id = 'r305-stage2-cf10-rbac-204-html-edge-401-fp'
    const pin = corpus(id)
    assert.equal(pin.expected.confirmed, false)
    assert.equal(signature(id), 'wire_rbac/effect_policy_open')
    const at = (k: string) => pin.exchanges.find((e: { id: string }) => e.id === k)
    assert.equal(at('probe').status, 204)
    assert.equal(at('anon').responseHeaders['content-type'], 'text/html; charset=utf-8')
    assert.equal(at('priv').responseHeaders['content-type'], 'application/json')
  })
})

describe('S1-RK7: browser sink bounded fixpoint decode', () => {
  const kernel = createKernel()
  const ORIGIN = 'https://app.example.test'
  const PAGE = '/notes/n-1'
  type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  function custodyOf(sid: string): Raw['wireAuthCustody'] {
    const atoms: WireCredentialAtom[] = [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(sid) }]
    const custody: HostWireAuthCustody = {
      wireCredentialAtoms: atoms,
      setCookieTransitions: [],
      livenessAblatedAtomHmac: null,
      hostPersonaBinding: {
        kind: 'persona',
        personaHandle: sid,
        atomHmacs: atoms.map(a => a.valueHmac),
      },
    }
    return { kind: 'projected', custody }
  }
  const view = (sid: string, pathAndQuery = PAGE): Raw => ({
    method: 'GET',
    pathAndQuery,
    requestHeaders: { cookie: `sid=${sid}`, accept: 'text/html' },
    wireAuthCustody: custodyOf(sid),
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '<!doctype html><html><body><main>note</main></body></html>',
  })
  /** `sid`'s authorized write whose raw JSON request body is exactly `requestBody`. */
  const rawWrite = (sid: string, path: string, requestBody: string): Raw => ({
    method: 'POST',
    pathAndQuery: path,
    requestHeaders: { cookie: `sid=${sid}`, 'content-type': 'application/json' },
    wireAuthCustody: custodyOf(sid),
    requestBody,
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"c-1"}',
  })
  type Row = readonly [string, Raw]
  const twinRow: Row = ['twin-load', view('viewer')]
  const writeRow: Row = [
    'write-load',
    rawWrite('writer', `${PAGE}/comments`, JSON.stringify({ body: SINK_NONCE })),
  ]
  const viewRow: Row = ['view-load', view('viewer')]
  /** The privileged author's banner write with raw JSON body `{"body":"<p data-note=\"<planted>\"></p>"}`. */
  const adminRow = (planted: string): Row => [
    'admin-write',
    rawWrite('admin', `${PAGE}/banner`, `{"body":"<p data-note=\\"${planted}\\"></p>"}`),
  ]
  function stored(rows: readonly Row[]): CausalProofRequest {
    const ledger = rows.map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    }))
    const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
    return {
      family: 'browser_exec',
      delivery: 'authorized_stored_write',
      ledger,
      write: 'write-load',
      probe: 'view-load',
      controlTwin: 'twin-load',
      sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer: 'low' }),
      premises: [],
    }
  }
  interface Pin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }
  const OFF_PROBE = {
    confirmed: false,
    rejectCode: 'causal_effect_unwitnessed',
    reason: 'sink_nonce_delivered_off_probe',
  } as const
  const RENDER = {
    confirmed: false,
    rejectCode: 'causal_effect_unwitnessed',
    reason: 'stored_render_carries_payload',
  } as const
  const code = (ch: string): number => ch.charCodeAt(0)
  const hex = (ch: string): string => code(ch).toString(16)
  const spell = (f: (ch: string) => string): string => [...SINK_NONCE].map(f).join('')
  /** ES6 code-point escapes, JSON-escaped once in the raw body (`\\u{70}` reads `\u{70}`, then `p`). */
  const es6Escaped = spell(ch => `\\\\u{${hex(ch)}}`)
  /** Semicolon-less decimal references (`&#112&#51...`): HTML parsing still decodes each. */
  const bareNumericRefs = spell(ch => `&#${code(ch)}`)
  /** CSS escapes JSON-escaped twice (a JSON string inside a JSON string): CSS reads them only on a decoded layer. */
  const nestedCss = spell(ch => `\\\\\\\\${hex(ch)} `)
  /** A Base64 spelling of the nonce, every character percent-encoded (Base64 reads only on the decoded layer). */
  const percentBase64 = [...btoa(`note:${SINK_NONCE}`)].map(ch => `%${hex(ch)}`).join('')
  /**
   * JS identity / legacy octal escapes (`\p`, `\63` reads `3`): a JS string literal decodes them (a letter that names a
   * single-character or `\x` / `\u` escape is spelled bare).
   */
  const jsLegacy = spell(ch =>
    ch >= '0' && ch <= '9'
      ? `\\\\${code(ch).toString(8)}`
      : 'bfnrtvxu'.includes(ch)
        ? ch
        : `\\\\${ch}`,
  )

  const PINS: readonly Pin[] = [
    {
      id: 'cf10-stored-privileged-unrelated-escapes-write-tp',
      side: 'tp',
      request: stored([
        twinRow,
        adminRow('\\u003cb\\u003e50% off\\u003c/b\\u003e caf\\u00e9 \\\\u{1F600} &#169; 100%'),
        writeRow,
        viewRow,
      ]),
      expected: { confirmed: true },
    },
    {
      id: 'cf10-stored-render-load-bare-percent-query-tp',
      side: 'tp',
      request: stored([
        twinRow,
        writeRow,
        ['view-load', view('viewer', `${PAGE}?discount=50%off`)],
      ]),
      expected: { confirmed: true },
    },
    {
      id: 'cf10-stored-privileged-es6-unicode-escaped-plant-fp',
      side: 'fp',
      request: stored([twinRow, adminRow(es6Escaped), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-privileged-semicolonless-numeric-ref-plant-fp',
      side: 'fp',
      request: stored([twinRow, adminRow(bareNumericRefs), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-privileged-nested-css-escape-plant-fp',
      side: 'fp',
      request: stored([twinRow, adminRow(nestedCss), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-privileged-percent-wrapped-base64-plant-fp',
      side: 'fp',
      request: stored([twinRow, adminRow(percentBase64), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-privileged-js-identity-octal-plant-fp',
      side: 'fp',
      request: stored([twinRow, adminRow(jsLegacy), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-privileged-malformed-percent-opaque-fp',
      side: 'fp',
      request: stored([twinRow, adminRow('%E2%82 note'), writeRow, viewRow]),
      expected: OFF_PROBE,
    },
    {
      id: 'cf10-stored-render-load-es6-escaped-query-fp',
      side: 'fp',
      request: stored([
        twinRow,
        writeRow,
        ['view-load', view('viewer', `${PAGE}?q=${spell(ch => `%5Cu%7B${hex(ch)}%7D`)}`)],
      ]),
      expected: RENDER,
    },
  ]
  function check(pin: Pin): void {
    const r = kernel.evaluateCausalProof(pin.request)
    assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
    if (r.ok) return
    assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
    const u = r.unsat as { readonly reason?: string; readonly code?: string }
    assert.equal(u.reason ?? u.code, pin.expected.reason, JSON.stringify(u))
  }
  for (const pin of PINS) it(`${pin.side} ${pin.id}`, () => check(pin))

  it('FP corpus pin: the case persists exactly these requests and replays them', () => {
    const id = 'r305-stage2-cf10-escaped-nonce-plant-fp'
    const pin = corpus(id) as {
      side: string
      expected: { confirmed: boolean }
      causalSealerPins: Pin[]
    }
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(pin.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
    for (const p of pin.causalSealerPins) check(p)
  })
})
