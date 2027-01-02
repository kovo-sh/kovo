/**
 * c111 W0-A (Rung 1, <5s, $0): broker CSRF custody attestation + the origin-dispatch abandoned-span ceiling.
 *
 * 1. `OriginDispatchLedger` retains at most `ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES` abandoned spans; past it the oldest
 *    folds into a conservative evicted hull, every window that hull may overlap reports `abandonedOverflowed`, and the
 *    minted quiesce witness fails closed (`uncertainEpoch: true`, kernel `origin_quiesce_uncertain_epoch`).
 *    `unrecordedInWindow` returns only the spans overlapping the window.
 * 2. The shared binder (`bindCsrfCarrier`) reports the carriers it actually put the persona token on (header,
 *    urlencoded form field, double-submit cookie mirrored into the header); the wire-request projection reads only
 *    that record: `host_bound` iff a token rode the wire, `bind_no_token` on an empty jar, `bind_unattested` without
 *    a record, `not_bound` when no bind was requested. The carrier verifier reads a broker-added non-CSRF header (e.g. `accept`) as no token (clean twin).
 *
 * Defensive QA verification only: in-process fixtures, no network.
 */
import { stageOutboundHeaders } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { custodyCookieOfRecord } from '../src/server/boundary/custody/session-snapshot-codec.ts'
import { describe, it } from 'node:test'

import {
  mergeCsrfWireCarriers,
  wireRequestCsrfOf,
} from '../src/server/boundary/transport/broker-csrf-wire-binding.ts'
import type { SessionJar } from '../src/server/boundary/transport/broker-jar.ts'
import {
  bindCsrfCarrier,
  type CsrfCarrierHop,
} from '../src/server/boundary/transport/broker-jar-csrf.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES } from '../src/server/run-safety-budgets.ts'
import { replayRequestOf } from '../src/server/verify/coding-prove/prove-control-replay.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import {
  OriginDispatchLedger,
  ANY_UNIVERSE,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { committedRow, sendableRow } from './helpers/committed-row.ts'

const ORIGIN = 'https://app.test'

describe('origin dispatch ledger abandoned ceiling', () => {
  it('registers the 1024-entry physical ceiling', () => {
    assert.equal(ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES, 1024)
  })

  it('counts only unrecorded spans overlapping the window', () => {
    const ledger = new OriginDispatchLedger()
    const abandon = (): void => {
      const d = ledger.dispatch(ORIGIN, 'POST', { kind: 'canonical' })
      d.admitted()
      d.settle()
    }
    abandon() // span [0, 0]: settled before the window's anchor
    ledger.observe({ exchangeId: 'f5', seq: 5 })
    abandon() // span [5, 5]: inside the window
    const inFlight = ledger.dispatch(ORIGIN, 'PUT', { kind: 'canonical' })
    inFlight.admitted() // open at 5: overlaps any window ending after 5
    ledger.observe({ exchangeId: 'f20', seq: 20 })
    abandon() // span [20, 20]: dispatched after the window's readback
    assert.equal(ledger.unrecorded().length, 4)
    const w = ledger.unrecordedInWindow({ anchorSeq: 3, endSeq: 10 }, ANY_UNIVERSE)
    assert.equal(w.abandonedOverflowed, false)
    assert.deepEqual(
      w.spans.map(s => [s.method, s.dispatchedAfterSeq, s.settledAfterSeq]),
      [
        ['POST', 5, 5],
        ['PUT', 5, null],
      ],
    )
  })

  it('past the ceiling folds the oldest span into the evicted hull and flags overlapping windows', () => {
    const ledger = new OriginDispatchLedger()
    for (let seq = 1; seq <= ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES + 1; seq += 1) {
      ledger.observe({ exchangeId: `f${seq}`, seq })
      const d = ledger.dispatch(ORIGIN, 'POST', { kind: 'canonical' })
      d.admitted()
      d.settle()
    }
    assert.equal(ledger.unrecorded().length, ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES)
    // The evicted span is [1, 1]: a window around it can no longer see it, so it is flagged (fail closed).
    assert.equal(
      ledger.unrecordedInWindow({ anchorSeq: 0, endSeq: 2 }, ANY_UNIVERSE).abandonedOverflowed,
      true,
    )
    // A window entirely after the evicted hull stays exact (no recall loss on later windows).
    const later = ledger.unrecordedInWindow({ anchorSeq: 2_000, endSeq: 2_010 }, ANY_UNIVERSE)
    assert.deepEqual(later, { spans: [], abandonedOverflowed: false })
  })

  it('a minted quiesce window the evicted hull overlaps has an uncertain epoch (kernel rejects)', () => {
    const log = new HostFactLog()
    const ledger = originDispatchLedgerOf(log)
    const member = (id: string, method: string): RecordedProveExchange =>
      ({ exchangeId: id, seq: 0, origin: ORIGIN, method, path: '/', pathAndQuery: '/' }) as never
    const fact = (exchangeId: string, method: string): void => {
      const d = ledger.dispatch(ORIGIN, method, { kind: 'canonical' })
      d.admitted()
      d.recorded(
        log.recordExchange({ exchangeId, method, origin: ORIGIN, pathAndQuery: '/', status: 200 }),
      )
    }
    fact('a1', 'POST')
    // A foreign mutation admitted inside the window and abandoned (transport failure), then a flood of abandoned
    // spans after the window evicts it past the ceiling.
    const foreign = ledger.dispatch(ORIGIN, 'DELETE', { kind: 'canonical' })
    foreign.admitted()
    fact('a2', 'GET')
    foreign.settle()
    for (let i = 0; i < ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES; i += 1) {
      fact(`g${i}`, 'GET')
      const d = ledger.dispatch(ORIGIN, 'POST', { kind: 'canonical' })
      d.admitted()
      d.settle()
    }
    const round = [member('a1', 'POST'), member('a2', 'GET')]
    const w = proveOriginQuiesceWindow(
      { kind: 'recorded', factLog: log, recordedIds: new Set() } as never,
      round,
      judgedQuiesceSpan(round),
      {
        inScopeOrigins: new Set(),
        signInCredit: NO_SIGN_IN_CREDIT,
        leaseWindowOf: () => ({ kind: 'hop_lease' }),
      },
    )
    assert.equal(w.kind, 'run_window')
    if (w.kind !== 'run_window') return
    // c111 W1: the overflow is threaded into the proof as an uncertain epoch (the kernel fails it closed).
    assert.equal(w.proof.kind, 'broker_origin_quiesced')
    if (w.proof.kind !== 'broker_origin_quiesced') return
    assert.equal(w.proof.uncertainEpoch, true)
    assert.equal(originQuiesceReject(w.proof, 'write'), 'origin_quiesce_uncertain_epoch')
  })
})

function makeJar(): SessionJar {
  return {
    ...{ jarKey: 'jk', assignmentKey: 'ak', runId: 'default', assignmentId: 'a1', role: 'probe' },
    ...{ session: 's1', scopeRevision: 0, cookies: new Map(), csrfTokens: new Map() },
    ...{ csrfWorkers: null, csrfWorker: null, roundBaseKey: null },
    ...{ browserEchoedCsrfValues: new Map(), secretSlots: new Map(), lineage: { value: 0 } },
    ...{ lifecycle: { kind: 'live' }, lastUsedAt: Date.now() },
  } as SessionJar
}

const ports = {
  decodeToken: (raw: string) => decodeURIComponent(raw),
  registerSecret: () => undefined,
}

function hop(jar: SessionJar, over: Partial<CsrfCarrierHop> = {}): CsrfCarrierHop {
  return {
    ...{ jar, url: new URL(`${ORIGIN}/items`), method: 'POST', bind: true, crossOrigin: false },
    callerHeaders: {},
    outboundHeaders: stageOutboundHeaders({ 'content-type': 'application/json' }),
    ...{ vaultHeaderNames: [], vaultCookies: new Map(), outgoingCookies: new Map() },
    ...{ body: '{"name":"benign"}', multipartParts: undefined },
    ...over,
  }
}

/** The projection a broker result with the binder's carriers produces for a bind-requested hop. */
const projected = (carriers: ReturnType<typeof bindCsrfCarrier>['carriers'] | undefined) =>
  responseWireRequestAttestationOf(
    {},
    { csrfBind: true },
    { reqHeaders: sentHeadersOf({}), csrfWireCarriers: carriers },
  ).wireRequest.csrf

describe('broker CSRF carrier attestation', () => {
  it('binds a synchronizer header token and attests host_bound', () => {
    const jar = makeJar()
    jar.csrfTokens.set(`${ORIGIN}\0/`, {
      ...{ value: 'tok-meta-1', sourceKind: 'meta', detectedName: 'csrf-token' },
      updatedAt: Date.now(),
    })
    const bound = bindCsrfCarrier(hop(jar), ports)
    assert.deepEqual(bound.carriers, ['header'])
    assert.equal(projected(bound.carriers), 'host_bound')
  })

  it('binds a urlencoded form-field token when the script owns the header (form_field only)', () => {
    const jar = makeJar()
    jar.csrfTokens.set(`${ORIGIN}\0/`, {
      ...{ value: 'tok-form-2', sourceKind: 'hidden_input', detectedName: '_csrf' },
      updatedAt: Date.now(),
    })
    const bound = bindCsrfCarrier(
      hop(jar, {
        callerHeaders: { 'X-CSRF-Token': 'script-owned' },
        outboundHeaders: stageOutboundHeaders({
          'content-type': 'application/x-www-form-urlencoded',
          'X-CSRF-Token': 'script-owned',
        }),
        body: 'name=benign',
      }),
      ports,
    )
    assert.equal(bound.injectedHeaderName, undefined)
    assert.deepEqual(bound.carriers, ['form_field'])
    assert.equal(new URLSearchParams(String(bound.body)).get('_csrf'), 'tok-form-2')
    assert.equal(projected(bound.carriers), 'host_bound')
  })

  it('binds a double-submit cookie value mirrored into the header', () => {
    const jar = makeJar()
    jar.cookies.set('XSRF-TOKEN', {
      ...{ key: 'XSRF-TOKEN', origin: ORIGIN, setAt: Date.now(), heldSince: Date.now() },
      ...{
        rotatedFromResponse: true,
        vaultWrite: { kind: 'none' },
        writeCount: 1,
        liveSeeded: false,
      },
      cookie: custodyCookieOfRecord({
        ...{ name: 'XSRF-TOKEN', value: 'ds-cookie-3', domain: 'app.test', path: '/' },
        ...{ secure: true, issuedSameSite: 'Lax' },
      }),
    })
    const bound = bindCsrfCarrier(
      hop(jar, {
        bind: { cookieName: 'XSRF-TOKEN' },
        outgoingCookies: new Map([['XSRF-TOKEN', 'ds-cookie-3']]),
      }),
      ports,
    )
    assert.deepEqual(bound.carriers, ['header'])
    assert.equal(projected(bound.carriers), 'host_bound')
  })

  it('an empty jar binds nothing: bind_no_token, never a fabricated host_bound', () => {
    const bound = bindCsrfCarrier(hop(makeJar()), ports)
    assert.deepEqual(bound.carriers, [])
    assert.equal(projected(bound.carriers), 'bind_no_token')
    assert.equal(wireRequestCsrfOf(false, []), 'not_bound')
    assert.equal(projected(undefined), 'bind_unattested')
    assert.equal(wireRequestCsrfOf(false, undefined), 'not_bound')
    assert.deepEqual(mergeCsrfWireCarriers(['header'], []), ['header'])
    assert.deepEqual(mergeCsrfWireCarriers(['form_field'], ['header', 'form_field']), [
      'form_field',
      'header',
    ])
  })

  it('replay reproduces the attested binding; an unattested bind replays as unattested', () => {
    const at = (csrf: 'host_bound' | 'bind_no_token' | 'not_bound' | 'bind_unattested') =>
      replayRequestOf(
        sendableRow(
          committedRow({
            ...{ method: 'POST', rawRequestUrl: '/items', rawRequestHeaders: {} },
            wireRequest: { hostAddedHeaders: [], csrf },
          }) as never,
        ),
      ).csrf ?? null
    const modes = [at('host_bound'), at('bind_no_token'), at('not_bound'), at('bind_unattested')]
    assert.deepEqual(modes, ['auto', 'auto', 'omit', null])
  })
})

describe('carrier verifier reads only the broker binding record', () => {
  const CANARY = 'kovo-canary-w0a-7f3e'
  const rx = (
    seq: number,
    o: { method?: string; host?: string[]; body?: unknown; csrf: string },
  ) => ({
    ...{
      exchangeId: `x-${seq}`,
      seq,
      method: o.method ?? 'PATCH',
      pathAndQuery: '/items/1',
      query: {},
    },
    ...{ requestHeaders: { 'content-type': 'application/json' }, requestJson: o.body, status: 200 },
    ...{
      responseHeaders: {},
      responseBody: '{}',
      responseJson: { id: 'r-1' },
      actorPersona: 'admin',
    },
    wireRequest: { hostAddedHeaders: o.host ?? ['cookie'], csrf: o.csrf },
  })
  const stateFor = (control: ReturnType<typeof rx>) => {
    const before = rx(3, { method: 'GET', csrf: 'not_bound' })
    const probe = rx(4, { body: { name: CANARY }, csrf: 'not_bound' })
    const after = rx(5, { method: 'GET', csrf: 'not_bound' })
    return csrfTokenStateOf({
      armOf: ex => ex as never,
      state: {
        exchanges: [rx(1, { method: 'POST', csrf: 'not_bound' }), control, before, probe, after],
      } as never,
      ...{ control: control as never, probe: probe as never, canary: CANARY },
      resourceData: [before, after] as never,
    })
  }

  it('a broker-added non-CSRF header on an unbound control is no token (clean twin)', () => {
    const control = rx(2, {
      body: { name: 'benign' },
      host: ['accept', 'cookie'],
      csrf: 'bind_no_token',
    })
    assert.equal(stateFor(control), null)
    assert.equal(
      stateFor({ ...control, wireRequest: { ...control.wireRequest, csrf: 'bind_unattested' } }),
      null,
    )
  })

  it('a form-field-only host bind (no added header) still labels the token-less probe missing', () => {
    assert.equal(
      stateFor(rx(2, { body: { name: 'benign' }, host: ['cookie'], csrf: 'host_bound' })),
      'missing',
    )
  })
})
