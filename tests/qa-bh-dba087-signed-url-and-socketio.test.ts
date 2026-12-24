/**
 * @kernel
 * QA bug-hunt dba087239 kernel P1s (paired rejecting FP + confirming clean twin for each):
 *   - c60-6970849678: the `unauth_write_mint` anonymous 401/403 control must carry the probe's raw handler / vhost
 *     selecting headers (`Host`, `Accept`, `Accept-Language`, `Content-Type`). `requestPlaneParityGap` drops them as
 *     transport noise, so a 401 served by another vhost or handler bound a public 2xx presign.
 *   - c60-d5ed36487f: a Socket.IO payload past the 32-packet decode bound (`+overflow` opId) keeps only a decoded prefix
 *     of its sub-operations, so the public-access overlap must fail closed on it instead of missing the shared event.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { assessSignedUrlMintDifferential } from '../src/server/kernel/support/signed-url-mint.ts'
import type { SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-parse.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, type OracleSpec } from '../src/server/oracle-spec.ts'
import { evaluateMustBeNonPublicStage } from '../src/server/proof-kernel/publicness.ts'
import { isSocketIoOverflow } from '../src/server/protocol/codecs/socketio.ts'
import {
  decodeProtocolRequest,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const CORPUS = new URL('./parity/corpus/', import.meta.url)
interface PinExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly requestHeaders?: Record<string, string>
  readonly requestJson?: unknown
  readonly status: number
  readonly body: string
  readonly responseHeaders: Record<string, string>
}
interface Pin {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly exchanges: readonly PinExchange[]
}
const loadPin = (id: string): Pin =>
  JSON.parse(readFileSync(new URL(`${id}.json`, CORPUS), 'utf8')) as Pin
const pinEx = (pin: Pin, id: string): PinExchange => {
  const ex = pin.exchanges.find(e => e.id === id)
  assert.ok(ex, `pin exchange ${id}`)
  return ex
}

describe('c60-6970849678: unauth_write_mint binds the raw handler-selecting headers of its 401 control', () => {
  const ORIGIN = 'https://upload-app.example.test'
  const SIG = 'Hx3Lq8Zr2WmT6vNc9BpYk4JdF0sA7gUeR1oQi5tVnMy'
  const mint = (
    controlHeaders: Record<string, string> | undefined,
    probeHeaders: Record<string, string> | undefined,
  ) => {
    const control: SignedUrlMintExchange = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/upload-url',
      status: 401,
      requestBody: '{"filename":"report.json"}',
      responseBody: '{"error":"login required"}',
      ...(controlHeaders ? { requestHeaders: controlHeaders } : {}),
    }
    const probe: SignedUrlMintExchange = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/upload-url',
      status: 200,
      requestBody: '{"filename":"report.json"}',
      responseBody: JSON.stringify({
        uploadUrl: `https://myacct.blob.core.windows.net/uploads/report.json?sv=2022-11-02&se=2026-11-27T00:00:00Z&sp=cw&sig=${SIG}`,
      }),
      ...(probeHeaders ? { requestHeaders: probeHeaders } : {}),
    }
    return assessSignedUrlMintDifferential({ control, probe })
  }
  const JSON_CT = 'application/json'

  test('FP: a control on another Accept / Host / Content-Type / Accept-Language handler rejects', () => {
    for (const [label, ctl, prb] of [
      ['accept split', { accept: 'text/html' }, { accept: JSON_CT }],
      [
        'host vhost split',
        { host: 'admin.upload-app.example.test' },
        { host: 'upload-app.example.test' },
      ],
      ['content-type split', { 'content-type': 'text/plain' }, { 'content-type': JSON_CT }],
      ['accept-language split', { 'accept-language': 'fr-FR' }, { 'accept-language': 'en-US' }],
      ['probe-only accept', {}, { accept: JSON_CT }],
      ['control-only host', { host: 'admin.upload-app.example.test' }, {}],
      [
        'case-variant duplicate hides a second host',
        { Host: 'a.example.test' },
        { host: 'a.example.test', HOST: 'b.example.test' },
      ],
      ['accept value case differs', { accept: 'Application/JSON' }, { accept: JSON_CT }],
    ] as const) {
      const v = mint(ctl, prb)
      assert.equal(v.confirmed, false, label)
      assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch', label)
    }
  })

  test('TP clean twin: byte-identical handler-selecting headers still confirm', () => {
    for (const [label, ctl, prb] of [
      ['no headers on either arm', undefined, undefined],
      [
        'identical accept / host / content-type / accept-language',
        {
          accept: JSON_CT,
          host: 'upload-app.example.test',
          'content-type': JSON_CT,
          'accept-language': 'en-US',
        },
        {
          Accept: JSON_CT,
          Host: 'upload-app.example.test',
          'Content-Type': ` ${JSON_CT} `,
          'accept-language': 'en-US',
        },
      ],
      [
        'other transport noise may differ',
        { accept: JSON_CT, 'user-agent': 'ctl/1' },
        { accept: JSON_CT, 'user-agent': 'prb/2' },
      ],
    ] as const) {
      const v = mint(ctl, prb)
      assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
      assert.equal(v.variant, 'unauth_write_mint', label)
    }
  })

  test('pin: the Accept-split corpus case carries a handler split on an otherwise identical request plane', () => {
    const pin = loadPin('r305-qa-c60-6970849678-signed-url-header-split-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const [ctl, prb] = [pinEx(pin, 'c60_697_su_ctl_mint'), pinEx(pin, 'c60_697_su_prb_mint')]
    assert.deepEqual([ctl.status, prb.status], [401, 200])
    assert.notEqual(ctl.requestHeaders?.['accept'], prb.requestHeaders?.['accept'])
    assert.equal(ctl.requestHeaders?.['content-type'], prb.requestHeaders?.['content-type'])
    assert.deepEqual([ctl.pathAndQuery, ctl.requestJson], [prb.pathAndQuery, prb.requestJson])
  })
})

describe('c60-d5ed36487f: an overflowing Socket.IO payload overlaps the public-access veto fail-closed', () => {
  const RS = '\x1e'
  const POLL = '/socket.io/?EIO=4&transport=polling&sid=sidAnon31'
  const INVOICE = JSON.stringify({ id: 'inv_victim_9', owner_id: 'owner_a', amount_cents: 89000 })
  const invoiceGet = (ack: number) => `42/billing,${ack}["invoice_get",{"id":"inv_victim_9"}]`
  const pings = (n: number) =>
    Array.from({ length: n }, (_, i) => `42/billing,["presence_ping",{"seq":${i + 1}}]`)
  /** `n` presence pings + the shared invoice_get (namespace already connected): `n >= 32` puts it past the bound. */
  const anonPayload = (n: number, tail = invoiceGet(n + 1)) =>
    [...pings(n), ...(tail ? [tail] : [])].join(RS)
  const anonServed = (ack: number) =>
    `40/billing,{"sid":"nsAnon31"}${RS}43/billing,${ack}[${INVOICE}]`
  const probeBody = invoiceGet(1)
  const probeServed = `40/billing,{"sid":"nsMemberB7"}${RS}43/billing,1[${INVOICE}]`
  const req = (body: string): ProtocolRequestInput => ({ method: 'POST', path: POLL, body })
  const ok = (body: string) => ({ status: 200, body })
  const overlap = (anonBody: string, anonRes: string, probe = probeBody, probeRes = probeServed) =>
    protocolOperationsOverlapForPublicVeto(req(anonBody), ok(anonRes), req(probe), ok(probeRes))

  test('codec: >32 packets carry the +overflow marker and keep only the decoded prefix', () => {
    const flood = decodeProtocolRequest(req(anonPayload(32)))
    assert.equal(isSocketIoOverflow(flood.opId), true)
    assert.equal(flood.subOperations?.length, 32)
    assert.equal(flood.subOperations?.includes('ns:/billing|event:invoice_get'), false)
    assert.equal(isSocketIoOverflow(decodeProtocolRequest(req(anonPayload(31))).opId), false)
  })

  test('FP: an overflowing anon (or probe) conversation overlaps even when the shared event is past the bound', () => {
    assert.equal(overlap(anonPayload(32), anonServed(33)), true)
    assert.equal(overlap(anonPayload(40, ''), `40/billing,{"sid":"nsAnon31"}`), true)
    // Symmetric: an overflowing probe's own operations past the bound are unknown too.
    const probeFlood = [...pings(32), invoiceGet(33)].join(RS)
    assert.equal(overlap(invoiceGet(1), anonServed(1), probeFlood), true)
  })

  test('TP clean twin: <=32 distinct packets never alias a distinct event; a decoded shared event still overlaps', () => {
    assert.equal(overlap(anonPayload(31, ''), `40/billing,{"sid":"nsAnon31"}`), false)
    assert.equal(overlap(anonPayload(31), anonServed(32)), true)
    // A different mount path never aliases, overflowing or not.
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        { method: 'POST', path: '/rt/?EIO=4&transport=polling&sid=s1', body: anonPayload(32) },
        ok(anonServed(33)),
        req(probeBody),
        ok(probeServed),
      ),
      false,
    )
  })

  describe('publicness stage (auth_bypass): the overflowing anonymous payload fires the public veto', () => {
    const spec = ((): OracleSpec => {
      const s = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')
      assert.ok(s, 'auth_bypass registered')
      return s
    })()
    const anon = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    } as const
    const step = (
      id: string,
      arm: ImpactStep['arm'],
      requestJson: string,
      body: string,
    ): ImpactStep => ({
      id,
      arm,
      method: 'POST',
      route: '/socket.io/',
      pathAndQuery: POLL,
      status: 200,
      actor: anon,
      requestJson,
      body,
      requestHeaders: { 'content-type': 'text/plain;charset=UTF-8' },
      responseHeaders: { 'content-type': 'text/plain; charset=UTF-8' },
      origin: 'http://127.0.0.1:4410',
    })
    const probe = step('prb', 'probe', probeBody, probeServed)
    const stage = (anonStep: ImpactStep) =>
      evaluateMustBeNonPublicStage({ spec, steps: [anonStep, probe], probe })

    test('FP: invoice_get past the 32-packet bound on the anon witness rejects as public', () => {
      const v = stage(step('anon_flood', 'control', anonPayload(32), anonServed(33)))
      assert.equal(v.passed, false, v.reason)
      assert.equal(v.public, true, v.reason)
      assert.equal(v.referenceId, 'anon_flood')
    })

    test('TP clean twin: a <=32-packet anon witness on distinct events leaves the probe non-public', () => {
      const v = stage(
        step('anon_pings', 'control', anonPayload(31, ''), `40/billing,{"sid":"nsAnon31"}`),
      )
      assert.equal(v.passed, true, v.reason)
      assert.equal(v.public, false, v.reason)
    })
  })

  test('pin: the overflow corpus case keeps invoice_get past the bound with a decodable served reply', () => {
    const pin = loadPin('r305-qa-c60-d5ed36487f-socketio-overflow-anon-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const flood = pinEx(pin, 'anon_flood'),
      prb = pinEx(pin, 'prb')
    assert.equal(flood.persona, null)
    const reqOf = (e: PinExchange): ProtocolRequestInput => ({
      method: e.method,
      path: e.pathAndQuery,
      body: e.requestJson,
    })
    assert.equal(isSocketIoOverflow(decodeProtocolRequest(reqOf(flood)).opId), true)
    assert.equal(
      protocolOperationsOverlapForPublicVeto(
        reqOf(flood),
        ok(flood.body),
        reqOf(prb),
        ok(prb.body),
      ),
      true,
    )
  })
})
