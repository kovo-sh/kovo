/**
 * @kernel
 * QA bug-hunt dba087239 kernel P1s (paired rejecting FP + confirming clean twin for each):
 *   - c60-6970849678: the `unauth_write_mint` anonymous 401/403 control must carry the probe's raw handler / vhost
 *     selecting headers (`Host`, `Accept`, `Accept-Language`, `Content-Type`). `requestPlaneParityGap` drops them as
 *     transport noise, so a 401 served by another vhost or handler bound a public 2xx presign.
 *   - c60-d5ed36487f: a Socket.IO payload past the 32-packet decode bound (`+overflow` opId) keeps only a decoded prefix
 *     of its sub-operations, so the public-access overlap must fail closed on it instead of missing the shared event.
 *   - c60-9e0b6c170a: the closed 4-name handler list missed every other header (`User-Agent` drift between a `curl`
 *     401 control and a browser 200 probe): every header except credential carriers and the derived / volatile
 *     transport set (`Date`, `Content-Length`, trace context, `x-kovo-*`) must now match byte-for-byte.
 *   - c60-8cc1a83ec1: a control-only (heartbeat) 32-packet prefix dropped the `+overflow` marker as plain
 *     `engineio:control`, so a trailing event past the bound never overlapped; a malformed / oversized PROBE now
 *     overlaps symmetrically with the anon arm.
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
import { decodeRequestArgsMeta } from '../src/server/protocol/operation-args.ts'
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
  const BROWSER_UA =
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36'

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
      // c60-9e0b6c170a: every non-exempt header binds, not just the 4 handler-selecting names.
      [
        'user-agent drift (curl control vs browser probe)',
        { accept: JSON_CT, 'user-agent': 'curl/8.5.0' },
        { accept: JSON_CT, 'user-agent': BROWSER_UA },
      ],
      ['probe-only user-agent', {}, { 'user-agent': BROWSER_UA }],
      ['custom app header drift', { 'x-client': 'cli' }, { 'x-client': 'web' }],
      ['accept-encoding drift', { 'accept-encoding': 'identity' }, { 'accept-encoding': 'gzip' }],
      ['origin drift', { origin: 'https://evil.example.test' }, { origin: ORIGIN }],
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
        'identical user-agent across arms',
        { accept: JSON_CT, 'User-Agent': BROWSER_UA },
        { accept: JSON_CT, 'user-agent': ` ${BROWSER_UA}` },
      ],
      [
        'only derived / volatile transport headers differ',
        {
          accept: JSON_CT,
          date: 'Mon, 21 Dec 2026 10:00:00 GMT',
          'content-length': '26',
          'x-kovo-trace-id': 'ctl-1',
        },
        {
          accept: JSON_CT,
          Date: 'Mon, 21 Dec 2026 10:00:01 GMT',
          'Content-Length': '27',
          'x-kovo-verify-nonce': 'prb-2',
        },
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

  test('pin c60-9e0b6c170a: the User-Agent drift corpus case differs ONLY in User-Agent and rejects', () => {
    const pin = loadPin('r305-qa-c60-9e0b6c170a-signed-url-ua-drift-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const [ctl, prb] = [pinEx(pin, 'c60_9e0_su_ctl_mint'), pinEx(pin, 'c60_9e0_su_prb_mint')]
    assert.deepEqual([ctl.status, prb.status], [403, 200])
    const { 'user-agent': ctlUa, ...ctlRest } = ctl.requestHeaders ?? {}
    const { 'user-agent': prbUa, ...prbRest } = prb.requestHeaders ?? {}
    assert.notEqual(ctlUa, prbUa)
    assert.deepEqual(ctlRest, prbRest)
    assert.deepEqual([ctl.pathAndQuery, ctl.requestJson], [prb.pathAndQuery, prb.requestJson])
    const asMint = (e: PinExchange): SignedUrlMintExchange => ({
      origin: ORIGIN,
      method: e.method,
      pathAndQuery: e.pathAndQuery,
      status: e.status,
      requestBody: JSON.stringify(e.requestJson),
      responseBody: e.body,
      ...(e.requestHeaders ? { requestHeaders: e.requestHeaders } : {}),
    })
    const v = assessSignedUrlMintDifferential({ control: asMint(ctl), probe: asMint(prb) })
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'signed_url_control_request_plane_mismatch')
    // Clean twin: the same pair with the probe's User-Agent on the control confirms.
    const twin = assessSignedUrlMintDifferential({
      control: asMint({ ...ctl, requestHeaders: { ...ctlRest, 'user-agent': prbUa ?? '' } }),
      probe: asMint(prb),
    })
    assert.equal(twin.confirmed, true, `${twin.rejectedBy} ${twin.reason}`)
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

  // c60-8cc1a83ec1: Engine.IO heartbeat / control packets (no Socket.IO message) fill the 32-packet prefix.
  const heartbeats = (n: number) => Array.from({ length: n }, () => '3')
  const controlFlood = (n: number, ack = 1) => [...heartbeats(n), invoiceGet(ack)].join(RS)

  test('codec c60-8cc1a83ec1: a control-only 32-packet prefix keeps +overflow and fails the arg decode', () => {
    for (const ctl of ['2', '3']) {
      const body = [...Array.from({ length: 32 }, () => ctl), invoiceGet(1)].join(RS)
      const d = decodeProtocolRequest(req(body))
      assert.equal(d.opId, 'engineio:control,+overflow', ctl)
      assert.equal(isSocketIoOverflow(d.opId), true, ctl)
      assert.equal(decodeRequestArgsMeta(req(body), d).decodeSucceeded, false, ctl)
    }
    // Clean twins: a 31-packet heartbeat prefix decodes the trailing event; exactly 32 control packets never overflow.
    const fits = decodeProtocolRequest(req(controlFlood(31)))
    assert.equal(fits.opId, 'ns:/billing|event:invoice_get')
    assert.equal(decodeRequestArgsMeta(req(controlFlood(31)), fits).decodeSucceeded, true)
    const bare = decodeProtocolRequest(req(heartbeats(32).join(RS)))
    assert.equal(bare.opId, 'engineio:control')
    assert.equal(isSocketIoOverflow(bare.opId), false)
  })

  test('FP c60-8cc1a83ec1: a control-only overflow overlaps on either arm', () => {
    assert.equal(overlap(controlFlood(32), anonServed(1)), true)
    assert.equal(overlap(invoiceGet(1), anonServed(1), controlFlood(32), probeServed), true)
  })

  test('FP c60-c0c7d377c8: a malformed / oversized PROBE overlaps symmetrically', () => {
    const quiet = anonPayload(1, '')
    const quietServed = `40/billing,{"sid":"nsAnon31"}`
    const malformed = `42/billing,1["invoice_get",{"id"`
    const oversized = `42/billing,1["invoice_get",{"pad":"${'p'.repeat(262_200)}"}]`
    assert.equal(decodeProtocolRequest(req(malformed)).opId, 'engineio:malformed')
    assert.equal(decodeProtocolRequest(req(oversized)).opId, 'engineio:oversized')
    assert.equal(overlap(quiet, quietServed, malformed), true)
    assert.equal(overlap(quiet, quietServed, oversized), true)
    // Clean twin: the decodable probe on a distinct event does not alias the anon presence_ping.
    assert.equal(overlap(quiet, quietServed), false)
  })

  test('TP clean twin c60-8cc1a83ec1: a non-overflowing heartbeat prefix on a distinct event never aliases', () => {
    assert.equal(overlap(heartbeats(32).join(RS), '6'), false)
    const ping = `42/billing,["presence_ping",{"seq":1}]`
    assert.equal(
      overlap([...heartbeats(31), ping].join(RS), `40/billing,{"sid":"nsAnon31"}`),
      false,
    )
    assert.equal(overlap(controlFlood(31), anonServed(1)), true)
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

    test('FP c60-8cc1a83ec1: invoice_get behind 32 heartbeats on the anon witness rejects as public', () => {
      const v = stage(step('anon_hb_flood', 'control', controlFlood(32), anonServed(1)))
      assert.equal(v.passed, false, v.reason)
      assert.equal(v.public, true, v.reason)
      assert.equal(v.referenceId, 'anon_hb_flood')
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

  test('pin c60-8cc1a83ec1: the control-overflow corpus case hides invoice_get behind 32 heartbeats', () => {
    const pin = loadPin('r305-qa-c60-8cc1a83ec1-socketio-control-overflow-fp')
    assert.deepEqual([pin.side, pin.expected.confirmed], ['fp', false])
    const flood = pinEx(pin, 'anon_hb_flood'),
      prb = pinEx(pin, 'prb')
    assert.equal(flood.persona, null)
    const reqOf = (e: PinExchange): ProtocolRequestInput => ({
      method: e.method,
      path: e.pathAndQuery,
      body: e.requestJson,
    })
    assert.equal(decodeProtocolRequest(reqOf(flood)).opId, 'engineio:control,+overflow')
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
