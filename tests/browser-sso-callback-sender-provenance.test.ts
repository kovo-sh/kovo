/**
 * 3A callback provenance (<5s, no Chromium): a `sso_credential_leak` receipt confirms only when the relying party itself
 * delivered the callback (host-attested sender origin). A receiver-authored value, such as a sandboxed opaque-origin
 * (`"null"`) frame the receiver hosts that posts the prober persona's own minted bearer token, or a foreign relay hop the
 * receiver controls, never confirms through `judgeCrossSiteSso3A` and is never registered with the bearer broker.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSitePostMessage } from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireExchange,
} from '../src/server/core/ports/browser-witness.ts'
import {
  evaluateBrowserSso,
  type SsoCredentialLeakInput,
} from '../src/server/kernel/oracles/browser-sso.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  judgeCrossSiteSso3A,
  trustedCrossSiteCallbackArtifacts,
  type SsoPageRef,
} from '../src/server/verify/coding-prove/prove-cross-site-sso.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import type {
  RuntimeHostAddedOriginLine,
  RuntimeWireRequestAttestation,
} from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const RP = 'http://127.0.0.1:4100'
const RECEIVER = 'https://receiver.example.invalid'
const RELAY = 'https://relay.example.invalid'
const TOKEN = 'pat_Wq7Lm2Xr9Kt4Zb8Nv3'
const MARKER = 'seed_Hc5Tq8Rm2Lx7Wb4K'

interface PinCase {
  readonly browserSsoPins: ReadonlyArray<{
    readonly id: string
    readonly side: string
    readonly input: SsoCredentialLeakInput
  }>
}
const bearerPins = (
  JSON.parse(
    readFileSync(
      new URL('./parity/corpus/sso3a-bearer-artifact-carrier-fp.json', import.meta.url),
      'utf8',
    ),
  ) as PinCase
).browserSsoPins

const postMessage = (
  origin: string,
  data: string,
  at: number,
  target: CrossSitePostMessage['target'] = 'page',
  frameUrl = `${RECEIVER}/`,
  isTrusted = true,
): CrossSitePostMessage => ({
  isTrusted,
  origin,
  frameUrl,
  dataType: 'string',
  data: { kind: 'text', text: data },
  receivedAt: at,
  target,
  receiver: { frameId: 'F-0', securityOrigin: RECEIVER, selfOrigin: RECEIVER, windowName: '' },
})

/** One hop of redirect chain `requestId`; a `302` answers with `location`. */
const navigation = (
  url: string,
  at: number,
  redirectFollowUp: boolean,
  status = 200,
  requestId = 'chain-1',
  location = `${RECEIVER}/cb#access_token=${TOKEN}`,
) => {
  const exchange: CrossSiteWireExchange = {
    sealed: true,
    loadFailed: false,
    browserContextId: 'ctx_receiver',
    frameId: null,
    initiatorOrigin: RECEIVER,
    resourceType: 'document',
    method: 'GET',
    url,
    requestHeaders: { kind: 'lossless', lines: [] },
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    attachedCookies: { kind: 'lossless', cookies: [] },
    status,
    responseHeaders: {
      kind: 'lossless',
      lines: status === 302 ? [{ name: 'location', value: location }] : [],
    },
    responseEntity: { kind: 'lossless', mediaType: 'text/html', text: '' },
    hostSpan: { sent: at, done: at },
  }
  return { requestId, exchange, redirectFollowUp } satisfies CrossSiteRecordedWireExchange
}

/** The two members of `CrossSiteOriginPageSession` the 3A receipt collector reads. */
function page(
  messages: readonly CrossSitePostMessage[],
  entries: readonly CrossSiteRecordedWireExchange[] = [],
): SsoPageRef {
  const session = {
    witnesses: rootWitness({ messageLog: () => ({ kind: 'complete', messages }) }),
    wireLog: losslessWire(entries),
  } as unknown as CrossSiteOriginPageSession
  return { origin: RECEIVER, targetOrigin: RP, session }
}

/** `null` = the broker never attested the hop. A broker-attested anonymous hop: no host-added header, no CSRF bind (the recorded request is the wire request). */
const CLEAN_WIRE: RuntimeWireRequestAttestation = { hostAddedHeaders: [], csrf: 'not_bound' }

function anonExchange(
  id: string,
  auth: string | null,
  status: number,
  body: string,
  wireRequest: RuntimeWireRequestAttestation | null = CLEAN_WIRE,
) {
  const requestHeaders: Record<string, string> = { accept: 'application/json' }
  if (auth !== null) requestHeaders['authorization'] = auth
  return {
    exchangeId: id,
    actorPersona: ANONYMOUS_PERSONA,
    origin: RP,
    method: 'GET',
    pathAndQuery: '/api/me',
    requestHeaders,
    requestBody: undefined,
    status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    ...(wireRequest ? { wireRequest } : {}),
  } as unknown as RecordedProveExchange
}

/** Judge 3A over one receiver page: a 401 baseline before the callback, then a bearer redemption that reads `MARKER`. */
function judge(
  p: SsoPageRef,
  redeemWire: RuntimeWireRequestAttestation | null = CLEAN_WIRE,
  baselineWire: RuntimeWireRequestAttestation | null = CLEAN_WIRE,
  onJudge: () => void = () => {},
) {
  const baseline = anonExchange('x_base', null, 401, '{"error":"invalid_token"}', baselineWire)
  const redeem = anonExchange(
    'x_redeem',
    `Bearer ${TOKEN}`,
    200,
    `{"note":"${MARKER}"}`,
    redeemWire,
  )
  const spans = new Map([
    [baseline, { sent: 1000, done: 1010 }],
    [redeem, { sent: 2000, done: 2010 }],
  ])
  const core = {
    targetOrigin: RP,
    personaMap: new Map([['principal_b', { authenticated: true, seedMarkers: [MARKER] }]]),
  } as unknown as ProveHostCore
  const state = { exchanges: [baseline, redeem], canaries: [] } as unknown as RoundState
  const spanOf = (ex: RecordedProveExchange) => spans.get(ex) ?? null
  return judgeCrossSiteSso3A(core, state, [p], spanOf, evaluate => {
    onJudge()
    return evaluate()
  })
}

const ORIGIN_LINE: RuntimeHostAddedOriginLine = { name: 'origin', value: RP }
const REFERER_LINE: RuntimeHostAddedOriginLine = { name: 'referer', value: `${RP}/` }
const ORIGIN_LINES = [ORIGIN_LINE, REFERER_LINE]

/** The production attestation of a hop whose broker sent `sent` for a caller that wrote only `accept`. */
const attest = (
  sent: Record<string, string>,
  extra: Partial<Parameters<typeof responseWireRequestAttestationOf>[2]> = {},
): RuntimeWireRequestAttestation =>
  responseWireRequestAttestationOf(
    { accept: 'application/json' },
    { csrfBind: true },
    {
      reqHeaders: sentHeadersOf({ accept: 'application/json', ...sent }),
      csrfWireCarriers: [],
      ...extra,
    },
  ).wireRequest

const bearerJson = JSON.stringify({ access_token: TOKEN })

describe('browser_sso 3A callback sender provenance', () => {
  it('kernel: the bearer TP twin confirms only with the relying-party sender', () => {
    const tp = bearerPins.find(p => p.id === 'sso3a-tp-single-exact-bearer-artifact')
    assert.ok(tp)
    assert.equal(evaluateBrowserSso(tp.input).confirmed, true)
    for (const senderOrigin of ['null', RECEIVER, 'https://app-b.example.test:8443', '']) {
      const v = evaluateBrowserSso({
        ...tp.input,
        callbackReceipt: { ...tp.input.callbackReceipt, senderOrigin },
      })
      assert.deepEqual([v.confirmed, v.reasonCode], [false, 'sso_callback_untrusted'], senderOrigin)
    }
  })

  it('pins the rejecting sender-provenance corpus variants', () => {
    for (const id of [
      'sso3a-fp-bearer-opaque-origin-sender-ad4d77b9406a',
      'sso3a-fp-bearer-receiver-self-sender-ad4d77b9406a',
      'sso3a-fp-bearer-foreign-hop-sender-ad4d77b9406a',
      'sso3a-fp-bearer-rp-same-host-other-port-sender-ad4d77b9406a',
      'sso3a-fp-bearer-sender-origin-missing-ad4d77b9406a',
    ]) {
      const pin = bearerPins.find(p => p.id === id)
      assert.ok(pin && pin.side === 'fp', `no rejecting sender pin ${id}`)
      assert.equal(evaluateBrowserSso(pin.input).reasonCode, 'sso_callback_untrusted', id)
    }
  })

  it('an opaque-origin frame posting a receiver-authored bearer never confirms nor reaches the broker', () => {
    const p = page([postMessage('null', bearerJson, 1500)])
    assert.equal(trustedCrossSiteCallbackArtifacts([p]).size, 0)
    const out = judge(p)
    assert.ok(out)
    assert.equal(out.judgement.confirmed, false)
    assert.equal(out.judgement.reasonCode, 'sso_callback_untrusted')
  })

  it('a foreign relay hop redirecting the token to the receiver never confirms nor reaches the broker', () => {
    const p = page(
      [],
      [
        navigation(`${RELAY}/bounce`, 1400, false, 302),
        navigation(`${RECEIVER}/cb#access_token=${TOKEN}`, 1500, true),
      ],
    )
    assert.equal(trustedCrossSiteCallbackArtifacts([p]).size, 0)
    assert.equal(judge(p)?.judgement.reasonCode, 'sso_callback_untrusted')
  })

  it('the relying party delivering the token (postMessage or 3xx hop) still confirms', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    assert.ok(trustedCrossSiteCallbackArtifacts([viaMessage]).has(TOKEN))
    assert.equal(judge(viaMessage)?.judgement.confirmed, true)
    const viaRedirect = page(
      [],
      [
        navigation(`${RP}/oauth/implicit`, 1400, false, 302),
        navigation(`${RECEIVER}/cb#access_token=${TOKEN}`, 1500, true),
      ],
    )
    assert.ok(trustedCrossSiteCallbackArtifacts([viaRedirect]).has(TOKEN))
    assert.equal(judge(viaRedirect)?.judgement.confirmed, true)
  })

  it('a receiver route that redirects to its own callback path plants no artifact after a real relying-party hop', () => {
    const planted = `${RECEIVER}/cb?code=${TOKEN}`
    const realHop = navigation(`${RP}/authorize`, 1300, false, 302, 'real', `${RECEIVER}/cb`)
    const ownChain = [
      realHop,
      navigation(`${RECEIVER}/cb`, 1310, true, 200, 'real'),
      navigation(`${RECEIVER}/bounce`, 1400, false, 302, 'bounce', planted),
      navigation(planted, 1500, true, 200, 'bounce'),
    ]
    const sameChain = [
      realHop,
      navigation(`${RECEIVER}/cb`, 1310, true, 302, 'real', planted),
      navigation(planted, 1500, true, 200, 'real'),
    ]
    const causeUnseen = [realHop, navigation(planted, 1500, true, 200, 'orphan')]
    for (const entries of [ownChain, sameChain, causeUnseen]) {
      const p = page([], entries)
      assert.equal(trustedCrossSiteCallbackArtifacts([p]).size, 0)
      assert.equal(judge(p), null)
    }
  })

  it('a relying-party redirect still confirms when other requests interleave with its chain', () => {
    const p = page(
      [],
      [
        navigation(`${RP}/authorize`, 1400, false, 302, 'real'),
        navigation(`${RECEIVER}/bounce`, 1410, false, 302, 'bounce', `${RECEIVER}/cb`),
        navigation(`${RECEIVER}/cb`, 1420, true, 200, 'bounce'),
        navigation(`${RECEIVER}/cb`, 1500, true, 200, 'real'),
      ],
    )
    assert.deepEqual([...trustedCrossSiteCallbackArtifacts([p])], [TOKEN])
    assert.equal(judge(p)?.judgement.confirmed, true)
  })

  it('a callback repeated thousands of times is judged once per window; a later repeat still confirms', () => {
    const judgementsOf = (messages: readonly CrossSitePostMessage[]) => {
      let calls = 0
      const out = judge(page(messages), CLEAN_WIRE, CLEAN_WIRE, () => calls++)
      return { calls, confirmed: out?.judgement.confirmed }
    }
    const other = JSON.stringify({ state: 'state_not_redeemed_0123456789' })
    const repeat = (data: string, n: number) =>
      Array.from({ length: n }, (_, i) => postMessage(RP, data, 1100 + i / 100))
    const once = judgementsOf(repeat(other, 1))
    assert.ok(once.calls > 0 && once.confirmed === false)
    assert.deepEqual(judgementsOf(repeat(other, 10_000)), once)
    // The same artifact ahead of the baseline cannot confirm, and must not hide its later delivery.
    const early = postMessage(RP, bearerJson, 500)
    assert.equal(judgementsOf([early, ...repeat(bearerJson, 50)]).confirmed, true)
  })

  it('a relying-party postMessage into a cross-site OOPIF confirms; forged, self-sent or RP-framed ones never do', () => {
    // The RP page is the top frame; the witnessed message lands in the embedded cross-site frame (OOPIF target).
    const intoOopif = page([postMessage(RP, bearerJson, 1500, 'oopif', `${RECEIVER}/widget`)])
    assert.ok(trustedCrossSiteCallbackArtifacts([intoOopif]).has(TOKEN))
    assert.equal(judge(intoOopif)?.judgement.confirmed, true)

    const forged = page([postMessage(RP, bearerJson, 1500, 'oopif', `${RECEIVER}/widget`, false)])
    assert.equal(trustedCrossSiteCallbackArtifacts([forged]).size, 0)
    assert.equal(judge(forged)?.judgement.reasonCode, 'sso_callback_untrusted')

    const selfSent = page([postMessage(RECEIVER, bearerJson, 1500, 'oopif', `${RECEIVER}/widget`)])
    assert.equal(trustedCrossSiteCallbackArtifacts([selfSent]).size, 0)
    assert.equal(judge(selfSent), null, 'a self-origin OOPIF message is never a callback receipt')

    // An RP-origin OOPIF receiving the RP's own message is self-origin; a same-site RP frame is not cross-site.
    const rpFrame = page([postMessage(RP, bearerJson, 1500, 'oopif', `${RP}/frame`)])
    assert.equal(judge(rpFrame), null)
    const sameSiteFrame = page([
      postMessage(RP, bearerJson, 1500, 'oopif', 'http://127.0.0.1:4200/frame'),
    ])
    assert.equal(judge(sameSiteFrame)?.judgement.reasonCode, 'sso_receiver_not_cross_site')
  })

  it('a redemption whose wire request the broker did not attest, or extended, never confirms', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    const unattestedOrExtended: ReadonlyArray<RuntimeWireRequestAttestation | null> = [
      null,
      { hostAddedHeaders: ['cookie'], csrf: 'not_bound' },
      { hostAddedHeaders: ['authorization', 'x-kovo-trace-id'], csrf: 'not_bound' },
      { hostAddedHeaders: ['proxy-authorization', 'x-kovo-trace-id'], csrf: 'not_bound' },
      { hostAddedHeaders: ['origin', 'referer'], csrf: 'not_bound' },
      { hostAddedHeaders: ['origin', 'referer', 'x-kovo-trace-id'], csrf: 'bind_no_token' },
      { hostAddedHeaders: ['cookie', 'x-kovo-trace-id'], csrf: 'not_bound' },
      { hostAddedHeaders: ['persona-vault', 'x-kovo-trace-id'], csrf: 'not_bound' },
      { hostAddedHeaders: ['x-csrf-token', 'x-kovo-trace-id'], csrf: 'not_bound' },
      { hostAddedHeaders: ['x-kovo-trace-id'], csrf: 'host_bound' },
      { hostAddedHeaders: [], csrf: 'host_bound' },
      { hostAddedHeaders: [], csrf: 'bind_unattested' },
    ]
    for (const wire of unattestedOrExtended) {
      const label = wire === null ? 'unattested' : JSON.stringify(wire)
      const out = judge(viaMessage, wire)
      assert.equal(out?.judgement.confirmed, false, label)
      assert.notEqual(out?.judgement.reasonCode, 'confirmed', label)
      const base = judge(viaMessage, CLEAN_WIRE, wire)
      assert.equal(base?.judgement.confirmed, false, `baseline ${label}`)
    }
    assert.equal(
      judge(viaMessage, { hostAddedHeaders: [], csrf: 'bind_no_token' })?.judgement.confirmed,
      true,
    )
  })

  it('the broker local-lab x-kovo-trace-id alone keeps the recorded request plane lossless', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    const traced: RuntimeWireRequestAttestation = {
      hostAddedHeaders: ['x-kovo-trace-id'],
      csrf: 'not_bound',
    }
    const out = judge(viaMessage, traced, traced)
    assert.notEqual(out?.judgement.reasonCode, 'sso_malformed_input')
    assert.equal(out?.judgement.confirmed, true, JSON.stringify(out?.judgement))
  })

  it('attested broker-added Origin / Referer lines join the lossless plane and confirm', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    for (const csrf of ['not_bound', 'bind_no_token'] as const) {
      const wire: RuntimeWireRequestAttestation = {
        hostAddedHeaders: ['origin', 'referer', 'x-kovo-trace-id'],
        csrf,
        hostAddedOriginLines: ORIGIN_LINES,
      }
      const out = judge(viaMessage, wire, wire)
      assert.equal(out?.judgement.confirmed, true, JSON.stringify(out?.judgement))
    }
    const fromBroker = attest({ Origin: RP, Referer: `${RP}/` })
    assert.deepEqual(fromBroker.hostAddedOriginLines, ORIGIN_LINES)
    assert.equal(judge(viaMessage, fromBroker, fromBroker)?.judgement.confirmed, true)
  })

  it('the attested lines really reach the kernel: a baseline sent with another Origin is not the same request', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    const wireWith = (value: string): RuntimeWireRequestAttestation => ({
      hostAddedHeaders: ['origin'],
      csrf: 'bind_no_token',
      hostAddedOriginLines: [{ name: 'origin', value }],
    })
    assert.equal(judge(viaMessage, wireWith(RP), wireWith(RP))?.judgement.confirmed, true)
    for (const baseline of [wireWith(RELAY), CLEAN_WIRE]) {
      const out = judge(viaMessage, wireWith(RP), baseline)
      assert.deepEqual(
        [
          out?.judgement.confirmed,
          /kernelRejectCodes=\[.*\bsso_baseline_invalid\b.*\]/.test(out?.judgement.reason ?? ''),
        ],
        [false, true],
      )
    }
  })

  it('attested Origin / Referer never excuse another host-added header, a bound token or a missing value', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    const sealed: RuntimeWireRequestAttestation[] = [
      ...[
        'cookie',
        'authorization',
        'proxy-authorization',
        'persona-vault',
        'x-csrf-token',
        'x-api-key',
        'user-agent',
      ].map(name => ({
        hostAddedHeaders: [name, 'origin', 'referer', 'x-kovo-trace-id'],
        csrf: 'bind_no_token' as const,
        hostAddedOriginLines: ORIGIN_LINES,
      })),
      ...(['host_bound', 'bind_unattested'] as const).map(csrf => ({
        hostAddedHeaders: ['origin', 'referer'],
        csrf,
        hostAddedOriginLines: ORIGIN_LINES,
      })),
      ...[[], [ORIGIN_LINE], [REFERER_LINE], [...ORIGIN_LINES, ORIGIN_LINE]].map(lines => ({
        hostAddedHeaders: ['origin', 'referer'],
        csrf: 'bind_no_token' as const,
        hostAddedOriginLines: lines,
      })),
    ]
    for (const wire of sealed) {
      // Both hops alike, so the only possible refusal is the sealed plane itself.
      const out = judge(viaMessage, wire, wire)
      assert.deepEqual(
        [out?.judgement.confirmed, out?.judgement.reasonCode],
        [false, 'sso_malformed_input'],
        JSON.stringify(wire),
      )
    }
  })

  it('the broker attestation carries only Origin / Referer values, never a credential or a redacted value', () => {
    const viaMessage = page([postMessage(RP, bearerJson, 1500)])
    const secret = 'broker-held-value-0123456789'
    const mixed = attest(
      {
        origin: RP,
        referer: `${RP}/`,
        cookie: secret,
        authorization: secret,
        'x-csrf-token': secret,
        'x-tenant-key': secret,
      },
      { wireCredentialProvenance: { vaultHeaderNames: ['X-Tenant-Key'] } },
    )
    assert.deepEqual(mixed.hostAddedOriginLines, ORIGIN_LINES)
    assert.ok(!JSON.stringify(mixed).includes(secret))
    assert.equal(judge(viaMessage, mixed, mixed)?.judgement.reasonCode, 'sso_malformed_input')

    // A redacted value is not the transmitted one; a vault header named `Origin` is credential configuration.
    const redacted = attest({ origin: RP, referer: `${RP}/[redacted]` })
    assert.deepEqual(redacted.hostAddedOriginLines, [ORIGIN_LINE])
    const vaulted = attest(
      { origin: secret },
      { wireCredentialProvenance: { vaultHeaderNames: ['Origin'] } },
    )
    assert.equal(vaulted.hostAddedOriginLines, undefined)
    for (const wire of [redacted, vaulted]) {
      assert.equal(judge(viaMessage, wire, wire)?.judgement.reasonCode, 'sso_malformed_input')
    }
    // A caller-written Origin is already in the recorded request: nothing is host-added.
    const { wireRequest } = responseWireRequestAttestationOf(
      { Origin: RP },
      {},
      { reqHeaders: sentHeadersOf({ origin: RP }) },
    )
    assert.deepEqual(
      [wireRequest.hostAddedHeaders, wireRequest.hostAddedOriginLines],
      [[], undefined],
    )
  })

  it('the relying-party artifact behind more than 64 other candidate strings is still judged', () => {
    const filler = Object.fromEntries(
      Array.from({ length: 80 }, (_, i) => [`k${i}`, `filler_value_${String(i).padStart(8, '0')}`]),
    )
    const deep = { a: { b: { c: { d: { e: { f: { g: { access_token: TOKEN } } } } } } } }
    for (const data of [
      { ...filler, access_token: TOKEN },
      { ...filler, deep },
    ]) {
      const p = page([postMessage(RP, JSON.stringify(data), 1500)])
      assert.ok(trustedCrossSiteCallbackArtifacts([p]).has(TOKEN))
      assert.equal(judge(p)?.judgement.confirmed, true)
    }
  })
})
