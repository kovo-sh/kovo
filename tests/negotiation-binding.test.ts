/**
 * COUNCIL-ARM-IDENTITY W0-NEG: the parser-free proactive negotiation binding (`negotiationPlanesBind`) and the host
 * control alignment that lets a control bind it (`withRecordedNegotiation` / `probeAnonReplayHeaders`).
 *
 * Kernel rule: raw header-name repeats first (`Accept` + `accept` never binds), then an exact per-name match where an
 * absent line binds only an absent one (never a wildcard); a one-sided vendor, `application/json` or wildcard `Accept`
 * never binds. Host rule: the broker puts no default `Accept` behind an omitted line (the recorded negotiation plane is
 * the wire one), and every host control carries the probe's recorded wire negotiation lines in place of its own.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { withRecordedNegotiation } from '../src/server/boundary/transport/broker-request-send.ts'
import type { WireCredentialProvenance } from '../src/server/core/ports/kernel-host-ports.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { WireHeaderLine } from '../src/server/kernel/ir/types-wire.ts'
import {
  isProactiveNegotiationHeader,
  negotiationPlanesBind,
} from '../src/server/kernel/support/negotiation-binding.ts'
import { targetOf } from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import {
  readGroupBinding,
  type ProtocolReadArm,
} from '../src/server/kernel/oracles/protocol-state-readback.ts'
import { sameRequestPlane } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { KERNEL_SUPPORT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/kernel-support.ts'
import { probeAnonReplayHeaders } from '../src/server/verify/coding-prove/prove-anon-replay-headers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { sentHeaderFields, type SentRequestHeaders } from '../src/server/core/http/header-planes.ts'

const ANY_MEDIA = '*/*'
const BROWSER_ACCEPT = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
const VENDOR = 'application/vnd.org-b+json'
/** The default `Accept` the broker transport used to put behind an omitted line (pre c60-54db0bb06b). */
const LEGACY_TRANSPORT_ACCEPT = 'text/html, application/json;q=0.9, */*;q=0.1'
const lines = (record: Readonly<Record<string, string>>): readonly WireHeaderLine[] =>
  Object.entries(record)
const bind = (a: Readonly<Record<string, string>>, b: Readonly<Record<string, string>>) =>
  negotiationPlanesBind(lines(a), lines(b))
const DIFFERS = { ok: false, reason: 'negotiation_differs' } as const
const DUPLICATE = { ok: false, reason: 'duplicate_header_key' } as const

describe('negotiationPlanesBind', () => {
  it('rejects a one-sided vendor or application/json Accept, either side', () => {
    for (const accept of [VENDOR, 'application/json']) {
      assert.deepEqual(
        bind({ 'x-org-id': 'org-a' }, { 'x-org-id': 'org-a', Accept: accept }),
        DIFFERS,
      )
      assert.deepEqual(bind({ accept }, {}), DIFFERS)
    }
    assert.deepEqual(bind({ 'accept-language': 'de' }, {}), DIFFERS)
  })

  it('checks raw header-name repeats before any negotiation value', () => {
    // Identical repeats on both sides still never bind: a first-wins server may read either line.
    const repeated = { Accept: VENDOR, accept: ANY_MEDIA }
    assert.deepEqual(bind(repeated, repeated), DUPLICATE)
    assert.deepEqual(bind({}, repeated), DUPLICATE)
    assert.deepEqual(
      bind({ ' Accept': ANY_MEDIA, ACCEPT: ANY_MEDIA }, { accept: ANY_MEDIA }),
      DUPLICATE,
    )
    // Any repeated name, negotiation or not, fails closed before the (matching) negotiation plane is read.
    assert.deepEqual(
      bind({ 'X-Org': 'a', 'x-org': 'b', accept: VENDOR }, { accept: VENDOR }),
      DUPLICATE,
    )
  })

  it('binds an absent Accept / Accept-Language only to an absent one, never to an explicit wildcard', () => {
    // c60-54db0bb06b: an omitted Accept rides the wire as the transport default, never as `*/*`.
    assert.deepEqual(bind({}, { Accept: ANY_MEDIA }), DIFFERS)
    assert.deepEqual(bind({ accept: ANY_MEDIA }, {}), DIFFERS)
    assert.deepEqual(bind({}, { accept: LEGACY_TRANSPORT_ACCEPT }), DIFFERS)
    assert.deepEqual(bind({ 'Accept-Language': ' * ' }, {}), DIFFERS)
    assert.deepEqual(bind({}, { accept: '*/*;q=1' }), DIFFERS)
    assert.deepEqual(bind({ 'x-org-id': 'org-a' }, { 'x-org-id': 'org-a' }), { ok: true })
    // The exact recorded wire Accept on both arms binds; a transport default beside an explicit `*/*` never does.
    assert.deepEqual(
      bind({ accept: LEGACY_TRANSPORT_ACCEPT }, { Accept: ` ${LEGACY_TRANSPORT_ACCEPT} ` }),
      { ok: true },
    )
    assert.deepEqual(bind({ accept: LEGACY_TRANSPORT_ACCEPT }, { accept: ANY_MEDIA }), DIFFERS)
  })

  it('binds exactly matching negotiation (trimmed values, any name casing) and ignores other headers', () => {
    assert.deepEqual(
      bind(
        { Accept: VENDOR, 'Accept-Language': 'en-US', 'content-type': 'application/json' },
        { accept: ` ${VENDOR} `, 'accept-language': 'en-US', 'x-trace': '1' },
      ),
      { ok: true },
    )
    assert.deepEqual(bind({ accept: BROWSER_ACCEPT }, { accept: ANY_MEDIA }), DIFFERS)
    assert.equal(isProactiveNegotiationHeader('content-type'), false)
  })

  it('registers every reason as a kernel-support reject code', () => {
    for (const code of ['duplicate_header_key', 'negotiation_differs'])
      assert.equal(KERNEL_SUPPORT_REJECT_CODES.kernel[code], 'inconclusive')
  })
})

describe('systemic-26b15aeae5: an unrecorded request header plane never binds as an observed empty one', () => {
  it('negotiationPlanesBind: unrecorded on both arms (null / undefined) is negotiation_unobserved', () => {
    const unobserved = { ok: false, reason: 'negotiation_unobserved' }
    for (const [a, b] of [
      [null, null],
      [undefined, undefined],
      [null, undefined],
    ] as const)
      assert.deepEqual(negotiationPlanesBind(a, b), unobserved)
    assert.deepEqual(negotiationPlanesBind([], []), { ok: true })
  })

  it('tenancy sameRequestPlane: both reads with no recorded header plane never bind; observed empty planes do', () => {
    const read = (
      requestHeaders: TenancyCanaryExchange['requestHeaders'],
      id: string,
    ): TenancyCanaryExchange => ({
      exchangeId: id,
      seq: 1,
      origin: 'https://app-a.test',
      method: 'GET',
      path: '/api/notes/7',
      ...(requestHeaders === undefined ? {} : { requestHeaders }),
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"id":"7"}',
      actorPersona: 'owner_a',
      actorTenant: 'tenant-a',
      actorRole: 'owner',
    })
    const pair = (h: TenancyCanaryExchange['requestHeaders']) => {
      const [a, b] = [read(h, 'r1'), read(h, 'r2')]
      const [fa, fb] = [
        buildOracleFactGraph([a]).exchanges[0]!,
        buildOracleFactGraph([b]).exchanges[0]!,
      ]
      return sameRequestPlane(a, fa, b, fb)
    }
    assert.equal(pair(undefined), false)
    assert.equal(pair({}), true)
  })
})

describe('host control negotiation alignment', () => {
  const align = (control: Record<string, string>, recorded: Record<string, string>) =>
    withRecordedNegotiation(control, recorded, isProactiveNegotiationHeader)

  it('copies a browser probe recorded Accept / Accept-Language onto a fetch-shaped control', () => {
    const probe = { Accept: BROWSER_ACCEPT, 'Accept-Language': 'en-US', 'x-org-id': 'org-a' }
    const control = align({ accept: ANY_MEDIA, 'x-org-id': 'org-a' }, probe)
    assert.deepEqual(control, {
      'x-org-id': 'org-a',
      Accept: BROWSER_ACCEPT,
      'Accept-Language': 'en-US',
    })
    assert.deepEqual(bind(control, probe), { ok: true })
  })

  it('drops a control-only vendor Accept when the probe sent none', () => {
    const control = align({ Accept: VENDOR, 'x-org-id': 'org-a' }, { 'x-org-id': 'org-a' })
    assert.deepEqual(control, { 'x-org-id': 'org-a' })
    assert.deepEqual(bind(control, { 'x-org-id': 'org-a' }), { ok: true })
  })

  it('keeps an already aligned control verbatim and never replays a vault-redacted value', () => {
    assert.deepEqual(align({ Accept: ANY_MEDIA, b: '1' }, { accept: ANY_MEDIA }), {
      Accept: ANY_MEDIA,
      b: '1',
    })
    const redacted = { accept: '[persona:owner_a:secret]' }
    const control = align({ accept: VENDOR }, redacted)
    assert.deepEqual(control, {})
    assert.deepEqual(bind(control, redacted), DIFFERS)
  })

  it('copies recorded repeats verbatim so the kernel rejects the pair', () => {
    const probe = { Accept: VENDOR, accept: ANY_MEDIA }
    const control = align({}, probe)
    assert.deepEqual(control, probe)
    assert.deepEqual(bind(control, probe), DUPLICATE)
  })

  it('the anonymous replay of a recorded probe carries its broker-recorded wire negotiation', () => {
    const provenance: WireCredentialProvenance = {
      authenticated: true,
      source: 'persona_vault',
      sources: ['persona_vault'],
      personaHandle: 'owner_a',
      session: null,
      headerNames: ['authorization'],
      cookieNames: [],
      vaultCookieNames: [],
      jarCookieNames: [],
      vaultHeaderNames: ['authorization'],
      callerAuthHeaderNames: [],
      authMutated: false,
    }
    const factLog = new HostFactLog()
    factLog.recordExchange({
      exchangeId: 'gx-probe',
      method: 'GET',
      origin: 'http://127.0.0.1:9',
      pathAndQuery: '/api/notes/1',
      status: 200,
      actor: 'owner_a',
      requestHeaders: { accept: BROWSER_ACCEPT, 'accept-language': 'en-US', 'x-org-id': 'org-a' },
      wireCredentialProvenance: provenance,
    })
    const counters: string[] = []
    const core = testProveHostCore({
      personas: [testProvePersona('owner_a', 'tenant-a', 'owner')],
      evidence: { kind: 'recorded', factLog, recordedIds: new Set(['gx-probe']) },
      onCounter: name => counters.push(name),
    })
    const out = probeAnonReplayHeaders(core, {
      exchangeId: 'gx-probe',
      actorPersona: 'owner_a',
      requestHeaders: { Accept: VENDOR, 'x-org-id': 'org-a', Authorization: 'Bearer owner-a' },
    })
    assert.equal(out.attested, true)
    assert.deepEqual(out.headers, {
      'x-org-id': 'org-a',
      accept: BROWSER_ACCEPT,
      'accept-language': 'en-US',
    })
    assert.deepEqual(
      counters.filter(c => c.startsWith('coding_prove.control.')),
      ['coding_prove.control.negotiation_aligned'],
    )
  })
})

describe('broker wire Accept parity (c60-54db0bb06b)', () => {
  it('sends exactly the recorded Accept: none behind an omitted line, the caller value otherwise', async t => {
    const seen: (string | undefined)[] = []
    const server = await listenDisposable(t, (req, res) => {
      seen.push(req.headers.accept)
      res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    })
    const broker = new SealedRunBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      origin: server.origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 1000,
      canRead: o => new URL(o).origin === server.origin,
      audit: () => undefined,
      personas: new Map(),
      secrets: [],
    }
    const send = (headers: Record<string, string>) =>
      broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: server.origin,
          method: 'GET',
          pathAndQuery: '/api/notes/1',
          headers,
        },
        grant,
        new AbortController().signal,
      )
    const omitted = await send({ 'x-org-id': 'org-a' })
    const wildcard = await send({ 'x-org-id': 'org-a', Accept: ANY_MEDIA })
    const omittedAgain = await send({ 'x-org-id': 'org-a' })
    assert.deepEqual(seen, [undefined, ANY_MEDIA, undefined])
    const recordedAccept = (h: SentRequestHeaders) =>
      Object.entries(sentHeaderFields(h))
        .filter(([n]) => n.toLowerCase() === 'accept')
        .map(([, v]) => v)
    assert.deepEqual(recordedAccept(omitted.reqHeaders), [])
    assert.deepEqual(recordedAccept(wildcard.reqHeaders), [ANY_MEDIA])
    // The recorded planes bind exactly as the wire did: omitted vs `*/*` never, omitted vs omitted always.
    assert.deepEqual(
      negotiationPlanesBind(
        lines(sentHeaderFields(omitted.reqHeaders)),
        lines(sentHeaderFields(wildcard.reqHeaders)),
      ),
      DIFFERS,
    )
    assert.deepEqual(
      negotiationPlanesBind(
        lines(sentHeaderFields(omitted.reqHeaders)),
        lines(sentHeaderFields(omittedAgain.reqHeaders)),
      ),
      { ok: true },
    )
  })
})

describe('protocol-state readbacks: an unrecorded header plane is unobserved negotiation (c60-cd586bcd7f)', () => {
  const read = (
    exchangeId: string,
    seq: number,
    requestHeaders?: Record<string, string>,
  ): ProtocolReadArm => ({
    exchangeId,
    seq,
    origin: 'https://app-a.test',
    method: 'GET',
    pathAndQuery: '/api/me',
    status: 200,
    principalId: 'alice',
    credentialFingerprint: 'fp-alice',
    responseJson: { role: 'member' },
    ...(requestHeaders === undefined ? {} : { requestHeaders }),
    armIdentity: PRE_W1_ARM_IDENTITY,
  })
  const bound = (arms: readonly ProtocolReadArm[]) =>
    readGroupBinding(
      arms,
      arms.map(a => targetOf(a)!),
      'https://app-a.test',
      'one_principal',
    )?.bound
  const json = { accept: 'application/json' }

  it('two readbacks recording one Accept line bind; an absent record beside it, or on both, never does', () => {
    assert.equal(bound([read('before', 1, json), read('after', 2, json)]), true)
    assert.equal(bound([read('before', 1, {}), read('after', 2, {})]), true)
    assert.equal(bound([read('before', 1, json), read('after', 2)]), false)
    assert.equal(bound([read('before', 1, {}), read('after', 2)]), false)
    assert.equal(bound([read('before', 1), read('after', 2)]), false)
  })
})
