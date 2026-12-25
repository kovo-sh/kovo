/**
 * Request-broker split parity: `broker.ts` was decomposed into layered `broker-*.ts` modules
 * (recording -> jar -> circuit -> admission -> http -> ws -> `RequestBroker`, plus pure
 * helpers in `broker-helpers.ts`). These checks pin that
 * the split stays invisible to callers: the public surface re-exported from `broker.ts` is the same
 * set of runtime objects, `RequestBroker` keeps every public method, and one exchange still flows
 * through every layer (admission, jar Set-Cookie / CSRF capture, CSRF binding, per-run disposal).
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { describe, it } from 'node:test'
// Import the base layers before `broker.ts`: each must evaluate without a runtime import cycle.
import { BrokerRecordingBase } from '../src/server/boundary/transport/broker-recording.ts'
import {
  BrokerJarBase,
  resolveJarKey as jarResolveJarKey,
} from '../src/server/boundary/transport/broker-jar.ts'
import { BrokerCircuitBase } from '../src/server/boundary/transport/broker-admission-helpers.ts'
import { BrokerAdmissionBase } from '../src/server/boundary/transport/broker-admission.ts'
import { BrokerHttpBase } from '../src/server/boundary/transport/broker-http.ts'
import { BrokerWsBase } from '../src/server/boundary/transport/broker-ws.ts'
import * as types from '../src/server/boundary/transport/broker-types.ts'
import * as broker from '../src/server/boundary/transport/broker.ts'
import { BrokerDenied, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type {
  AllowedAdmissionDecision,
  BrokerAuditMeta,
  BrokerExchangeResult,
  BrokerHttpRequest,
  BrokerLoadEvent,
  BrokerLoadEventKind,
  BrokerMultipartPart,
  BrokerOptions,
  BrokerWebsocketFrame,
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  JarRotationDelta,
  Grant,
  GrantScopeCheck,
  IsolatedPersonaSession,
  JarKeyScope,
  MintIsolatedSessionHandler,
  MintIsolatedSessionInput,
  PublicAddress,
  PublicObservation,
  RawHttpResponse,
  ResolvedJarKey,
  Resolver,
  RouteScope,
  SetCookieSummary,
  TlsMetadata,
  Transport,
  WebsocketTransport,
  WireCredentialProvenance,
  WireCredentialSource,
} from '../src/server/boundary/transport/broker.ts'
import { brokerRunStateCounts } from './helpers/broker-run-state.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

/** Compile-time pin: every type `broker.ts` exported before the split still resolves from it. */
export type BrokerSplitTypeSurface = [
  AllowedAdmissionDecision,
  BrokerAuditMeta,
  BrokerExchangeResult,
  BrokerHttpRequest,
  BrokerLoadEvent,
  BrokerLoadEventKind,
  BrokerMultipartPart,
  BrokerOptions,
  BrokerWebsocketFrame,
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
  JarRotationDelta,
  Grant,
  GrantScopeCheck,
  IsolatedPersonaSession,
  JarKeyScope,
  MintIsolatedSessionHandler,
  MintIsolatedSessionInput,
  PublicAddress,
  PublicObservation,
  RawHttpResponse,
  ResolvedJarKey,
  Resolver,
  RouteScope,
  SetCookieSummary,
  TlsMetadata,
  Transport,
  WebsocketTransport,
  WireCredentialProvenance,
  WireCredentialSource,
]

const PRE_SPLIT_VALUE_EXPORTS = [
  'BrokerApprovalRequired',
  'BrokerCircuitOpen',
  'BrokerDenied',
  'BrokerThrottled',
  'DEFAULT_MAX_REDACTED_SECRETS_PER_RUN',
  'EXTERNAL_APEX_MAX_RPS_CAP',
  'EXTERNAL_ORIGIN_MAX_IN_FLIGHT',
  'EXTERNAL_ORIGIN_MAX_RPS_CAP',
  'HARD_MAX_REDACTED_SECRETS_PER_RUN',
  'LOOPBACK_ORIGIN_MAX_IN_FLIGHT',
  'LOOPBACK_ORIGIN_MAX_RPS_CAP',
  'RedactionCapacityError',
  'RequestBroker',
  'collectExchangeSecretMatches',
  'isLoopbackOrigin',
  'resolveJarKey',
  'routeCircuitKey',
  'routeScopeForHop',
  'routeTemplateForPath',
  'websocketResultToExchange',
] as const

const PRE_SPLIT_PUBLIC_METHODS = [
  'closeTransport',
  'disposeRun',
  'emitRestoreDegradationEvent',
  'executeHttp',
  'getAdmissionEngine',
  'getApexBucketCount',
  'getCircuitState',
  'getIpBucketCount',
  'getIpInFlight',
  'getOriginInFlight',
  'getRegisteredSecrets',
  'getRouteCircuitState',
  'getStorage',
  'invalidateAndRemintPersonaSession',
  'isCircuitOpen',
  'isOriginExclusivelyHeld',
  'isRouteCircuitOpen',
  'probeWebsocket',
  'purgeSessionJars',
  'resetCircuit',
  'resolveJarKey',
  'revokeScope',
  'jarRotationDeltaForBrowser',
  'sessionCookiesForBrowser',
  'setMintIsolatedSession',
  'setReauth',
  'syncObservedCsrfToken',
  'tryCheckGrantScope',
  'tryValidateRequestAdmission',
] as const

const origin = 'https://app.split-parity.example'
const publicAddr: PublicAddress = { address: '93.184.216.34', family: 4 }

function makeGrant(): Grant {
  return {
    origin,
    tier: 1,
    maxRpsPerOrigin: 50,
    canRead: value => value === origin,
    audit: () => {},
  }
}

describe('request broker split parity', () => {
  it('re-exports the pre-split value surface as the identical runtime objects', () => {
    const exported = broker as Record<string, unknown>
    for (const name of PRE_SPLIT_VALUE_EXPORTS)
      assert.notEqual(exported[name], undefined, `broker.ts still exports ${name}`)
    for (const name of [
      'BrokerDenied',
      'BrokerCircuitOpen',
      'BrokerThrottled',
      'BrokerApprovalRequired',
      'RedactionCapacityError',
      'routeCircuitKey',
      'routeScopeForHop',
      'routeTemplateForPath',
      'collectExchangeSecretMatches',
    ] as const) {
      assert.equal(
        exported[name],
        (types as Record<string, unknown>)[name],
        `${name} is re-exported, not copied`,
      )
    }
    assert.equal(broker.resolveJarKey, jarResolveJarKey)
    assert.equal(
      broker.DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
      types.DEFAULT_MAX_REDACTED_SECRETS_PER_RUN,
    )
    assert.ok(
      new broker.BrokerThrottled('https://a.example', 1, 'throttled') instanceof
        broker.BrokerCircuitOpen,
    )
  })

  it('keeps the retired DNS/TLS/public-root recon helpers and the transport barrel deleted', () => {
    const proto = RequestBroker.prototype as unknown as Record<string, unknown>
    for (const name of ['readPublicRoot', 'inspectDns', 'inspectTls', 'isOfflineMode'])
      assert.equal(name in proto, false, `RequestBroker.${name} must stay deleted`)
    const barrel = new URL('../src/server/boundary/transport/index.ts', import.meta.url)
    assert.equal(existsSync(barrel), false, 'boundary/transport/index.ts barrel must stay deleted')
  })

  it('keeps the uncalled diagnostic/cleanup broker methods deleted', () => {
    const proto = RequestBroker.prototype as unknown as Record<string, unknown>
    for (const name of [
      'resolveEffectiveLoadPolicy',
      'getRunStateCounts',
      'getTransportSummary',
      'revokeOrigin',
      'executeCleanupHttp',
      'executeHttpInternal',
      'getPersonaScopeMismatches',
    ])
      assert.equal(name in proto, false, `RequestBroker.${name} must stay deleted`)
  })

  it('keeps RequestBroker as one concrete class over the layered bases with every public method', () => {
    const instance = new SealedRunBroker({ resolve: async () => [publicAddr] })
    for (const base of [
      BrokerRecordingBase,
      BrokerJarBase,
      BrokerCircuitBase,
      BrokerAdmissionBase,
      BrokerHttpBase,
      BrokerWsBase,
    ]) {
      assert.ok(instance instanceof base, `RequestBroker extends ${base.name}`)
    }
    for (const name of PRE_SPLIT_PUBLIC_METHODS) {
      assert.equal(
        typeof (instance as unknown as Record<string, unknown>)[name],
        'function',
        `RequestBroker#${name}`,
      )
    }
    const scope = {
      runId: 'run-a',
      assignmentKey: 'asg',
      role: 'agent',
      persona: 'owner',
      session: 's1',
    }
    assert.deepEqual(instance.resolveJarKey(scope), broker.resolveJarKey(scope))
    instance.closeTransport()
  })

  it('captures a jar CSRF cookie, binds it decoded on the next hop, and disposes per-run state', async () => {
    const seen: Array<{ path: string; headers: Record<string, string> }> = []
    const transport: Transport = async (url, _address, _signal, options) => {
      seen.push({ path: url.pathname, headers: { ...(options?.headers ?? {}) } })
      const headers: RawHttpResponse['headers'] =
        url.pathname === '/login'
          ? {
              'content-type': 'text/plain',
              'set-cookie': ['XSRF-TOKEN=split%2Bparity%20token; Path=/'],
            }
          : { 'content-type': 'application/json' }
      return { status: 200, headers, body: '{"ok":true}', bodyBytes: 11 }
    }
    const instance = new SealedRunBroker({ resolve: async () => [publicAddr], transport })
    const runId = 'run-split-parity'
    const grant = makeGrant()
    const signal = AbortSignal.timeout(10_000)

    const first = await instance.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/login',
        runId,
        session: 'smoke',
      },
      grant,
      signal,
    )
    assert.equal(first.status, 200)
    assert.equal(brokerRunStateCounts(instance, runId).sessionJars, 1)

    await instance.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin,
        method: 'GET',
        pathAndQuery: '/api/items',
        runId,
        session: 'smoke',
        csrfBind: true,
      },
      grant,
      signal,
    )
    const bound = seen.at(-1)!
    assert.equal(bound.path, '/api/items')
    assert.match(
      bound.headers.cookie ?? bound.headers.Cookie ?? '',
      /XSRF-TOKEN=split%2Bparity%20token/,
    )
    assert.ok(
      Object.values(bound.headers).includes('split+parity token'),
      'CSRF header carries the decoded jar token',
    )

    instance.disposeRun(runId)
    assert.deepEqual(brokerRunStateCounts(instance, runId), {
      sessionJars: 0,
      hasScopeRevision: false,
      personaSessionOwners: 0,
      personaScopeMismatches: 0,
      ephemeralTokenDigests: 0,
      redactedSecrets: 0,
    })
  })

  it('keeps the double-submit cookie in a full jar and reports each evicted CSRF slot', async () => {
    const events: Array<{ kind: string; detail: Record<string, unknown> | undefined }> = []
    let cookie = ''
    const transport: Transport = async (url, _address, _signal, options) => {
      const sent = Object.entries(options?.headers ?? {})
      cookie = String(sent.find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? '')
      const name = url.pathname === '/login' ? 'XSRF-TOKEN' : `pref${url.pathname.split('/')[1]}`
      const headers = {
        'content-type': 'application/json',
        'set-cookie': [`${name}=value-of-${name}; Path=/`],
        'x-csrf-token': `token-of-${url.pathname}`,
      }
      return { status: 200, headers, body: '{}', bodyBytes: 2 }
    }
    const event = (_r: unknown, kind: string, _m: string, detail?: Record<string, unknown>) =>
      void events.push({ kind, detail })
    const instance = new SealedRunBroker({
      ...{ resolve: async () => [publicAddr], transport, maxCookiesPerJar: 2 },
      storage: { event } as never,
    })
    for (const pathAndQuery of ['/login', '/1/x', '/2/x', '/3/x'])
      await instance.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          ...{ origin, method: 'GET', pathAndQuery, runId: 'run-ceiling', session: 'smoke' },
        },
        makeGrant(),
        AbortSignal.timeout(10_000),
      )
    assert.match(cookie, /XSRF-TOKEN=/)
    const evicted = events.filter(e => e.kind === 'broker.session_jar.custody_evicted')
    const byCustody = (custody: string) => evicted.filter(e => e.detail?.['custody'] === custody)
    assert.deepEqual(
      byCustody('cookie').map(e => e.detail?.['names']),
      [['pref1'], ['pref2']],
    )
    assert.equal(byCustody('csrf').length, 2)
    instance.closeTransport()
  })
})
