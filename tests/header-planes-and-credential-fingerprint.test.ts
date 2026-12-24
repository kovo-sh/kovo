/**
 * TYPE-SAFETY-ADT-B Part 1: branded header planes + pre-redaction `credentialFingerprint` plumbing.
 *
 * 1. `singleHeaderValue` is a lossless, case-insensitive (ASCII) lookup that fails closed on a duplicate `Host` /
 *    `Authorization` instead of folding last-wins.
 * 2. `scrubOutboundRequestPlane` (broker) hashes the principal fingerprint BEFORE redaction: a rotated token yields a
 *    distinct digest, a replayed one the identical digest, and neither the plane nor the digest carries the secret.
 * 3. Real loopback: a production `RequestBroker` behind `createV9BrokerTransport` (`live-egress.ts`) carries the same
 *    distinction onto the engine response, the recorded exchange and the host fact log, with zero raw secret leakage.
 *
 * 4. The three header-plane brands live in `src/shared/brands.ts` and are registered with `header-planes.ts` as their
 *    single owner in `scripts/brand-registry.json` (`check-brand-casts` rule 6: no tag re-declared elsewhere).
 *
 * Defensive QA verification only: benign GETs to a host-owned loopback fixture.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer, type IncomingHttpHeaders } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'

import { createSecretNeedleBuilder } from '../src/server/boundary/custody/vault-secret-needles.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { scrubOutboundRequestPlane } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  asScrubbedOutboundHeaders,
  singleHeaderValue,
  toLosslessHeaderList,
} from '../src/server/core/http/header-planes.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { createHostFactLog } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'

const brokerStore = primedEventStore('header-planes-and-credential-fingerprint', after)

const repoFile = (rel: string): string =>
  readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8')
const HEADER_PLANE_BRANDS = ['RawCallerHeaders', 'ScrubbedOutboundHeaders', 'LosslessHeaderList']

describe('header-plane brands are centralized and registered', () => {
  it('registers each header-plane brand with header-planes.ts as its single owner', () => {
    const registry = JSON.parse(repoFile('scripts/brand-registry.json')) as {
      brands: Record<string, { ownerFile: string }>
    }
    for (const name of HEADER_PLANE_BRANDS) {
      assert.equal(registry.brands[name]?.ownerFile, 'src/server/core/http/header-planes.ts', name)
      assert.match(
        repoFile('src/shared/brands.ts'),
        new RegExp(`^export type ${name}\\b`, 'm'),
        name,
      )
    }
  })

  it('header-planes.ts declares no brand tag of its own', () => {
    assert.doesNotMatch(repoFile('src/server/core/http/header-planes.ts'), /unique symbol/)
  })
})

const SHA256_HEX = /^[0-9a-f]{64}$/
const token = (): string => `tok_${randomBytes(16).toString('hex')}`

describe('singleHeaderValue (lossless header list)', () => {
  it('matches case-insensitively and reports absent', () => {
    const list = toLosslessHeaderList([
      ['Content-Type', 'application/json'],
      ['X-Trace', 'a'],
    ])
    assert.deepEqual(singleHeaderValue(list, 'content-type'), {
      kind: 'unique',
      value: 'application/json',
    })
    assert.deepEqual(singleHeaderValue(list, 'CONTENT-TYPE'), {
      kind: 'unique',
      value: 'application/json',
    })
    assert.deepEqual(singleHeaderValue(list, 'authorization'), { kind: 'absent' })
  })

  it('fails closed on two Host lines and two Authorization lines (never last-wins)', () => {
    const list = toLosslessHeaderList([
      ['Host', 'a.example'],
      ['host', 'b.example'],
      ['Authorization', 'Bearer one'],
      ['AUTHORIZATION', 'Bearer two'],
    ])
    assert.deepEqual(singleHeaderValue(list, 'host'), {
      kind: 'duplicate',
      values: ['a.example', 'b.example'],
    })
    assert.deepEqual(singleHeaderValue(list, 'Authorization'), {
      kind: 'duplicate',
      values: ['Bearer one', 'Bearer two'],
    })
  })

  it('folds ASCII only: a non-ASCII look-alike never aliases an ASCII header name', () => {
    // U+212A KELVIN SIGN lower-cases to `k` under full Unicode folding.
    const list = toLosslessHeaderList([['Key', 'x']])
    assert.deepEqual(singleHeaderValue(list, 'key'), { kind: 'absent' })
  })

  it('a record input keeps every entry', () => {
    const list = toLosslessHeaderList({ Host: 'a.example', host: 'b.example' })
    assert.equal(singleHeaderValue(list, 'HOST').kind, 'duplicate')
  })
})

describe('asScrubbedOutboundHeaders', () => {
  it('rejects a fingerprint that is not a SHA-256 hex digest (raw credential bytes never mint)', () => {
    const secret = token()
    assert.throws(
      () =>
        asScrubbedOutboundHeaders({
          headers: {},
          routingHeaders: {},
          credentialFingerprint: `Bearer ${secret}`,
        }),
      TypeError,
    )
    const ok = asScrubbedOutboundHeaders({
      headers: { accept: '*/*' },
      routingHeaders: {},
      credentialFingerprint: null,
    })
    assert.equal(ok.credentialFingerprint, null)
  })
})

const provenance = buildWireCredentialProvenance({
  outboundHeaders: { authorization: 'Bearer placeholder' },
  vaultHeaderNames: ['authorization'],
  vaultCookieNames: [],
  jarCookieNames: [],
  mergedCookieNames: [],
  personaHandle: 'principal_a',
  session: null,
  authMutated: false,
})

const secretsOf = (...values: string[]): NamedSecret[] =>
  values.map((value, i) => ({ value, placeholder: `[persona_${i}]` }))

describe('scrubOutboundRequestPlane (broker)', () => {
  const planeOf = (bearer: string, secrets: NamedSecret[]) =>
    scrubOutboundRequestPlane({
      outboundHeaders: { authorization: `Bearer ${bearer}`, accept: 'application/json' },
      effectiveSecrets: secrets,
      injectedCsrfHeaderName: undefined,
      personaHandle: 'principal_a',
      provenance,
    })

  it('rotation splits the digest, replay keeps it, and nothing raw leaves', () => {
    const [a, b] = [token(), token()]
    const secrets = secretsOf(a, b)
    const first = planeOf(a, secrets)
    const rotated = planeOf(b, secrets)
    const replayed = planeOf(a, secrets)
    assert.match(first.credentialFingerprint ?? '', SHA256_HEX)
    assert.notEqual(first.credentialFingerprint, rotated.credentialFingerprint)
    assert.equal(first.credentialFingerprint, replayed.credentialFingerprint)
    for (const plane of [first, rotated, replayed]) {
      const json = JSON.stringify(plane)
      assert.ok(!json.includes(a) && !json.includes(b), 'no raw secret on the scrubbed plane')
    }
    assert.deepEqual(first.routingHeaders, {}, 'the broker attests no routing')
  })

  it('masks the injected anti-forgery header', () => {
    const plane = scrubOutboundRequestPlane({
      outboundHeaders: { 'x-csrf-token': 'csrf-value-1234' },
      effectiveSecrets: [],
      injectedCsrfHeaderName: 'x-csrf-token',
      personaHandle: null,
      provenance,
    })
    assert.equal(plane.headers['x-csrf-token'], '[redacted]')
  })

  it('a case-variant duplicate Authorization attests no fingerprint (fail closed)', () => {
    const [a, b] = [token(), token()]
    const plane = scrubOutboundRequestPlane({
      outboundHeaders: { Authorization: `Bearer ${a}`, authorization: `Bearer ${b}` },
      effectiveSecrets: secretsOf(a, b),
      injectedCsrfHeaderName: undefined,
      personaHandle: 'principal_a',
      provenance,
    })
    assert.equal(plane.credentialFingerprint, null)
  })
})

describe('loopback: live-egress carries the pre-redaction fingerprint', () => {
  const seen: IncomingHttpHeaders[] = []
  const server = createServer((req, res) => {
    seen.push(req.headers)
    res.writeHead(200, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ ok: true }))
  })
  let origin = ''
  before(async () => {
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  it('re-login rotation splits the digest; a revoked-token replay matches the original', async () => {
    const [original, relogin] = [token(), token()]
    const persona: ResolvedPersona = {
      id: 'p-principal_a',
      handle: 'principal_a',
      roleLabel: 'principal_a',
      tenantRef: 'branch-a',
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: original,
      canaryMarkers: [],
    }
    const builder = createSecretNeedleBuilder()
    builder.addPersona(persona, { refreshFromDisk: false })
    builder.addPersona({ ...persona, secret: relogin }, { refreshFromDisk: false })
    const grant: Grant = {
      origin,
      tier: 3,
      maxRpsPerOrigin: 300,
      allowLocalLab: true,
      canRead: o => o === origin,
      isStateChangeApproved: () => ({ kind: 'approved' as const }),
      audit: () => {},
      personas: new Map([[persona.handle, persona]]),
    }
    const factLog: HostFactLog = createHostFactLog()
    let n = 0
    const recordedExchanges: unknown[] = []
    const exchangeMeta = new Map<string, { credentialFingerprint: string | null }>()
    const ctx = {
      host: {
        runtime: liveHostRuntime,
        signal: new AbortController().signal,
        broker: new SealedRunBroker({
          rejectUnauthorized: false,
          storage: brokerStore,
        }),
        storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
        exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
        trace: { count: () => {} },
      },
      run: { id: 'run-credential-fingerprint', scopeRevision: 1 },
      assignmentId: 'asg-credential-fingerprint',
      grant,
      factLog,
      secrets: builder.build(),
      metrics: { terminationReason: 'completed', probesSent: 0 },
      recordedExchanges,
      exchangeMeta,
      disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
      principalTiers: new Map(),
      deadlineMs: Date.now() + 60_000,
      breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    } as unknown as V9EgressCtx
    const transport = createV9BrokerTransport(ctx)
    const send = async (secret: string) => {
      persona.secret = secret
      const res = await transport({
        round: { kind: 'no_round', reason: 'test' },
        hopCustody: 'isolated_prove',
        origin,
        method: 'GET',
        path: '/account',
        headers: { accept: 'application/json' },
        principalId: persona.handle,
      })
      assert.equal(res.status, 200)
      assert.equal(seen.at(-1)?.authorization, `Bearer ${secret}`, 'precondition: wire carried it')
      return res
    }

    const first = await send(original)
    const rotated = await send(relogin)
    const replayed = await send(original) // the revoked pre-rotation credential, replayed verbatim

    const engineFps = [first, rotated, replayed].map(r => r.credentialFingerprint)
    for (const fp of engineFps) assert.match(fp ?? '', SHA256_HEX)
    assert.notEqual(engineFps[0], engineFps[1], 'rotation on re-login yields a distinct digest')
    assert.equal(
      engineFps[0],
      engineFps[2],
      'a replayed revoked credential yields the identical digest',
    )

    const metaFps = [first, rotated, replayed].map(
      r => exchangeMeta.get(r.exchangeId!)?.credentialFingerprint,
    )
    assert.deepEqual(metaFps, engineFps, 'recorded custody meta carries the same digests')

    for (const res of [first, rotated, replayed]) {
      const fact = factLog.getExchange(res.exchangeId!)
      assert.ok(fact, 'host fact recorded')
      const leak = JSON.stringify([res, fact])
      assert.ok(!leak.includes(original) && !leak.includes(relogin), 'no raw secret leaks')
    }
    const recordedJson = JSON.stringify([recordedExchanges, [...exchangeMeta.values()]])
    assert.ok(!recordedJson.includes(original) && !recordedJson.includes(relogin))
  })
})
