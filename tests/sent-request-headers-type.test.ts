/**
 * The headers the broker sent and the headers the caller asked for are two types that never stand in for each other. Each
 * `@ts-expect-error` fails the type check as soon as the line below it compiles.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import {
  scrubOutboundRequestPlane,
  sentHeadersOf,
} from '../src/server/boundary/transport/broker-outbound-request-plane.ts'
import type { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { buildWireCredentialProvenance } from '../src/server/boundary/transport/broker-types.ts'
import {
  asRawCallerHeaders,
  type RawCallerHeaders,
  sentHeaderFields,
} from '../src/server/core/http/header-planes.ts'
import type { captureV9ExchangeCustody } from '../src/server/engine/exchange-custody-helpers.ts'
import type { LiveRoleDenialExchange } from '../src/server/engine/live-role-denial-ledger.ts'
import type { WireExemplarCaptureInput } from '../src/server/engine/wire-template-catalog.ts'
import type { HostExchangeFactInput } from '../src/server/host-fact-log.ts'

const caller = asRawCallerHeaders({ accept: 'application/json' })
const sent = sentHeadersOf({ accept: 'application/json', 'x-csrftoken': '[redacted]' })

type Custody = Parameters<typeof captureV9ExchangeCustody>[0]
type Attested = Parameters<typeof responseWireRequestAttestationOf>[2]

test('the recorders refuse the headers the caller asked for', () => {
  const plain: Readonly<Record<string, string>> = caller
  const refused = [
    // @ts-expect-error the role-denial ledger takes only sent headers
    { requestHeaders: caller } satisfies Pick<LiveRoleDenialExchange, 'requestHeaders'>,
    // @ts-expect-error a plain record is no proof that the broker sent it
    { requestHeaders: plain } satisfies Pick<LiveRoleDenialExchange, 'requestHeaders'>,
    // @ts-expect-error every broker result carries sent headers
    { reqHeaders: caller } satisfies Pick<BrokerExchangeResult, 'reqHeaders'>,
    // @ts-expect-error the exchange custody compares what was sent with what was asked for
    { reqHeaders: caller } satisfies Pick<Custody['brokerResult'], 'reqHeaders'>,
    // @ts-expect-error the response attestation does too
    { reqHeaders: caller } satisfies Pick<Attested, 'reqHeaders'>,
  ]
  const taken = { requestHeaders: sent } satisfies Pick<LiveRoleDenialExchange, 'requestHeaders'>
  assert.equal(refused.length, 5)
  assert.equal(taken.requestHeaders, sent)
})

test('the sent headers pass for no caller headers and no plain record', () => {
  const refused = [
    // @ts-expect-error not the caller's
    sent satisfies RawCallerHeaders,
    // @ts-expect-error no plain record
    sent satisfies Readonly<Record<string, string>>,
    // @ts-expect-error not the caller's side of the exchange custody
    { callerRequestHeaders: sent } satisfies Pick<Custody, 'callerRequestHeaders'>,
    // @ts-expect-error the template catalog keeps what the caller asked for, to send it again
    { requestHeaders: sent } satisfies Pick<WireExemplarCaptureInput, 'requestHeaders'>,
    // @ts-expect-error the kernel's fact log takes the plain value of `sentHeaderFields`
    { requestHeaders: sent } satisfies Pick<HostExchangeFactInput, 'requestHeaders'>,
  ]
  assert.equal(refused.length, 5)
  assert.deepEqual(sentHeaderFields(sent), {
    accept: 'application/json',
    'x-csrftoken': '[redacted]',
  })
})

test('a copy of the sent headers passes for no plain record', () => {
  type Plain = Readonly<Record<string, string>>
  const refused = [
    // @ts-expect-error a copy
    { ...sent } satisfies Plain,
    // @ts-expect-error a copy with a header added
    { ...sent, accept: 'text/html' } satisfies Plain,
    // @ts-expect-error a copy made with Object.assign
    Object.assign({}, sent) satisfies Plain,
  ]
  assert.equal(refused.length, 3)
})

test('the broker makes them after its last change, with secrets redacted', () => {
  const secret = 'ownerToken4711aabb'
  const plane = scrubOutboundRequestPlane({
    outboundHeaders: { Accept: 'text/html', Authorization: `Bearer ${secret}`, 'X-CSRFToken': 'c' },
    effectiveSecrets: [{ value: secret, placeholder: '[persona:owner:secret]' }],
    injectedCsrfHeaderName: 'x-csrftoken',
    personaHandle: 'owner',
    provenance: buildWireCredentialProvenance({
      outboundHeaders: {},
      vaultHeaderNames: ['authorization'],
      vaultCookieNames: [],
      jarCookieNames: [],
      mergedCookieNames: [],
      personaHandle: 'owner',
      session: null,
      authMutated: false,
    }),
  })
  const fields = sentHeaderFields(plane.headers)
  assert.deepEqual(Object.keys(fields).sort(), ['accept', 'authorization', 'x-csrftoken'])
  assert.equal(fields['x-csrftoken'], '[redacted]')
  assert.ok(!JSON.stringify(plane.headers).includes(secret))
})
