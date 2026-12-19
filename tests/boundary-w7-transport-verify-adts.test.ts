/**
 * Wave-7 transport custody & verify ADTs: broker wire-request attestation, persona carrier / sibling-escrow planes,
 * admission contexts, WebSocket session options and the OOB carrier record read the shared `HeaderBag` (`null` /
 * `undefined` = absent); upgrade header folds and recorded upgrade views are branded planes minted by one function;
 * origin boot facts are keyed by the branded `CanonicalOrigin`. The scanner pin keeps the burned shapes gone.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import {
  originBootFactsOf,
  recordOriginBootFacts,
} from '../src/server/boundary/transport/origin-recovery-probe.ts'
import {
  adoptableCarrier,
  carrierRotationCandidates,
  personaCredentialCarrier,
  withCarrierCredential,
} from '../src/server/boundary/transport/persona-credential-carrier.ts'
import { foldHeaderLines } from '../src/server/boundary/transport/transport-websocket.ts'
import {
  wsUpgradeRequestHeaders,
  wsUpgradeResponseHeaders,
} from '../src/server/verify/coding-prove/prove-ws-fact.ts'

const b64u = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwt = (claims: Record<string, unknown>): string =>
  `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ ...claims, jti: randomBytes(8).toString('hex') })}.` +
  randomBytes(24).toString('base64url')

const bearerPersona = (secret: string): ResolvedPersona =>
  ({
    id: 'p_w7',
    handle: 'w7',
    roleLabel: 'member',
    originAllowlist: ['http://127.0.0.1:1'],
    authKind: 'bearer',
    headerName: null,
    secret,
    canaryMarkers: [],
  }) as ResolvedPersona

test('wire-request attestation reads absent caller / wire bags as no names and still masks vault headers', () => {
  const noWire = responseWireRequestAttestationOf(null, {}, { reqHeaders: null })
  assert.deepEqual(noWire.wireRequest, { hostAddedHeaders: [], csrf: 'not_bound' })
  const res = {
    reqHeaders: { Accept: '*/*', 'X-Lab-Key': 'v', 'X-Trace': 't' },
    wireCredentialProvenance: { vaultHeaderNames: ['x-lab-key'] },
  }
  const out = responseWireRequestAttestationOf(undefined, { csrfBind: true }, res)
  assert.deepEqual(out.wireRequest, {
    hostAddedHeaders: ['accept', 'persona-vault', 'x-trace'],
    csrf: 'bind_unattested',
  })
  const bound = { ...res, csrfWireCarriers: ['header'] as const }
  assert.equal(
    responseWireRequestAttestationOf({}, { csrfBind: true }, bound).wireRequest.csrf,
    'host_bound',
  )
  const empty = { ...res, csrfWireCarriers: [] }
  assert.equal(
    responseWireRequestAttestationOf({}, { csrfBind: true }, empty).wireRequest.csrf,
    'bind_no_token',
  )
  const caller = responseWireRequestAttestationOf({ ACCEPT: 'a' }, {}, res)
  assert.deepEqual(caller.wireRequest.hostAddedHeaders, ['persona-vault', 'x-trace'])
})

test('origin boot facts key on the canonical origin and refuse opaque-origin URLs', () => {
  const facts = { healthPath: '/healthz', observedColdBootMs: 1_234 }
  recordOriginBootFacts('HTTP://W7-Boot.Example:80/healthz?x=1', facts)
  assert.deepEqual(originBootFactsOf('http://w7-boot.example/other'), facts)
  assert.equal(originBootFactsOf('http://w7-boot.example:8080/'), null)
  assert.equal(originBootFactsOf('https://w7-boot.example/'), null)
  assert.throws(() => recordOriginBootFacts('data:text/plain,x', facts), TypeError)
  assert.throws(() => originBootFactsOf('not a url'), TypeError)
})

test('carrier credential swap and rotation candidates accept an absent header plane', () => {
  const carrier = personaCredentialCarrier(bearerPersona('Bearer tok-w7'))
  const adoptable = adoptableCarrier(carrier)
  assert.ok(carrier && adoptable)
  assert.deepEqual(withCarrierCredential(null, adoptable, 'tok-new'), {
    Authorization: 'Bearer tok-new',
  })
  const base = { 'X-A': '1', authorization: 'Bearer old' }
  assert.deepEqual(withCarrierCredential(base, adoptable, 'tok-new'), {
    'X-A': '1',
    Authorization: 'Bearer tok-new',
  })
  const live = jwt({ sub: 'user-w7', iss: 'loopback' })
  const jwtCarrier = personaCredentialCarrier(bearerPersona(`Bearer ${live}`))
  assert.ok(jwtCarrier)
  const rotated = jwt({ sub: 'user-w7', iss: 'loopback' })
  const response = { body: JSON.stringify({ token: rotated }), mediaType: 'application/json' }
  assert.deepEqual(carrierRotationCandidates(jwtCarrier, { ...response, headers: null }), [rotated])
  assert.deepEqual(carrierRotationCandidates(jwtCarrier, { ...response, headers: undefined }), [
    rotated,
  ])
})

test('upgrade header fold and recorded WebSocket upgrade views are minted planes', () => {
  const folded = foldHeaderLines(['Upgrade: websocket', 'X-Multi: a', 'x-multi: b', 'malformed'])
  assert.deepEqual({ ...folded }, { upgrade: 'websocket', 'x-multi': 'a, b' })
  const request = wsUpgradeRequestHeaders({
    headers: { 'x-a': '1' },
    originHeader: 'http://127.0.0.1:1',
  })
  assert.deepEqual({ ...request }, { 'x-a': '1', origin: 'http://127.0.0.1:1' })
  assert.ok(
    Object.isFrozen(request),
    'the script-facing upgrade request view is the frozen raw caller plane',
  )
  const upgradeHeaders = { upgrade: 'websocket', 'x-kovo-exchange-id': 'target-authored' }
  const cut = wsUpgradeResponseHeaders({ upgradeHeaders, captureTruncated: true })
  assert.deepEqual({ ...cut }, { upgrade: 'websocket', 'x-kovo-truncated': '1' })
  const whole = wsUpgradeResponseHeaders({ upgradeHeaders, captureTruncated: false })
  assert.deepEqual({ ...whole }, { upgrade: 'websocket' })
})

test('scanner pin: burned wave-7 transport / verify shapes stay ADT-typed', () => {
  const T = 'src/server/boundary/transport'
  const burned: Record<string, readonly string[]> = {
    [`${T}/broker-response-custody.ts`]: [
      'responseWireRequestAttestationOf(callerHeaders)',
      'responseWireRequestAttestationOf(reqHeaders)',
    ],
    [`${T}/origin-recovery-probe.ts`]: [
      'recordOriginBootFacts(origin)',
      'originBootFactsOf(origin)',
    ],
    [`${T}/persona-auth-custody.ts`]: [
      'SiblingMintEscrow.mintedHeaders',
      'SiblingMintEscrow.sharedHeaders',
    ],
    [`${T}/persona-credential-carrier.ts`]: [
      'withCarrierCredential(headers)',
      'carrierRotationCandidates(headers)',
    ],
    [`${T}/request-admission-admit-stages.ts`]: [
      'AdmitCallerHeadersContext.normalizedHeaders',
      'AdmitClassifiedContext.decisionHeaders',
    ],
    [`${T}/transport-websocket.ts`]: ['WsSessionOptions.headers', 'foldHeaderLines()'],
    'src/server/verify/coding-prove/prove-ws-fact.ts': [
      'wsUpgradeRequestHeaders()',
      'wsUpgradeResponseHeaders()',
    ],
    'src/server/verify/inline/exec-verify-oob.ts': [
      'OobCarrierRecord.reqHeaders',
      'OobCarrierRecord.respHeaders',
    ],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    for (const symbol of symbols)
      assert.ok(
        !hits.some(h => h.symbol === symbol),
        `${rel}: ${symbol} regressed to a primitive shape`,
      )
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
