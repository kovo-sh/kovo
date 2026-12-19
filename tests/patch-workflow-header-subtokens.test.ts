/**
 * Patch-retest header sub-tokens ride the one RFC 9110 §11.4 credentials grammar (`core/http/auth-credentials.ts`),
 * never a 4-scheme wordlist:
 *
 *  (a) `${lk}:token` slots are the scheme remainder for ANY scheme, byte-identical to the retired capture for the
 *      legacy `Bearer` / `Basic` / `Token` / `ApiKey` schemes; auth-param values never get their own slot path.
 *  (b) Path-less emitted-token sets carry every bare credential form (`Digest` auth-param values included).
 *  (c) A redacted `Authorization` header is restored scheme-faithfully: `Token <fresh>` stays `Token <fresh>`;
 *      `Bearer ` is prepended only to a fresh value with no scheme separator (a raw key or a JWT).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { sha256Hex } from '../src/server/composite-receipt.ts'
import type { CausalEdgeBinding, HopReceipt } from '../src/server/composite-receipt.ts'
import {
  credentialBareForms,
  credentialRemainder,
  parseAuthCredentials,
} from '../src/server/core/http/auth-credentials.ts'
// Binds the patch-workflow host port (hasVaultScrubbedToken / sha256Hex) before the split stages run.
import '../src/server/remediation/patch-workflow.ts'
import {
  readSlotValueFromResponse,
  walkResponseSlotTokens,
} from '../src/server/remediation/patch-workflow-context.ts'
import { collectHdrTokens } from '../src/server/remediation/patch-workflow-git.ts'
import {
  buildFaithfulHopTargets,
  type HopReplayScope,
} from '../src/server/remediation/patch-workflow-hop-targets.ts'
import type { LiveReboundValue } from '../src/server/remediation/patch-workflow-types.ts'

const JWT = 'eyJhbGciOi.eyJzdWIi.c2ln'
const DIGEST = 'Digest username="alice", response="r3sp", nonce=n0'

/** The retired wordlist capture, kept here only as the byte-identity oracle for the legacy schemes. */
const retiredCapture = (v: string): string | undefined =>
  /^(?:Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(v.trim())?.[1]?.trim()

test('credentialRemainder is byte-identical to the retired capture for the four legacy schemes', () => {
  for (const v of [
    'Bearer abc',
    'basic dTpw',
    'Token token="x"',
    'ApiKey k1',
    'Bearer a:b',
    '  Token  t1 ',
  ]) {
    assert.equal(credentialRemainder(v), retiredCapture(v), v)
    assert.ok(credentialBareForms(v).includes(retiredCapture(v)!), v)
  }
  assert.equal(credentialRemainder(DIGEST), 'username="alice", response="r3sp", nonce=n0')
})

test('a raw JWT or API key has no remainder and no bare forms even though it parses as a bare scheme', () => {
  assert.notEqual(parseAuthCredentials(JWT), null)
  assert.equal(credentialRemainder(JWT), null)
  assert.deepEqual(credentialBareForms(JWT), [])
  assert.equal(credentialRemainder('k-raw-123'), null)
})

test('(a) slot walk emits `authorization:token` as the scheme remainder for any scheme, no param slots', () => {
  const slot = (headers: Record<string, string>) =>
    walkResponseSlotTokens('', undefined, headers).tokens.find(
      t => t.path === 'authorization:token',
    )
  assert.equal(slot({ Authorization: 'Token abc' })?.value, 'abc')
  assert.equal(slot({ Authorization: 'Bearer xyz' })?.value, 'xyz')
  assert.equal(
    slot({ Authorization: DIGEST })?.value,
    'username="alice", response="r3sp", nonce=n0',
  )
  assert.equal(slot({ Authorization: JWT }), undefined)
  const paths = walkResponseSlotTokens('', undefined, { Authorization: DIGEST }).tokens.map(
    t => t.path,
  )
  for (const param of ['username', 'response', 'nonce'])
    assert.equal(paths.includes(`authorization:${param}`), false, param)
})

test('(a) `authorization:token` slot reads the scheme remainder, else the whole raw value', () => {
  const read = (raw: string) =>
    readSlotValueFromResponse({ source: 'header', path: 'authorization:token' }, '', undefined, {
      Authorization: raw,
    })
  assert.equal(read('Token abc'), 'abc')
  assert.equal(read('ApiKey k1'), 'k1')
  assert.equal(read(DIGEST), 'username="alice", response="r3sp", nonce=n0')
  assert.equal(read(` ${JWT} `), JWT)
})

test('(b) path-less header tokens carry Digest auth-param values and Token token68/params', () => {
  const out = new Set<string>()
  collectHdrTokens({ authorization: DIGEST, 'x-token': 'Token token="tk-9"', 'x-jwt': JWT }, out)
  for (const v of ['alice', 'r3sp', 'n0', 'tk-9', 'token="tk-9"', JWT, DIGEST])
    assert.ok(out.has(v), v)
})

const CAP = 'cap:hop_1:authorization'
const EDGE: CausalEdgeBinding = {
  kind: 'value_binding',
  fromHopId: 'hop-1',
  toHopId: 'hop-2',
  capabilityHandle: CAP,
}

function restoredAuthorization(freshValue: string): string | undefined {
  const binding: LiveReboundValue = {
    edgeKey: 'hop-1->hop-2:value_binding',
    capabilityHandle: CAP,
    originalValue: 'orig-credential-1',
    originalDigest: sha256Hex('orig-credential-1'),
    freshValue,
    freshDigest: sha256Hex(freshValue),
    slotPath: 'authorization',
    appearsInConsumer: true,
  }
  const hop = {
    hopId: 'hop-2',
    surface: 'http',
    target: { origin: 'http://127.0.0.1:9', method: 'GET', pathAndQuery: '/me' },
    exchangeIds: [],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'reads the session principal',
    producedCapabilities: [],
    consumedCapabilities: [CAP],
  } as HopReceipt
  const scope = {
    s: {
      ctx: { grant: {} },
      defaultAttackerPersona: null,
      lookupFact: () => null,
      lookupOriginalExchange: () => null,
      liveRebindingsByEdge: new Map([[binding.edgeKey, binding]]),
      cryptoMaterialChangedEdges: new Set(),
    },
    hopCtx: {
      receipt: { terminalImpact: { preChainControlExchangeIds: [] } },
      hop,
      incomingEdges: [EDGE],
    },
    override: { headers: { Authorization: '[redacted]' } },
  } as unknown as HopReplayScope
  const built = buildFaithfulHopTargets(scope)
  assert.ok(built.ok, JSON.stringify(built))
  return built.targets[0]?.req.headers?.Authorization
}

test('(c) redacted Authorization restores scheme-faithfully, prefixing Bearer only for scheme-less values', () => {
  assert.equal(restoredAuthorization('Token fresh-tk'), 'Token fresh-tk')
  assert.equal(restoredAuthorization('Bearer fresh-b'), 'Bearer fresh-b')
  assert.equal(restoredAuthorization(DIGEST), DIGEST)
  assert.equal(restoredAuthorization(JWT), `Bearer ${JWT}`)
  assert.equal(restoredAuthorization('k-raw-123'), 'Bearer k-raw-123')
})
