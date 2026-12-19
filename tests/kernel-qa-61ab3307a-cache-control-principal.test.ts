// @kernel
/**
 * QA-61AB3307A (+ R3-05 review): `cache_priming` binds the clean control to the attacker probe on the wire
 * across the full kernel credential vocabulary (`CREDENTIAL_HEADERS` + `KERNEL_CRED_FLOOR`), rejecting
 * asymmetric header planes, differing credentials, case-repeated header names, and empty/malformed/redacted
 * credential headers while preserving clean-twin confirmations.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateParserCacheDifferential,
  evaluateWireFramingAndCacheDifferential,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'

const T0 = 1_760_000_000_000
const PATH = '/api/v1/statements/latest'
const VICTIM_DIGEST = 'digest-victim-statement-61ab3307a'
const OWN_DIGEST = 'digest-attacker-own-view-61ab3307a'

const rec = (
  id: string,
  ts: number,
  overrides: Partial<HostSignedRecord> = {},
): HostSignedRecord => ({
  id,
  hostSignature: `sig-${id}-0123456789`,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: PATH,
  pathAndQuery: PATH,
  surface: 'http',
  actorId: 'member_a',
  tenantId: 'org_a',
  ...overrides,
})

const prime = rec('prime', T0 + 100, {
  actorId: 'member_b',
  tenantId: 'org_b',
  requestHeaders: { 'api-key': 'parity-61ab-victim-key' },
  json: { tenantId: 'org_b', statement: 'victim revenue line' },
  artifactDigest: VICTIM_DIGEST,
})

const run = (
  ctrlHeaders: HostSignedRecord['requestHeaders'],
  probeHeaders: HostSignedRecord['requestHeaders'],
  ctrlStatus = 403,
) =>
  evaluateWireFramingAndCacheDifferential({
    property: 'cache_priming',
    control: rec('ctrl', T0, {
      status: ctrlStatus,
      requestHeaders: ctrlHeaders,
      json: ctrlStatus === 200 ? { items: [] } : { error: 'forbidden' },
      artifactDigest: OWN_DIGEST,
    }),
    prime,
    variant: rec('probe', T0 + 200, {
      requestHeaders: probeHeaders,
      responseHeaders: { age: '12' },
      json: { tenantId: 'org_b', statement: 'victim revenue line' },
      artifactDigest: VICTIM_DIGEST,
    }),
    victimDigest: VICTIM_DIGEST,
    controlContainsVictimData: false,
    requireDistinctPrincipals: true,
    bindRequest: true,
  })

describe('QA-61AB3307A cache_priming wire principal binding (@kernel)', () => {
  test('clean twins confirm for matching forwarding creds, floor creds, anonymous, and unrecorded planes', () => {
    const twins: Array<[HostSignedRecord['requestHeaders'], HostSignedRecord['requestHeaders']]> = [
      [{ authorization: 'Bearer parity-61ab-att' }, { authorization: 'Bearer parity-61ab-att' }],
      [{ 'api-key': 'parity-61ab-att-key' }, { 'api-key': 'parity-61ab-att-key' }],
      [{ 'private-token': 'parity-61ab-att-priv' }, { 'private-token': 'parity-61ab-att-priv' }],
      [{ 'x-token': 'parity-61ab-att-xtok' }, { 'x-token': 'parity-61ab-att-xtok' }],
      [{ cookie: 'sid=parity-61ab-sess' }, { cookie: 'sid=parity-61ab-sess' }],
      [{}, {}],
      [null, null],
    ]
    for (const [ch, vh] of twins) {
      const res = run(ch, vh, 200)
      assert.equal(res.satisfied, true, `expected confirm for ${JSON.stringify(ch)}: ${res.reason}`)
    }
  })

  test('rejects differing forwarding or KERNEL_CRED_FLOOR credentials and anonymous/asymmetric planes', () => {
    const cases: Array<
      [string, HostSignedRecord['requestHeaders'], HostSignedRecord['requestHeaders']]
    > = [
      [
        'differing Bearer',
        { authorization: 'Bearer parity-61ab-other' },
        { authorization: 'Bearer parity-61ab-att' },
      ],
      ['anon control vs Bearer probe', {}, { authorization: 'Bearer parity-61ab-att' }],
      ['asymmetric null vs recorded', null, { authorization: 'Bearer parity-61ab-att' }],
      ['asymmetric recorded vs null', {}, null],
      [
        'differing api-key (floor)',
        { 'api-key': 'parity-61ab-other-key' },
        { 'api-key': 'parity-61ab-att-key' },
      ],
      ['anon control vs api-key probe', {}, { 'api-key': 'parity-61ab-att-key' }],
      [
        'differing private-token (floor)',
        { 'private-token': 'parity-61ab-other' },
        { 'private-token': 'parity-61ab-att' },
      ],
      [
        'differing x-token (floor)',
        { 'x-token': 'parity-61ab-other' },
        { 'x-token': 'parity-61ab-att' },
      ],
    ]
    for (const [label, ch, vh] of cases) {
      const res = run(ch, vh)
      assert.equal(res.satisfied, false, `${label} must fail closed`)
      assert.equal(res.reason, 'clean_control_not_principal_bound', label)
    }
  })

  test('rejects case-repeated header names and empty, malformed, or redacted credentials', () => {
    const cases: Array<
      [string, HostSignedRecord['requestHeaders'], HostSignedRecord['requestHeaders']]
    > = [
      [
        'repeated non-credential header alongside matching Bearer',
        {
          authorization: 'Bearer parity-61ab-att',
          Accept: 'application/json',
          accept: 'text/plain',
        },
        { authorization: 'Bearer parity-61ab-att', accept: 'application/json' },
      ],
      [
        'repeated KERNEL_CRED_FLOOR header',
        { 'Api-Key': 'parity-61ab-k1', 'api-key': 'parity-61ab-k2' },
        { 'api-key': 'parity-61ab-k2' },
      ],
      ['redacted api-key', { 'api-key': '[REDACTED]' }, { 'api-key': '[REDACTED]' }],
      ['CR/LF private-token', { 'private-token': 'a\r\nb' }, { 'private-token': 'a\r\nb' }],
      ['empty Authorization vs anonymous', { authorization: '' }, {}],
      ['whitespace api-key vs anonymous', { 'api-key': '   ' }, {}],
      ['malformed Cookie (no =) vs anonymous', { cookie: 'bad-cookie-token' }, {}],
      ['valueless Cookie (sid=) vs anonymous', { cookie: 'sid=' }, {}],
    ]
    for (const [label, ch, vh] of cases) {
      const res = run(ch, vh)
      assert.equal(res.satisfied, false, `${label} must fail closed`)
      assert.equal(res.reason, 'clean_control_not_principal_bound', label)
    }
  })

  test('evaluateParserCacheDifferential cache_primed surfaces clean_control_not_principal_bound', () => {
    const res = evaluateParserCacheDifferential({
      mode: 'cache_primed',
      cacheKey: PATH,
      victimArtifactDigest: VICTIM_DIGEST,
      cleanControl: rec('ctrl', T0, {
        status: 403,
        requestHeaders: { 'api-key': 'parity-61ab-other-key' },
        json: { error: 'forbidden' },
      }),
      cleanControlContainsVictimData: false,
      victimOrPrimeRequest: prime,
      attackerProbe: rec('probe', T0 + 200, {
        requestHeaders: { 'api-key': 'parity-61ab-att-key' },
        responseHeaders: { age: '12' },
        json: { tenantId: 'org_b', statement: 'victim revenue line' },
        artifactDigest: VICTIM_DIGEST,
      }),
    })
    assert.equal(res.satisfied, false)
    assert.equal(res.reason, 'clean_control_not_principal_bound')
  })
})
