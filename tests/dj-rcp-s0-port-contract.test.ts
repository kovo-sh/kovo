/**
 * DJ-RCP S0: the sealed `JarLineage` port contract (`freezeJarLineage`) and the per-line `Set-Cookie` truncation seal
 * (CE-13/CE-21), driven end to end: `HostFactLog.recordBrokerExchange` -> `sealHostFactEvidence` -> `wireHeaders`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  freezeJarLineage,
  type KernelBrokerExchangePort,
  type KernelBrokerRequestPort,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import {
  assessHostFactCredit,
  sealHostFactEvidence,
} from '../src/server/host-fact-evidence-view.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const hmac = (nibble: string): string => nibble.repeat(64)

const SOURCES = [
  { name: 'pref', source: 'jar', entryKeyHmac: hmac('3') },
  { name: 'sid', source: 'jar', entryKeyHmac: hmac('1') },
  { name: 'sid', source: 'vault', entryKeyHmac: hmac('0') },
] as const

const validAttested = (): Record<string, unknown> => ({
  kind: 'attested',
  personaHandle: 'member_a',
  jarId: hmac('a'),
  incarnationAtSend: 2,
  incarnationAtSettle: 3,
  principalEpochAtSend: 1,
  principalEpochAtSettle: 1,
  startSeqAtSend: 40,
  startSeqAtSettle: 41,
  inFlightAtSend: 0,
  redirectHopCount: 1,
  sentCookieSources: SOURCES.map(s => ({ ...s })),
  nonCookieContextHeaderDigest: hmac('b'),
})

const MALFORMED = { kind: 'unattested', reason: 'malformed' }

describe('DJ-RCP S0 freezeJarLineage', () => {
  test('seals a valid attested lineage as a deep-frozen copy that never aliases its input', () => {
    const raw = validAttested()
    const sealed = freezeJarLineage(raw)
    assert.deepEqual(sealed, raw)
    assert.notEqual(sealed, raw)
    assert.ok(Object.isFrozen(sealed))
    assert.equal(sealed.kind, 'attested')
    if (sealed.kind !== 'attested') return
    assert.ok(Object.isFrozen(sealed.sentCookieSources))
    assert.ok(sealed.sentCookieSources.every(s => Object.isFrozen(s)))
    ;(raw['sentCookieSources'] as { name: string }[])[0]!.name = 'mutated'
    raw['incarnationAtSettle'] = 99
    assert.equal(sealed.sentCookieSources[0]!.name, 'pref')
    assert.equal(sealed.incarnationAtSettle, 3)
    assert.throws(() => {
      ;(sealed as { incarnationAtSend: number }).incarnationAtSend = 7
    }, TypeError)
  })

  test('absent reads legacy_absent; a stated gap seals; an unknown gap or extra field is malformed', () => {
    assert.deepEqual(freezeJarLineage(undefined), { kind: 'unattested', reason: 'legacy_absent' })
    assert.deepEqual(freezeJarLineage(null), { kind: 'unattested', reason: 'legacy_absent' })
    const gap = freezeJarLineage({ kind: 'unattested', reason: 'header_truncated' })
    assert.deepEqual(gap, { kind: 'unattested', reason: 'header_truncated' })
    assert.ok(Object.isFrozen(gap))
    assert.deepEqual(freezeJarLineage({ kind: 'unattested', reason: 'not_a_gap' }), MALFORMED)
    assert.deepEqual(freezeJarLineage({ kind: 'unattested', reason: 'toString' }), MALFORMED)
    assert.deepEqual(freezeJarLineage({ kind: 'unattested', reason: 'no_jar', x: 1 }), MALFORMED)
    for (const raw of ['attested', 7, [], { kind: 'other' }, {}]) {
      assert.deepEqual(freezeJarLineage(raw), MALFORMED, JSON.stringify(raw))
    }
  })

  test('counter pairs fail closed: AtSettle < AtSend, negative, fractional, non-finite or unsafe integers', () => {
    const cases: readonly (readonly [string, unknown])[] = [
      ['incarnationAtSettle', 1],
      ['principalEpochAtSettle', 0],
      ['startSeqAtSettle', 39],
      ['inFlightAtSend', -1],
      ['redirectHopCount', -1],
      ['incarnationAtSend', 1.5],
      ['startSeqAtSend', Number.NaN],
      ['startSeqAtSettle', Number.POSITIVE_INFINITY],
      ['inFlightAtSend', 2 ** 53],
      ['redirectHopCount', '1'],
    ]
    for (const [key, value] of cases) {
      assert.deepEqual(freezeJarLineage({ ...validAttested(), [key]: value }), MALFORMED, key)
    }
  })

  test('sentCookieSources must be sorted and unique by (name, source, entryKeyHmac)', () => {
    const [pref, sidJar, sidVault] = SOURCES
    const variants: readonly (readonly unknown[])[] = [
      [sidJar, pref, sidVault],
      [pref, sidVault, sidJar],
      [pref, sidJar, sidJar],
      [{ ...sidJar, entryKeyHmac: hmac('2') }, sidJar],
      [{ ...pref, source: 'session' }],
      [{ ...pref, name: '' }],
      [{ ...pref, extra: true }],
      'not-an-array',
    ]
    for (const sources of variants) {
      const raw = { ...validAttested(), sentCookieSources: sources }
      assert.deepEqual(freezeJarLineage(raw), MALFORMED, JSON.stringify(sources))
    }
    // eslint-disable-next-line no-sparse-arrays
    assert.deepEqual(
      freezeJarLineage({ ...validAttested(), sentCookieSources: [, pref] }),
      MALFORMED,
    )
    const sameNameShadow = [sidJar, { ...sidJar, entryKeyHmac: hmac('2') }]
    assert.equal(
      freezeJarLineage({ ...validAttested(), sentCookieSources: sameNameShadow }).kind,
      'attested',
    )
    assert.equal(freezeJarLineage({ ...validAttested(), sentCookieSources: [] }).kind, 'attested')
  })

  test('HMACs must be 64 lower-case hex; shape must be exact', () => {
    for (const bad of [hmac('A'), 'ab', hmac('g'), `${hmac('a')}0`, 42]) {
      assert.deepEqual(freezeJarLineage({ ...validAttested(), jarId: bad }), MALFORMED)
      assert.deepEqual(
        freezeJarLineage({ ...validAttested(), nonCookieContextHeaderDigest: bad }),
        MALFORMED,
      )
      const sources = [{ ...SOURCES[0], entryKeyHmac: bad }]
      assert.deepEqual(
        freezeJarLineage({ ...validAttested(), sentCookieSources: sources }),
        MALFORMED,
      )
    }
    const { personaHandle: _dropped, ...missing } = validAttested()
    assert.deepEqual(freezeJarLineage(missing), MALFORMED)
    assert.deepEqual(freezeJarLineage({ ...validAttested(), personaHandle: '' }), MALFORMED)
    assert.deepEqual(freezeJarLineage({ ...validAttested(), extra: 1 }), MALFORMED)
  })
})

const ORIGIN = 'http://127.0.0.1:4410'
const REQUEST: KernelBrokerRequestPort = {
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/session',
  persona: 'member_a',
}
const BODY = '{"ok":true}'

function exchangeWith(
  extra: Pick<KernelBrokerExchangePort, 'jarLineage' | 'responseSetCookieHeaderTruncated'>,
): KernelBrokerExchangePort & { readonly bodyTruncated: boolean } {
  return {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/session',
    personaHandle: 'member_a',
    status: 200,
    reqHeaders: { accept: 'application/json' },
    respHeaders: {
      'content-type': 'application/json',
      'content-length': String(Buffer.byteLength(BODY)),
      'set-cookie': 'sid=s_3Gm8Wd',
    },
    body: BODY,
    durationMs: 3,
    bodyTruncated: false,
    ...extra,
  }
}

function sealOne(extra: Parameters<typeof exchangeWith>[0]) {
  const log = new HostFactLog()
  const fact = log.recordBrokerExchange('bx-1', REQUEST, exchangeWith(extra), {
    startedAt: 1_000,
  })
  const sealed = sealHostFactEvidence(log, null)
  const ref = sealed.view.ref('bx-1')
  assert.ok(!('suffix' in ref), 'the in-process exchange seals into the view')
  return { fact, sealed, ref }
}

describe('DJ-RCP S0 recordBrokerExchange -> wireHeaders Set-Cookie truncation seal', () => {
  test('a cut Set-Cookie line seals Unobserved only for set-cookie and never stamps the body cut', () => {
    const { fact, sealed, ref } = sealOne({ responseSetCookieHeaderTruncated: true })
    assert.equal(fact.responseSetCookieHeaderTruncated, true)
    assert.equal(BROKER_CUT_MARK_HEADER in fact.responseHeaders, false)
    for (const name of ['set-cookie', 'Set-Cookie', ' SET-COOKIE ']) {
      assert.deepEqual(sealed.view.wireHeaders(ref, 'response', name), {
        kind: 'unobserved',
        suffix: 'header_truncated',
      })
    }
    const contentType = sealed.view.wireHeaders(ref, 'response', 'content-type')
    assert.ok(Array.isArray(contentType) && contentType.length === 1)
    const cutMarks = sealed.view.wireHeaders(ref, 'response', BROKER_CUT_MARK_HEADER)
    assert.ok(Array.isArray(cutMarks) && cutMarks.length === 0)
    assert.equal(sealed.view.envelope(ref).kind, 'complete')
    assert.equal(assessHostFactCredit(sealed, 'bx-1'), true)
  })

  test('false or absent keeps the recorded Set-Cookie lines observed', () => {
    for (const extra of [{ responseSetCookieHeaderTruncated: false }, {}]) {
      const { fact, sealed, ref } = sealOne(extra)
      assert.equal(fact.responseSetCookieHeaderTruncated, undefined)
      const lines = sealed.view.wireHeaders(ref, 'response', 'set-cookie')
      assert.ok(Array.isArray(lines) && lines.length === 1, JSON.stringify(extra))
      assert.equal(assessHostFactCredit(sealed, 'bx-1'), true)
    }
  })

  test('the recorded fact seals the broker jar lineage through freezeJarLineage', () => {
    const raw = validAttested()
    const attested = sealOne({ jarLineage: raw as never }).fact
    assert.deepEqual(attested.jarLineage, raw)
    assert.notEqual(attested.jarLineage, raw)
    assert.ok(Object.isFrozen(attested.jarLineage))
    const bad = { ...raw, incarnationAtSettle: 0 }
    assert.deepEqual(sealOne({ jarLineage: bad as never }).fact.jarLineage, MALFORMED)
    assert.equal(sealOne({}).fact.jarLineage, undefined)
  })
})
