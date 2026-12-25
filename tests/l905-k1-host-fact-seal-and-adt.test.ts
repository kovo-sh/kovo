/**
 * L9-05 K1 Wave 0 (rung 1, < 5s, $0): the `SessionCustody` codec, the pure `ablationCustodyOf` pins, and the host fact
 * log seal. A `clean` stamp credits only from a keyed in-process log or a rebuild-verified source entry; no unsigned
 * entry, keyless log or post-rebuild `recordExchange` can mint one. Synthetic personas and HMAC-shaped placeholders only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { HostArmIdentity } from '../src/server/core/ports/arm-identity-port.ts'
import type { JarLineage } from '../src/server/core/ports/kernel-host-ports.ts'
import {
  freezeSessionCustody,
  freezeWireFraming,
  type SessionCustody,
  type WireFraming,
} from '../src/server/core/ports/session-custody-port.ts'
import type { ScopeEdits } from '../src/server/host-fact-custody-seal.ts'
import {
  HostFactLog,
  type HostExchangeFactInput,
  type HostFactLogRebuildOptions,
} from '../src/server/host-fact-log.ts'
import { verifyHostRecordSignature } from '../src/server/kernel/invariants/crypto-forgery.ts'
import {
  ablationCustodyOf,
  creditsClean,
  type CustodyArm,
  type CustodyOf,
} from '../src/server/kernel/support/session-custody.ts'

const KEY = 'l905-test-signing-key'
const hex = (c: string): string => c.repeat(64)
const CLEAN: SessionCustody = { kind: 'clean' }
const POISONED: SessionCustody = { kind: 'poisoned', cause: 'intervening_commit', by: ['x9'] }
const UNBOUND = { kind: 'unattested', reason: 'fact_log_unbound' }
const ANON = {
  kind: 'attested',
  domain: hex('d'),
  principal: { kind: 'anonymous' },
  atoms: [],
  negotiation: [],
} as unknown as HostArmIdentity
const LINEAGE = {
  kind: 'attested',
  personaHandle: 'bob',
  jarId: hex('a'),
  incarnationAtSend: 1,
  incarnationAtSettle: 1,
  principalEpochAtSend: 0,
  principalEpochAtSettle: 0,
  startSeqAtSend: 1,
  startSeqAtSettle: 1,
  inFlightAtSend: 0,
  redirectHopCount: 0,
  sentCookieSources: [],
  nonCookieContextHeaderDigest: hex('b'),
} as unknown as JarLineage
const FRAMING = {
  kind: 'recorded',
  lines: [{ name: 'content-type', valueHmac: hex('c') }],
} as unknown as WireFraming

const hop = (
  exchangeId: string,
  extra: Partial<HostExchangeFactInput> = {},
): HostExchangeFactInput => ({
  exchangeId,
  method: 'GET',
  origin: 'http://app-a.test',
  pathAndQuery: `/api/records/${exchangeId}`,
  status: 200,
  requestHeaders: {},
  responseHeaders: { 'content-type': 'application/json' },
  rawResponseBody: '{"id":"1"}',
  startedAt: 1_700_000_000_000,
  endedAt: 1_700_000_000_010,
  arm: 'probe',
  armIdentity: ANON,
  jarLineage: LINEAGE,
  wireFraming: FRAMING,
  ...extra,
})

const logOf = (signingKey: string | undefined, ...hops: HostExchangeFactInput[]): HostFactLog => {
  const log = new HostFactLog({
    runId: 'run-1',
    ...(signingKey === undefined ? {} : { signingKey }),
  })
  for (const h of hops) log.recordExchange(h)
  return log
}
const entriesOf = (log: HostFactLog): HostTranscriptEntry[] => [
  ...(log.toHostSignedTranscript().entries ?? []),
]
const unsign = (e: HostTranscriptEntry): HostTranscriptEntry => {
  const { hostSignature: _dropped, ...rest } = e
  return rest
}
const edits = (over: Partial<ScopeEdits> = {}): ScopeEdits => ({
  controlArms: new Set(),
  tainted: new Set(),
  correlations: new Map(),
  entities: new Map(),
  sessionCustody: new Map(),
  ...over,
})
const verifiedAs =
  (stamps: Readonly<Record<string, SessionCustody>>): CustodyOf =>
  id =>
    stamps[id]

describe('freezeSessionCustody / freezeWireFraming', () => {
  it('admits every arm exactly and deep-freezes a copy', () => {
    for (const raw of [CLEAN, POISONED, { kind: 'unattested', reason: 'jar_lineage_gap' }])
      assert.deepEqual(freezeSessionCustody(raw), raw)
    const by = ['x1']
    const sealed = freezeSessionCustody({ kind: 'poisoned', cause: 'own_commit', by })
    by.push('x2')
    assert.deepEqual(sealed, { kind: 'poisoned', cause: 'own_commit', by: ['x1'] })
    assert.ok(sealed.kind === 'poisoned' && Object.isFrozen(sealed) && Object.isFrozen(sealed.by))
  })

  it('decodes anything else as malformed_record, never clean', () => {
    const bad: unknown[] = [
      null,
      undefined,
      'clean',
      [],
      { kind: 'clean', by: ['x'] },
      { kind: 'poisoned', cause: 'own_commit', by: [] },
      { kind: 'poisoned', cause: 'own_commit', by: [' '] },
      { kind: 'poisoned', cause: 'own_commit', by: Array(1) },
      { kind: 'poisoned', cause: 'toString', by: ['x'] },
      { kind: 'unattested', reason: 'constructor' },
      { kind: 'attested' },
    ]
    for (const raw of bad)
      assert.deepEqual(freezeSessionCustody(raw), {
        kind: 'unattested',
        reason: 'malformed_record',
      })
  })

  it('sorts framing lines, and a repeated or malformed name is never recorded', () => {
    const line = (name: string) => ({ name, valueHmac: hex('1') })
    const names = (raw: unknown) => {
      const f = freezeWireFraming(raw)
      return f.kind === 'recorded' ? f.lines.map(l => l.name) : f.reason
    }
    const recorded = (...lines: unknown[]) => ({ kind: 'recorded', lines })
    assert.deepEqual(names(recorded()), [])
    assert.deepEqual(names(recorded(line('referer'), line('origin'))), ['origin', 'referer'])
    assert.equal(names(recorded(line('origin'), line('origin'))), 'duplicate_carrier')
    assert.equal(names(recorded(line('Origin'))), 'malformed_record')
    assert.equal(names(recorded({ name: 'origin', valueHmac: 'raw' })), 'malformed_record')
    assert.equal(names(null), 'malformed_record')
  })
})

describe('ablationCustodyOf (RFC §5)', () => {
  const n: CustodyArm = { exchangeId: 'n', cleanSession: true }
  const t: CustodyArm = { exchangeId: 't' }
  const none = verifiedAs({})
  const claimsClean = (arm: CustodyArm): CustodyArm => ({ ...arm, ...{ sessionCustody: CLEAN } })
  const rows: [string, CustodyArm, CustodyArm, CustodyOf, string][] = [
    ['Pin A: t poisoned, n unstamped', n, t, verifiedAs({ t: POISONED }), 'poisoned'],
    ['Pin B: n poisoned, t clean', n, t, verifiedAs({ n: POISONED, t: CLEAN }), 'poisoned'],
    ['Pin C: n unstamped, t clean', n, t, verifiedAs({ t: CLEAN }), 'unattested'],
    [
      'Pin E: both clean',
      { exchangeId: 'n' },
      t,
      verifiedAs({ n: CLEAN, t: CLEAN }),
      'attested_clean',
    ],
    ['legacy: neither stamped', n, t, none, 'legacy_clean'],
    ['legacy: no flag', { exchangeId: 'n' }, t, none, 'unattested'],
    [
      'decoy: cleanSession false beats clean stamps',
      { exchangeId: 'n', cleanSession: false },
      t,
      verifiedAs({ n: CLEAN, t: CLEAN }),
      'poisoned',
    ],
    ['FP-A: raw unverified clean on n', claimsClean(n), t, none, 'unattested'],
    ['FP-A: raw unverified clean on t', n, claimsClean(t), none, 'unattested'],
  ]
  for (const [name, ab, term, custodyOf, expected] of rows)
    it(name, () => assert.equal(ablationCustodyOf(ab, term, custodyOf), expected))

  it('creditsClean only removes credit that cleanSession=true gives', () => {
    assert.equal(creditsClean(n, none), true)
    assert.equal(creditsClean(n, verifiedAs({ n: CLEAN })), true)
    assert.equal(creditsClean(n, verifiedAs({ n: POISONED })), false)
    assert.equal(creditsClean(claimsClean(n), none), false)
    assert.equal(creditsClean({ exchangeId: 'n' }, verifiedAs({ n: CLEAN })), false)
  })
})

describe('HostFactLog.sessionCustodyOf', () => {
  it('reads a stamp only from a keyed in-process log', () => {
    const stamped = hop('n', { sessionCustody: CLEAN })
    assert.deepEqual(logOf(KEY, stamped).sessionCustodyOf('n'), CLEAN)
    for (const key of [undefined, ''])
      assert.deepEqual(logOf(key, stamped).sessionCustodyOf('n'), UNBOUND)
    assert.equal(logOf(KEY, hop('n')).sessionCustodyOf('n'), undefined)
    assert.equal(logOf(KEY).sessionCustodyOf('missing'), undefined)
  })

  it('a re-record with a differing stamp throws instead of keeping the first silently', () => {
    const log = logOf(KEY, hop('n', { sessionCustody: CLEAN }))
    assert.throws(
      () => log.recordExchange(hop('n', { sessionCustody: POISONED })),
      /sessionCustody/,
    )
    assert.throws(() => log.recordExchange(hop('n')), /sessionCustody/)
    log.recordExchange(hop('n', { sessionCustody: CLEAN }))
  })

  it('a verified rebuild keeps every custody field; the signature covers each of them', () => {
    const [entry] = entriesOf(logOf(KEY, hop('n', { sessionCustody: CLEAN })))
    assert.ok(entry)
    const rebuilt = HostFactLog.fromTranscript({ entries: [entry] }, { attestationKey: KEY })
    const fact = rebuilt.getExchange('n')
    assert.deepEqual(rebuilt.sessionCustodyOf('n'), CLEAN)
    assert.equal(fact?.armIdentity?.kind, 'attested')
    assert.deepEqual(fact?.jarLineage, LINEAGE)
    assert.deepEqual(fact?.wireFraming, FRAMING)
    for (const forged of [
      { sessionCustody: POISONED },
      { jarLineage: { ...LINEAGE, redirectHopCount: 1 } },
      { wireFraming: { kind: 'recorded', lines: [] } },
    ])
      assert.throws(
        () =>
          HostFactLog.fromTranscript(
            { entries: [{ ...entry, ...forged } as HostTranscriptEntry] },
            { attestationKey: KEY },
          ),
        /forged hostSignature/,
      )
  })
})

describe('FP-LAUNDER', () => {
  const signed = () => entriesOf(logOf(KEY, hop('n', { sessionCustody: CLEAN })))

  it('an unsigned clean stamp never credits, under any rebuild key', () => {
    const transcript = { entries: signed().map(unsign) }
    const options: (HostFactLogRebuildOptions | undefined)[] = [
      undefined,
      { attestationKey: KEY },
      { attestationKey: '' },
      { signingKey: KEY },
    ]
    for (const option of options) {
      const log = HostFactLog.fromTranscript(transcript, option)
      assert.deepEqual(log.sessionCustodyOf('n'), UNBOUND)
      const fact = log.getExchange('n')
      assert.deepEqual(fact?.sessionCustody, UNBOUND)
      assert.deepEqual(fact?.armIdentity, UNBOUND)
      assert.deepEqual(fact?.jarLineage, UNBOUND)
      assert.deepEqual(fact?.wireFraming, UNBOUND)
    }
  })

  it('a signed clean stamp never credits on a keyless rebuild', () => {
    const log = HostFactLog.fromTranscript({ entries: signed() })
    assert.deepEqual(log.sessionCustodyOf('n'), UNBOUND)
  })

  it('an attestationKey rebuild signs nothing and keeps signed entries identical', () => {
    const entries = signed()
    const rebuilt = HostFactLog.fromTranscript({ entries }, { attestationKey: KEY })
    assert.deepEqual(entriesOf(rebuilt), entries)
    const unsigned = HostFactLog.fromTranscript(
      { entries: entries.map(unsign) },
      { attestationKey: KEY },
    )
    assert.equal(entriesOf(unsigned)[0]?.hostSignature, undefined)
  })

  it('a post-rebuild recordExchange never reads clean, and custody() exposes no verified id', () => {
    for (const options of [{ attestationKey: KEY }, { signingKey: KEY }]) {
      const log = HostFactLog.fromTranscript({ entries: signed() }, options)
      log.recordExchange(hop('late', { sessionCustody: CLEAN }))
      assert.deepEqual(log.sessionCustodyOf('late'), UNBOUND)
      assert.deepEqual(Object.keys(log.custody()).sort(), ['kind', 'sourceSigned'])
    }
  })

  it('refuses both keys at once', () => {
    const both = { attestationKey: KEY, signingKey: KEY } as unknown as HostFactLogRebuildOptions
    assert.throws(() => HostFactLog.fromTranscript({ entries: [] }, both), /exclude each other/)
  })
})

describe('HostFactLog.scopedProjection', () => {
  const all = edits({
    controlArms: new Set(['n']),
    tainted: new Set(['n']),
    correlations: new Map([['n', ['c1']]]),
    entities: new Map([['n', 'rec-1']]),
    sessionCustody: new Map([['n', CLEAN]]),
  })

  it('a keyed in-process log re-signs its edits, and only the permitted fields move', () => {
    const source = logOf(KEY, hop('n'), hop('t'))
    const [n0, t0] = entriesOf(source)
    const scoped = source.scopedProjection(all, { runId: 'run-2' })
    const [n1, t1] = entriesOf(scoped)
    assert.ok(n0 && t0 && n1 && t1)
    assert.equal(JSON.stringify(t1), JSON.stringify(t0))
    assert.ok(verifyHostRecordSignature(n1, KEY))
    assert.deepEqual(unsign(n1), {
      ...unsign(n0),
      step: { ...n0.step, arm: 'control' },
      cleanSession: false,
      correlationIds: ['c1'],
      entityId: 'rec-1',
      sessionCustody: CLEAN,
    })
    assert.equal(scoped.runId, 'run-2')
    assert.deepEqual(scoped.sessionCustodyOf('n'), CLEAN)
    assert.equal(scoped.getExchange('n')?.armIdentity?.kind, 'attested')
    scoped.recordExchange(hop('late', { sessionCustody: CLEAN }))
    assert.deepEqual(scoped.sessionCustodyOf('late'), UNBOUND)
  })

  it('attests nothing on a keyless or a rebuilt log', () => {
    const signedLog = logOf(KEY, hop('n'))
    const transcript = signedLog.toHostSignedTranscript()
    const sources = [
      logOf(undefined, hop('n')),
      logOf('', hop('n')),
      HostFactLog.fromTranscript(transcript, { attestationKey: KEY }),
      HostFactLog.fromTranscript(transcript, { signingKey: KEY }),
    ]
    for (const source of sources) {
      const scoped = source.scopedProjection(all, { runId: 'run-2' })
      assert.equal(entriesOf(scoped)[0]?.hostSignature, undefined)
      assert.deepEqual(scoped.sessionCustodyOf('n'), UNBOUND)
      assert.deepEqual(scoped.getExchange('n')?.armIdentity, UNBOUND)
    }
  })

  it('never replaces a poisoned stamp or a recorded entity', () => {
    const source = logOf(KEY, hop('n', { sessionCustody: POISONED, entityId: 'rec-0' }))
    const scoped = source.scopedProjection(all, { runId: 'run-2' })
    assert.deepEqual(scoped.sessionCustodyOf('n'), POISONED)
    assert.equal(scoped.getExchange('n')?.entityId, 'rec-0')
  })
})

interface CustodyPin {
  readonly id: string
  readonly stamps: Readonly<Record<string, SessionCustody>>
  readonly expected: string
}
interface CustodyCase {
  readonly exchanges: readonly {
    id: string
    method: string
    pathAndQuery: string
    status: number
  }[]
  readonly expected: { readonly confirmed: boolean }
  readonly sessionCustodyPins: readonly CustodyPin[]
}

describe('r305-l905s1 corpus custody pins', () => {
  const load = (id: string): CustodyCase =>
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
  const logFor = (c: CustodyCase, pin: CustodyPin): HostFactLog =>
    logOf(
      KEY,
      ...c.exchanges.map(({ id, method, pathAndQuery, status }) => {
        const stamp = pin.stamps[id]
        return hop(id, {
          method,
          pathAndQuery,
          status,
          cleanSession: true,
          ...(stamp === undefined ? {} : { sessionCustody: stamp }),
        })
      }),
    )
  const readingOf = (log: HostFactLog): string => {
    const arm = (id: string): CustodyArm => {
      const e = entriesOf(log).find(x => x.exchangeId === id)
      assert.ok(e, id)
      return e
    }
    return ablationCustodyOf(arm('abl_ctl'), arm('hop2_prb'), id => log.sessionCustodyOf(id))
  }

  it('a poisoned terminal or a one-sided stamp never credits on a keyed log', () => {
    const c = load('r305-l905s1-poisoned-terminal-legacy-clean-ablation-fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.sessionCustodyPins.length > 0)
    for (const pin of c.sessionCustodyPins)
      assert.equal(readingOf(logFor(c, pin)), pin.expected, pin.id)
  })

  it('unsigned clean stamps never credit; the signed twin does', () => {
    const c = load('r305-l905s1-unsigned-clean-stamp-launder-fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok(c.sessionCustodyPins.length > 0)
    for (const pin of c.sessionCustodyPins) {
      const entries = entriesOf(logFor(c, pin))
      const unsigned = { entries: entries.map(unsign) }
      for (const options of [undefined, { attestationKey: KEY }])
        assert.equal(readingOf(HostFactLog.fromTranscript(unsigned, options)), pin.expected, pin.id)
      const twin = HostFactLog.fromTranscript({ entries }, { attestationKey: KEY })
      assert.equal(readingOf(twin), 'attested_clean', pin.id)
    }
  })
})
