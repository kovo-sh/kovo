/**
 * Rung 1 (`<5s`, `$0`, unmocked): a binary export no codec reads whole (an archive with a raw member) that holds another
 * tenant's planted value byte for byte.
 *   - TP: under an access-control claim on state the read is a Tier 2 live effect, selected, shown and counted as such;
 *   - CLEAN: a value the request sent, the prober's own, a near miss, a cut body, a public download, a write, and every
 *     claim that is no access-control question on state are none.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  opaqueCarrierOf,
  type CompleteBinaryBody,
} from '../src/server/verify/policy-corroboration/opaque-mint-carrier.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  probedObjectServedAnonymously,
  responseLeavesOf,
  servesAnonymously,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import { causalCapsuleCanaries } from '../src/server/verify/replay/kis-causal-canaries.ts'
import type {
  KernelInputSnapshotV1,
  KisCanary,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { zipOf } from './fixtures/archive-fixtures.ts'
import { closeScan } from './helpers/close-scan.ts'
import { templatedExport } from './helpers/fn6-k5-rounds.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const MINT = 'kovo-Planted-7f1C09d2E4'
const PATH = '/api/exports/41'

const archiveWith = (value: string): Buffer =>
  zipOf([
    {
      name: 'data.bin',
      data: Buffer.concat([Buffer.from([0xff, 0xfe, 0x00, 0x81]), Buffer.from(value, 'utf8')]),
      deflate: false,
    },
  ])
const servedBytes = (bytes: Buffer): Partial<KisFact> => ({
  responseHeaders: { 'content-type': 'application/octet-stream' },
  responseBody: bytes.toString('utf8'),
  responseBinary: { bodyBase64: bytes.toString('base64'), truncated: false },
})

const read = (exchangeId: string, seq: number, over: Partial<KisFact> = {}): KisFact => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method: 'GET',
  path: PATH,
  requestHeaders: {},
  status: 200,
  actorPersona: 'member-a',
  actorTenant: 'tenant-a',
  isAnonymous: false,
  ...servedBytes(archiveWith(MINT)),
  ...over,
})
const canaryOf = (ownerPersona: string, over: Partial<KisCanary> = {}): KisCanary => ({
  value: MINT,
  purpose: 'victim_seed',
  ownerPersona,
  ownerTenant: ownerPersona === 'owner-b' ? 'tenant-b' : 'tenant-a',
  mintedInExchangeId: null,
  mintedSeq: 0,
  ...over,
})
const PERSONAS = [
  { handle: 'member-a', tenantRef: 'tenant-a', role: 'member' },
  { handle: 'owner-b', tenantRef: 'tenant-b', role: 'member' },
]
interface Round {
  readonly oracle?: string
  readonly probe?: Partial<KisFact>
  readonly beside?: readonly KisFact[]
  readonly canary?: KisCanary
}
const roundOf = ({ oracle = 'tenancy_canary', probe, beside = [], canary }: Round = {}) =>
  captureHostGapSnapshot(
    {
      oracle,
      reasonCode: 'visibility_row_not_withheld',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [read('probe', 1, probe), ...beside],
      claims: { probe: 'probe', anonControls: [], controls: [], transcript: ['probe'] },
      canaries: [canary ?? canaryOf('owner-b')],
    },
    { personas: PERSONAS },
  )
const settle = (round?: Round) => thinWireEffectOf(roundOf(round), WIRE_ONLY)
const probeIn = (s: KernelInputSnapshotV1): KisFact => s.facts.find(f => f.exchangeId === 'probe')!

const ANON = read('anon', 2, { actorPersona: null, actorTenant: null, isAnonymous: true })

describe('the thin wire', () => {
  test("TP: another tenant's planted value in bytes no codec reads is a live disclosure", () => {
    const snapshot = roundOf()
    assert.equal(responseLeavesOf(probeIn(snapshot)).kind, 'undecodable', 'no leaf shows it')
    assert.deepEqual(settle(), {
      kind: 'live_effect',
      effect: {
        kind: 'disclosure',
        probeExchangeId: 'probe',
        bearing: { kind: 'principal', mint: 'counterparty' },
        carrier: { kind: 'opaque_bytes', byteLength: archiveWith(MINT).length },
      },
      bearing: 'wire_only',
    })
  })

  const none: ReadonlyArray<readonly [string, Round]> = [
    [
      'the clean twin, whose export holds no planted value',
      { probe: servedBytes(archiveWith('own rows')) },
    ],
    ['another casing of the value', { probe: servedBytes(archiveWith(MINT.toLowerCase())) }],
    [
      'a value too short to be told from chance',
      {
        probe: servedBytes(archiveWith('kovo-7f1C')),
        canary: canaryOf('owner-b', { value: 'kovo-7f1C' }),
      },
    ],
    ['a value the query sent', { probe: { query: { note: MINT } } }],
    [
      'a value the path sent percent-encoded',
      {
        probe: { path: `${PATH}/${MINT.replaceAll('-', '%2D')}` },
      },
    ],
    ["the prober's own value", { canary: canaryOf('member-a') }],
    [
      "the prober's own effect marker",
      {
        canary: canaryOf('owner-b', { purpose: 'attacker_mutation' }),
      },
    ],
    ['a value no recorded principal owns', { canary: canaryOf('host') }],
    ['a body cut by the broker', { probe: { responseHeaders: { 'x-kovo-truncated': '1' } } }],
    [
      'a prefix of the body',
      {
        probe: {
          responseBinary: { bodyBase64: archiveWith(MINT).toString('base64'), truncated: true },
        },
      },
    ],
    ['a write that answers with bytes', { probe: { method: 'POST' } }],
  ]
  for (const [name, round] of none)
    test(`CLEAN: ${name}`, () => assert.notEqual(settle(round).kind, 'live_effect'))

  test('CLEAN: a refused read obtained nothing', () => {
    const refused = settle({ probe: { status: 403 } })
    assert.equal(refused.kind === 'refused' && refused.reason, 'probe_not_served')
  })

  test('CLEAN: a defect, sink or cross-site claim never rests on whose bytes were served', () => {
    for (const oracle of [
      ...['protocol_state', 'economic_conservation', 'mass_assignment', 'file_boundary'],
      ...['browser_csrf', 'browser_sso', 'sso_login_csrf'],
    ])
      assert.equal(settle({ oracle }).kind, 'source_only', oracle)
  })

  test('CLEAN: a public binary download is a public object, whatever its bytes hold', () => {
    for (const oracle of ['tenancy_canary', 'access_control', 'browser_sso', 'sso_login_csrf']) {
      const round = { oracle, beside: [ANON] }
      assert.equal(probedObjectServedAnonymously(roundOf(round), ANON), true, oracle)
      const settled = settle(round)
      assert.equal(settled.kind === 'refused' && settled.reason, 'anonymous_public_object', oracle)
    }
    // Bytes whose text projection is blank were served all the same; an empty body was not.
    const blank = { ...ANON, ...servedBytes(Buffer.from([0x20])), responseBody: '' }
    assert.equal(servesAnonymously(blank), true)
    const empty = { ...ANON, ...servedBytes(Buffer.alloc(0)) }
    assert.equal(servesAnonymously(empty), false)
  })
})

test('a cut binary body is no carrier, at compile time', () => {
  const bodyBase64 = archiveWith(MINT).toString('base64')
  const whole: CompleteBinaryBody = { bodyBase64, truncated: false }
  // @ts-expect-error a truncated body never attests what the target served
  const cut: CompleteBinaryBody = { bodyBase64, truncated: true }
  assert.notEqual(cut, whole)
  assert.equal(opaqueCarrierOf(whole, [MINT])?.kind, 'opaque_bytes')
  assert.equal(opaqueCarrierOf(whole, []), null)
})

test('lead selection: only the counterparty bytes make a rejected read a control gap', () => {
  const classOf = (round?: Round) => {
    const s = roundOf(round)
    return selectionClassOf(s, probeIn(s), 'flash_suppliable', 'missing_anon')
  }
  assert.equal(classOf(), 'control_gap')
  assert.equal(classOf({ probe: servedBytes(archiveWith('own rows')) }), 'flash_suppliable')
  assert.equal(classOf({ oracle: 'browser_sso' }), 'flash_suppliable')
})

test('the case file states the verified value, never the bytes, the value or its owner', () => {
  const caseOf = (round?: Round): string =>
    projectDefenseCaseFile(
      defenseCaseDocOf({
        lead: { method: 'GET', pathTemplate: '/api/exports/:id' },
        snapshot: roundOf(round),
        secrets: [],
        draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
        observedDenials: [],
      }),
    )
  const shown = caseOf()
  assert.match(shown, /response: \(binary; its bytes are not shown; the harness found in them/)
  for (const hidden of [MINT, archiveWith(MINT).toString('base64'), 'owner-b'])
    assert.ok(!shown.includes(hidden))
  const clean = caseOf({ probe: servedBytes(archiveWith('own rows')) })
  assert.match(clean, /response: \(binary; its bytes are not shown\)$/m)
})

test('an exported artifact capsule attributes its planted value to the principal who planted it', () => {
  const request = templatedExport()
  const [canary, ...others] = causalCapsuleCanaries(request, new Map())
  assert.deepEqual(others, [])
  assert.equal(canary?.value, request.canary.value)
  assert.deepEqual(
    [canary?.purpose, canary?.ownerPersona, canary?.mintedInExchangeId],
    ['victim_seed', 'owner', 'plant'],
  )
  // A cited plant that never sent the value planted nothing.
  const unsent = { ...request, plant: 'before' }
  assert.equal(causalCapsuleCanaries(unsent, new Map())[0]?.ownerPersona, 'host')
})

describe('E3: the production close', () => {
  for (const [name, value, opaque] of [
    ['TP', MINT, 1],
    ['CLEAN', 'own rows', 0],
  ] as const)
    test(`${name}: policy.review.mint_carrier.opaque_bytes = ${opaque}`, async t => {
      const s = await closeScan(t)
      s.seal(roundOf({ probe: servedBytes(archiveWith(value)) }))
      const session = s.open()
      await s.close(session, 'complete')
      const { trace } = session.graph
      assert.equal(trace.get('policy.review.mint_carrier.opaque_bytes'), opaque)
      assert.equal(trace.get('policy.review.effect.disclosure'), opaque)
    })
})
