/**
 * Rung 1 (`<5s`, `$0`, unmocked): a binary export no codec reads whole (an archive with a raw member) that holds another
 * tenant's planted value byte for byte.
 *   - TP: under an access-control claim on state the read is a Tier 2 live effect, selected, shown and counted as such;
 *   - CLEAN: a value the request sent, the prober's own, a near miss, a cut body, a public download, a write, and every
 *     claim that is no access-control question on state are none.
 * A value only a compressed archive member spells counts alike, from a whole archive alone.
 * SYNTHETIC capsules on a generic app.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { gzipSync } from 'node:zlib'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import {
  defenseCaseDocOf,
  projectDefenseCaseFile,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  opaqueCarrierOf,
  opaqueMintCarrierOf,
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
import { tarOf, zipOf } from './fixtures/archive-fixtures.ts'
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
  ]
  for (const [name, round] of none)
    test(`CLEAN: ${name}`, () => assert.notEqual(settle(round).kind, 'live_effect'))

  test('CLEAN: a write that answers with bytes discloses none of them', () => {
    const settled = settle({ probe: { method: 'POST' } })
    assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'accepted_write')
  })

  test('CLEAN: a refused read obtained nothing', () => {
    const refused = settle({ probe: { status: 403 } })
    assert.equal(refused.kind === 'refused' && refused.reason, 'probe_not_served')
  })

  test('CLEAN: a defect, sink or cross-site claim never rests on whose bytes were served', () => {
    for (const oracle of [
      ...['serial_twin_race', 'economic_conservation', 'mass_assignment', 'file_boundary'],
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

// ---- a value only a decoded archive member spells ----

const RAW_MEMBER = Buffer.from([0xff, 0xfe, 0x00, 0x81])
const rowsOf = (value: string): Buffer =>
  Buffer.from(`id,note\n${'1,row\n'.repeat(40)}2,${value}\n`)
/** A workbook: a deflated sheet beside an image no text codec reads. */
const xlsxWith = (value: string): Buffer =>
  zipOf([
    {
      name: 'xl/worksheets/sheet1.xml',
      data: Buffer.from(`<worksheet>${'<c><v>1</v></c>'.repeat(40)}<t>${value}</t></worksheet>`),
      deflate: true,
    },
    { name: 'xl/media/image1.png', data: RAW_MEMBER, deflate: false },
  ])
const zipWith = (value: string): Buffer =>
  zipOf([
    { name: 'rows.csv', data: rowsOf(value), deflate: true },
    { name: 'logo.png', data: RAW_MEMBER, deflate: false },
  ])
const tarWith = (value: string): Buffer =>
  tarOf([
    { name: 'rows.csv.gz', data: gzipSync(rowsOf(value)) },
    { name: 'logo.png', data: RAW_MEMBER },
  ])
const tarGzWith = (value: string): Buffer =>
  gzipSync(
    tarOf([
      { name: 'rows.csv', data: rowsOf(value) },
      { name: 'logo.png', data: RAW_MEMBER },
    ]),
  )
const gzWith = (value: string): Buffer => gzipSync(rowsOf(value))

const carrierIn = (round: Round) => {
  const s = roundOf(round)
  return opaqueMintCarrierOf(s, probeIn(s))
}
const servedWith = (bytes: Buffer, headers: Record<string, string>): Partial<KisFact> => {
  const served = servedBytes(bytes)
  return { ...served, responseHeaders: { ...served.responseHeaders, ...headers } }
}

describe('a compressed archive member', () => {
  for (const [name, exportWith] of [
    ['.xlsx', xlsxWith],
    ['.zip', zipWith],
    ['.gz', gzWith],
    ['.tar', tarWith],
    ['.tar.gz', tarGzWith],
  ] as const) {
    const bytes = exportWith(MINT)

    test(`TP: ${name} shows the value only once decoded`, () => {
      assert.equal(bytes.includes(MINT), false, 'the raw bytes never spell it')
      const carrier = { kind: 'opaque_bytes', byteLength: bytes.length }
      assert.deepEqual(carrierIn({ probe: servedBytes(bytes) }), carrier)
      const sized = servedWith(bytes, { 'Content-Length': String(bytes.length) })
      assert.deepEqual(carrierIn({ probe: sized }), carrier, 'an exact declared length')
      const settled = settle({ probe: servedBytes(bytes) })
      assert.ok(settled.kind === 'live_effect' && settled.effect.kind === 'disclosure')
      assert.deepEqual(settled.effect.bearing, { kind: 'principal', mint: 'counterparty' })
    })

    test(`CLEAN: ${name} without another principal's unsent value`, () => {
      const probe = servedBytes(bytes)
      assert.equal(carrierIn({ probe: servedBytes(exportWith('own rows')) }), null)
      assert.equal(carrierIn({ probe: servedBytes(exportWith(MINT.toLowerCase())) }), null)
      assert.equal(carrierIn({ probe, canary: canaryOf('member-a') }), null, "the prober's own")
      assert.equal(carrierIn({ probe: { ...probe, query: { note: MINT } } }), null, 'an echo')
    })

    test(`CLEAN: ${name} that is not the whole archive`, () => {
      const length = String(bytes.length)
      const parts: ReadonlyArray<readonly [string, Partial<KisFact>]> = [
        ['206', { ...servedBytes(bytes), status: 206 }],
        ['content-range', servedWith(bytes, { 'Content-Range': `bytes 0-9/${length}` })],
        ['blank content-range', servedWith(bytes, { 'content-range': '' })],
        ['longer declared body', servedWith(bytes, { 'content-length': String(bytes.length + 1) })],
        ['shorter declared body', servedWith(bytes, { 'content-length': '1' })],
        ['malformed length', servedWith(bytes, { 'content-length': `${length}, ${length}` })],
        [
          'repeated length',
          servedWith(bytes, { 'content-length': length, 'Content-Length': length }),
        ],
        ['cut mark', servedWith(bytes, { 'x-kovo-truncated': '1' })],
        [
          'cut custody',
          { responseBinary: { bodyBase64: bytes.toString('base64'), truncated: true } },
        ],
        ['missing tail', servedBytes(bytes.subarray(0, bytes.length >> 1))],
      ]
      for (const [part, probe] of parts) assert.equal(carrierIn({ probe }), null, part)
    })
  }

  test('a partial archive is no carrier even where its raw bytes spell the value', () => {
    assert.equal(carrierIn({ probe: { status: 206 } }), null)
  })

  test('the whole-archive checks leave a body that is no archive alone', () => {
    const bytes = Buffer.concat([RAW_MEMBER, Buffer.from(MINT)])
    const probe = servedWith(bytes, { 'content-length': '1' })
    assert.deepEqual(carrierIn({ probe }), { kind: 'opaque_bytes', byteLength: bytes.length })
  })

  test('CLEAN decoy: a shared asset pack that is no export', () => {
    const path = '/assets/theme-pack.zip'
    const pack = { path, ...servedBytes(zipWith('theme defaults')) }
    assert.equal(carrierIn({ probe: pack }), null)
    assert.notEqual(settle({ probe: pack }).kind, 'live_effect')
    // Published to everyone, it is a public object even where a member holds a planted value.
    const published = { path, ...servedBytes(zipWith(MINT)) }
    const settled = settle({ probe: published, beside: [{ ...ANON, ...published }] })
    assert.equal(settled.kind === 'refused' && settled.reason, 'anonymous_public_object')
  })
})

describe('E3: the production close', () => {
  for (const [name, bytes, opaque] of [
    ['TP', archiveWith(MINT), 1],
    ['CLEAN', archiveWith('own rows'), 0],
    ['TP .xlsx member', xlsxWith(MINT), 1],
    ['CLEAN .xlsx member', xlsxWith('own rows'), 0],
    ['TP .tar.gz member', tarGzWith(MINT), 1],
  ] as const)
    test(`${name}: policy.review.mint_carrier.opaque_bytes = ${opaque}`, async t => {
      const s = await closeScan(t)
      s.seal(roundOf({ probe: servedBytes(bytes) }))
      const session = s.open()
      await s.close(session, 'complete')
      const { trace } = session.graph
      assert.equal(trace.get('policy.review.mint_carrier.opaque_bytes'), opaque)
      assert.equal(trace.get('policy.review.effect.disclosure'), opaque)
    })
})
