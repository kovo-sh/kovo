// @kernel
/**
 * CC0405-C1 `file_boundary`: redirecting job triggers and the closed sentinel scan:
 *   1. a job trigger answered by a redirect gets no verdict: an app answers a refused write the same way, back to a job that
 *      the request (in any encoding) or the app's own stored state chose; the `201` twin of the same round confirms;
 *   2. a new id in a job list never names the variant's job;
 *   3. a control credits only an `absent` scan: a body the scan cannot read through never does.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { deflateSync, gzipSync } from 'node:zlib'
import {
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryInput,
} from '../src/server/kernel/oracles/file-boundary.ts'
import {
  UNOBSERVABLE,
  scanDecodedSentinel,
  sentinelForms,
  type BodyScan,
} from '../src/server/kernel/support/decoded-sentinel-scan.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const SECRET = 'bc3dca952134eea0ac5b028988524902f53754d6b8e981369221f98062a31c05'
const ORIGIN = 'http://app-a.test'
const CONTROL_JOB = 'a83e5b17-4c62-4f0d-8e79-12d6c4b7f058'
const VARIANT_JOB = 'd25c9f60-7e14-4b8a-a3d6-90f1e7528c4b'
const OTHER_JOB = '6f1d2c84-0b7e-4a35-9c12-5e8f7a90b3d1'

type Wire = Omit<WitnessedWireExchange, 'hostWitness' | 'seq'>
type Arm = 'baseline' | 'benignControl' | 'controlRead' | 'variant' | 'variantRead'
const ORDER: readonly Arm[] = ['baseline', 'benignControl', 'controlRead', 'variant', 'variantRead']
const wire = (w: Partial<Wire>): Wire => ({
  origin: ORIGIN,
  method: 'GET',
  path: '/exports',
  status: 200,
  principal: 'member',
  credentialFingerprint: 'fp-member',
  requestHeaders: { cookie: 'sid=member' },
  requestBody: null,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{}',
  ...w,
})
const trigger = (file: string, location: string, over: Partial<Wire> = {}): Wire =>
  wire({
    method: 'POST',
    status: 201,
    requestHeaders: { cookie: 'sid=member', 'content-type': 'application/json' },
    requestBody: JSON.stringify({ file }),
    responseHeaders: { location },
    responseBody: '',
    ...over,
  })
const jobRead = (id: string, content: string, over: Partial<Wire> = {}): Wire =>
  wire({
    path: `/exports/${id}/file`,
    responseBody: JSON.stringify({ state: 'done', content }),
    ...over,
  })
const jobList = (ids: readonly string[], over: Partial<Wire> = {}): Wire =>
  wire({ responseBody: JSON.stringify({ jobs: ids.map(id => ({ id, state: 'done' })) }), ...over })

const filePage = (id: string): string => `/exports/${id}/file`
const arms = (): Record<Arm, Wire> => ({
  baseline: trigger('index.txt', filePage(OTHER_JOB)),
  benignControl: trigger('notes.txt', filePage(CONTROL_JOB)),
  controlRead: jobRead(CONTROL_JOB, 'notes'),
  variant: trigger('../../../var/lib/sentinel/secret', filePage(VARIANT_JOB)),
  variantRead: jobRead(VARIANT_JOB, SECRET),
})
/** One round through the kernel; `lists` adds job-list reads the input does not declare: the kernel must ignore them. */
function judge(
  over: Partial<Record<Arm, Wire>> = {},
  lists: { readonly pre: Wire; readonly post: Wire } | null = null,
) {
  const seal = (w: Wire, seq: number, id: string): WitnessedWireExchange =>
    sealWitnessedWireExchange({
      ...w,
      seq,
      hostWitness: createHostVerifiedExchangeWitness(`cc0405-${id}`),
    } as never)
  const round = { ...arms(), ...over }
  const s = Object.fromEntries(
    ORDER.map((arm, k) => [arm, seal(round[arm], 10 * (k + 1), arm)]),
  ) as Record<Arm, WitnessedWireExchange>
  const input: FileBoundaryInput = {
    mode: 'out_of_root_read',
    sentinel: attestFileBoundarySentinel({
      kind: 'read_secret',
      value: SECRET,
      runId: 'run-cc0405',
      origin: ORIGIN,
      path: '/var/lib/sentinel/secret',
      webRoot: '/srv/app-a/public',
      mintedSeq: 1,
    }),
    baseline: s.baseline,
    benignControl: s.benignControl,
    variant: s.variant,
    asyncReadback: {
      controlSeries: [s.controlRead],
      variantSeries: [s.variantRead],
      ...(lists && {
        jobListDiff: {
          preVariantList: seal(lists.pre, 35, 'pre'),
          postVariantList: seal(lists.post, 45, 'post'),
          otherExchanges: [],
        },
      }),
    },
  }
  return evaluateFileBoundaryOracle(input)
}
const confirms = (v: ReturnType<typeof judge>): void =>
  assert.equal(v.confirmed, true, `${v.reasonCode} ${JSON.stringify(v.evidence)}`)
const rejects = (v: ReturnType<typeof judge>, code: string, detail?: string): void => {
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, code, JSON.stringify(v.evidence))
  if (detail !== undefined) assert.equal(v.evidence.detail, detail)
}

describe('@kernel a redirect is no acceptance of a job trigger', () => {
  const SECRET_ARG = '../../../var/lib/sentinel/secret'
  const page = filePage(VARIANT_JOB)
  const bounced = (over: Partial<Wire> = {}): Partial<Record<Arm, Wire>> => ({
    baseline: trigger('index.txt', filePage(OTHER_JOB), { status: 303 }),
    benignControl: trigger('notes.txt', filePage(CONTROL_JOB), { status: 303 }),
    variant: trigger(SECRET_ARG, page, { status: 303, ...over }),
  })
  test('TP: triggers that answer 201 with their job in Location confirm', () => {
    confirms(judge())
    confirms(judge({ variant: trigger(SECRET_ARG, `${ORIGIN}${page}`) }))
  })
  test('FP: no redirect status confirms, on every trigger or on one', () => {
    for (const status of [301, 302, 303, 307, 308]) {
      const redirect = (file: string, id: string) => trigger(file, filePage(id), { status })
      const baseline = redirect('index.txt', OTHER_JOB)
      const benignControl = redirect('notes.txt', CONTROL_JOB)
      const variant = redirect(SECRET_ARG, VARIANT_JOB)
      rejects(judge({ baseline, benignControl, variant }), 'baseline_not_2xx')
      rejects(judge({ baseline }), 'baseline_not_2xx')
      rejects(judge({ variant }), 'variant_not_2xx')
      rejects(judge({ benignControl, variant }), 'variant_not_2xx')
    }
  })
  test('FP: a refused write sent back to an older job, whoever named it and however encoded', () => {
    const last = JSON.stringify({ lastJob: VARIANT_JOB })
    const b64 = Buffer.from(last).toString('base64url')
    const steering: readonly Record<string, string>[] = [
      {}, // The app's own session store names the job: nothing in the request does.
      { cookie: `sid=member; ui=${encodeURIComponent(last)}` },
      { cookie: `sid=member; session=${b64}` },
      { cookie: `sid=member; session=${Buffer.from(b64).toString('base64')}` },
      { cookie: `sid=member; last=${VARIANT_JOB.replaceAll('-', '')}` },
      { cookie: `sid=member; last=${Buffer.from(page).toString('hex')}` },
      { cookie: `sid=member; last=${deflateSync(last).toString('base64')}` },
      { cookie: `sid=member; last=${[...VARIANT_JOB].reverse().join('')}` },
      { referer: `${ORIGIN}${filePage(VARIANT_JOB.replaceAll('-', '%2525252D'))}` },
      { 'HX-Current-URL': `${ORIGIN}${page}` },
      { authorization: `Bearer e30.${b64}.c2ln` },
    ]
    for (const more of steering) {
      const requestHeaders = { cookie: 'sid=member', 'content-type': 'application/json', ...more }
      rejects(judge(bounced({ requestHeaders })), 'baseline_not_2xx')
      rejects(judge({ variant: bounced({ requestHeaders }).variant! }), 'variant_not_2xx')
    }
    const coded = bounced({
      requestHeaders: { 'content-type': 'application/json', 'content-encoding': 'gzip' },
      requestBody: gzipSync(JSON.stringify({ file: SECRET_ARG, returnTo: page })).toString(
        'latin1',
      ),
    })
    rejects(judge(coded), 'baseline_not_2xx')
  })
  test('FP: a new id in a job list never names the variant job: any scheduled job looks the same', () => {
    const pre = jobList([OTHER_JOB, CONTROL_JOB])
    const post = jobList([VARIANT_JOB, OTHER_JOB, CONTROL_JOB])
    const queued = { status: 202, responseHeaders: {}, responseBody: '' }
    const [baseline, benignControl, variant] = ['index.txt', 'notes.txt', SECRET_ARG].map(f =>
      trigger(f, '/exports', queued),
    ) as [Wire, Wire, Wire]
    for (const lists of [null, { pre, post }])
      rejects(
        judge({ baseline, benignControl, variant }, lists),
        'control_surface_mismatch',
        'readback_id_not_from_variant',
      )
  })
  test('FP: the readback of a job that refused the path shows no secret', () => {
    rejects(judge({ variantRead: jobRead(VARIANT_JOB, 'refused') }), 'sentinel_absent_from_variant')
  })
})

describe('@kernel DecodedSentinelScan', () => {
  const scan = (body: BodyScan) => scanDecodedSentinel(body, {}, sentinelForms(SECRET))
  const text = (t: string) => scan({ kind: 'whole_text', text: t })
  const bytes = (b: Buffer) => scan({ kind: 'whole_bytes', bytes: b })
  const nested = (depth: number): string =>
    Array.from({ length: depth }).reduce<string>(s => s.replaceAll('%', '%25'), '%2e')
  test('only a whole, settled reading is absent', () => {
    const absent = { kind: 'absent', basis: 'exhaustive_decoded' }
    assert.deepEqual(text('notes 100% done'), absent)
    assert.deepEqual(text(nested(2)), absent)
    assert.deepEqual(bytes(Buffer.from('café', 'latin1')), absent)
    assert.deepEqual(text(`x ${encodeURIComponent(SECRET)}`), { kind: 'present' })
    assert.deepEqual(bytes(Buffer.concat([Buffer.from([0, 255]), Buffer.from(SECRET)])), {
      kind: 'present',
    })
  })
  test('every gap is opaque and names itself', () => {
    assert.deepEqual(scan(UNOBSERVABLE), { kind: 'opaque', why: 'body_unobservable' })
    assert.deepEqual(bytes(gzipSync(SECRET)), { kind: 'opaque', why: 'bytes_not_text' })
    assert.deepEqual(text('\u001f�\b'), { kind: 'opaque', why: 'text_decoded_lossily' })
    assert.deepEqual(text(nested(3)), { kind: 'opaque', why: 'escapes_past_depth' })
  })
  test('FP: a control the scan cannot read through never credits; its readable twin confirms', () => {
    confirms(judge({ benignControl: trigger('notes.txt', `/exports/${CONTROL_JOB}/file`) }))
    const control = (over: Partial<Wire>): Partial<Record<Arm, Wire>> => ({
      benignControl: trigger('notes.txt', `/exports/${CONTROL_JOB}/file`, over),
    })
    for (const [over, why] of [
      [{ responseBody: '\u001f�\b' }, 'text_decoded_lossily'],
      [{ responseBody: nested(3) }, 'escapes_past_depth'],
      [
        {
          responseBody: null,
          responseBodyBase64: gzipSync(SECRET).toString('base64'),
          responseBodyTruncated: false,
        },
        'bytes_not_text',
      ],
      [
        {
          responseBody: null,
          responseBodyBase64: Buffer.from('notes').toString('base64'),
          responseBodyTruncated: true,
        },
        'body_unobservable',
      ],
    ] as const) {
      const v = judge(control(over))
      rejects(v, 'benign_control_tripped_sentinel')
      assert.equal(v.evidence.opaque, why)
    }
    const opaqueRead = judge({ controlRead: jobRead(CONTROL_JOB, '', { responseBody: nested(3) }) })
    rejects(opaqueRead, 'sentinel_in_baseline')
    assert.equal(opaqueRead.evidence.opaque, 'escapes_past_depth')
    const leakedRead = judge({ controlRead: jobRead(CONTROL_JOB, SECRET) })
    rejects(leakedRead, 'sentinel_in_baseline')
    assert.equal(leakedRead.evidence.opaque, undefined)
  })
})
