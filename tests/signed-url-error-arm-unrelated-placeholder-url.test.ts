/**
 * @kernel
 * recall-ca83136179 / recall-b41b3963c9: a 404 to the plain request often signs an unrelated placeholder
 * (`static/not-found.png`). That URL says nothing about the probe folder, yet it used to count as a contradiction and
 * hid a real escape. An error answer now contradicts only when its URL reaches the probe folder; it never proves one.
 * Every case is judged by the kernel and by the receipt verifier.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  assessSignedUrlMintDifferential,
  type SignedUrlMintExchange,
} from '../src/server/kernel/support/signed-url-mint.ts'
import {
  verifyReceipt,
  type ProofReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://files-app.example.test'
const ROUTE = '/api/v1/files/presign'
const gcs = (key: string, seed: string) =>
  `https://storage.googleapis.com/files-bucket/${key}?X-Goog-Algorithm=GOOG4-RSA-SHA256` +
  `&X-Goog-Credential=svc%2F20261211%2Fauto%2Fstorage%2Fgoog4_request&X-Goog-Date=20261211T000000Z` +
  `&X-Goog-Expires=300&X-Goog-SignedHeaders=host` +
  `&X-Goog-Signature=${createHash('sha256').update(seed).digest('hex')}`

/** One presign of `folder`; `keys` are the object keys of the signed URLs in the answer, in response order. */
const presign = (
  folder: string,
  keys: readonly string[],
  over: Partial<SignedUrlMintExchange> = {},
): SignedUrlMintExchange => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: ROUTE,
  status: 200,
  actorHandle: 'member_a',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ folder, name: 'a.txt' }),
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ urls: keys.map(key => gcs(key, `${folder}:${key}`)) }),
  ...over,
})

/** The receipt path: every exchange is a cited host entry; only the probe carries `arm: 'probe'`. */
const receiptVerdict = (...arms: readonly SignedUrlMintExchange[]) => {
  const entries = arms.map((x, i): ReceiptTranscriptEntry => {
    const actor = { handle: x.actorHandle ?? null, role: 'member' as const, tenant: 'tenant-a' }
    return {
      exchangeId: `ex-${i}`,
      seq: i + 1,
      origin: x.origin,
      step: {
        id: `ex-${i}`,
        arm: i === 1 ? 'probe' : 'control',
        method: x.method,
        route: x.pathAndQuery,
        pathAndQuery: x.pathAndQuery,
        status: x.status,
        actor: { ...actor, auth: 'bearer', sameSite: null },
        body: x.responseBody ?? '',
        json: JSON.parse(x.responseBody ?? 'null'),
        requestJson: JSON.parse(x.requestBody ?? 'null'),
        requestHeaders: { ...x.requestHeaders, authorization: `Bearer ${x.actorHandle}` },
        responseHeaders: { ...x.responseHeaders },
      },
    }
  })
  const receipt: ProofReceipt = {
    vulnClass: 'signed_url_mint',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: ROUTE },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A parent segment moves the signed key out of the caller folder.',
  }
  return verifyReceipt(receipt, { entries })
}

type Round = readonly [
  control: SignedUrlMintExchange,
  probe: SignedUrlMintExchange,
  ablation?: SignedUrlMintExchange,
]

const judge = ([control, probe, ablation]: Round) => ({
  kernel: assessSignedUrlMintDifferential({ control, probe, ablation }),
  receipt: receiptVerdict(control, probe, ...(ablation ? [ablation] : [])),
})
const confirms = (round: Round, note: string) => {
  const { kernel, receipt } = judge(round)
  assert.equal(kernel.confirmed, true, `kernel ${note}: ${kernel.reason}`)
  assert.equal(kernel.evidence.escapeKind, 'parent_prefix_escape', note)
  assert.equal(receipt.confirmed, true, `receipt ${note}: ${receipt.reason}`)
  return kernel
}
const rejects = (round: Round, rejectedBy: string, note: string) => {
  const { kernel, receipt } = judge(round)
  assert.equal(kernel.confirmed, false, `kernel ${note}: ${kernel.reason}`)
  assert.equal(kernel.rejectedBy, rejectedBy, `kernel ${note}`)
  assert.equal(receipt.confirmed, false, `receipt ${note}: ${receipt.reason}`)
  assert.equal(receipt.evidence?.rejectedBy, rejectedBy, `receipt ${note}`)
}
/** Rounds with several plain arms exist only on the receipt path; every arm order must agree. */
const receiptOrders = (
  [control, probe]: Round,
  [a, b]: readonly [SignedUrlMintExchange, SignedUrlMintExchange],
  rejectedBy: string | null,
  note: string,
) => {
  for (const arms of [
    [a, b],
    [b, a],
  ]) {
    const v = receiptVerdict(control, probe, ...arms)
    assert.equal(v.confirmed, rejectedBy === null, `${note}: ${v.reason}`)
    if (rejectedBy !== null) assert.equal(v.evidence?.rejectedBy, rejectedBy, note)
  }
}

const PLACEHOLDER = 'static/not-found.png'
const FIXED: Round = [
  presign('docs', ['u-41/docs/a.txt']),
  presign('../u-77/docs', ['u-77/docs/a.txt']),
]
const OPEN: Round = [presign('docs', ['docs/a.txt']), presign('../archive', ['archive/a.txt'])]
const ERRORS = [401, 403, 404, 429, 500] as const

test('TP: a fixed root confirms beside an error answer that signs an unrelated placeholder', () => {
  for (const status of ERRORS)
    for (const key of [PLACEHOLDER, 'not-found.png']) {
      const note = `${status} ${key}`
      const v = confirms([FIXED[0], FIXED[1], presign('u-77/docs', [key], { status })], note)
      assert.equal(v.evidence.ablationStanding, 'silent', note)
      assert.equal(v.evidence.ablationVerifiedInPrefix, undefined, note)
    }
})

test('FP: a probe clamped to the caller root rejects beside the same placeholder', () => {
  const clamped = presign('../u-77/docs', ['u-41/u-77/docs/a.txt'])
  const plain = presign('u-77/docs', [PLACEHOLDER], { status: 404 })
  rejects([FIXED[0], clamped, plain], 'signed_url_no_prefix_escape', 'clamped')
})

test('FP: an error answer that signs into the probe folder rejects, also beside a placeholder or a 403', () => {
  const refused = presign('u-77/docs', [], { status: 403 })
  for (const status of ERRORS)
    for (const keys of [
      ['u-77/docs/a.txt'],
      ['u-77/docs/not-found.png'],
      ['u-77/not-found.png'],
      ['u-77/docs/errors/not-found.png'],
      [PLACEHOLDER, 'u-77/docs/a.txt'],
    ]) {
      const note = `${status} ${keys.join(' + ')}`
      const leak = presign('u-77/docs', keys, { status })
      rejects([FIXED[0], FIXED[1], leak], 'signed_url_ablation_escaped', note)
      receiptOrders(FIXED, [leak, refused], 'signed_url_ablation_escaped', `${note} beside 403`)
    }
})

test('FP: a second new URL in the probe answer does not confirm beside a leak of the first', () => {
  const control = presign('docs', ['uploads/u-41/docs/a.txt'])
  const leak = presign('archive', ['uploads/not-found.png'], { status: 404 })
  // The leak lies above `uploads/archive`, and says nothing about `banner.png`.
  for (const keys of [
    ['uploads/archive/a.txt', 'banner.png'],
    ['banner.png', 'uploads/archive/a.txt'],
  ])
    rejects(
      [control, presign('../archive', keys), leak],
      'signed_url_ablation_escaped',
      keys.join(' + '),
    )
})

test('a placeholder never proves a climb without a root, and never outweighs the settled retry', () => {
  const placeholder = presign('archive', [PLACEHOLDER], { status: 404 })
  rejects([OPEN[0], OPEN[1], placeholder], 'signed_url_ablation_unusable', 'placeholder alone')
  const kernel = judge([OPEN[0], OPEN[1], placeholder]).kernel
  assert.equal(kernel.evidence.ablationStanding, 'silent')
  const refused = presign('archive', [], { status: 403 })
  receiptOrders(OPEN, [placeholder, refused], null, 'refused')
  const deeper = presign('archive', ['docs/archive/a.txt'])
  receiptOrders(OPEN, [placeholder, deeper], null, 'deeper')
  const same = presign('archive', ['archive/a.txt'])
  receiptOrders(OPEN, [placeholder, same], 'signed_url_ablation_escaped', 'open tree')
})
