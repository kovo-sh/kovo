/**
 * @kernel
 * recall-af5e1725cd: a plain arm that says nothing (401, 404, a 403 with `Retry-After`, 429) used to outweigh its own
 * retry, so a round with a settled refusal or a deeper mint beside it was lost. A silent arm now counts as no arm; it
 * never proves a climb on its own, and one settled arm that contradicts the escape still rejects in any order.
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

const CONTROL = presign('docs', ['docs/a.txt'])
const PROBE = presign('../archive', ['archive/a.txt'])
const FIXED_CONTROL = presign('docs', ['u-41/docs/a.txt'])
const FIXED_PROBE = presign('../u-77/docs', ['u-77/docs/a.txt'])

const silentArms = (folder: string): readonly (readonly [string, SignedUrlMintExchange])[] => [
  ['401', presign(folder, [], { status: 401 })],
  ['404', presign(folder, [], { status: 404 })],
  ['429', presign(folder, [], { status: 429 })],
  [
    '403 with Retry-After',
    presign(folder, [], { status: 403, responseHeaders: { 'Retry-After': '1' } }),
  ],
]
const REFUSED = presign('archive', [], { status: 403 })
const DEEPER = presign('archive', ['docs/archive/a.txt'])
const OPEN_TREE = presign('archive', ['archive/a.txt'])

const permutations = <T>(items: readonly T[]): T[][] =>
  items.length < 2
    ? [[...items]]
    : items.flatMap((x, i) => permutations(items.filter((_, j) => j !== i)).map(r => [x, ...r]))

const everyOrder = (
  round: readonly [SignedUrlMintExchange, SignedUrlMintExchange],
  arms: readonly SignedUrlMintExchange[],
  expected: { readonly rejectedBy: string | null },
  note: string,
) => {
  for (const order of permutations(arms)) {
    const v = receiptVerdict(...round, ...order)
    const at = `${note} [${order.map(x => x.status).join(', ')}]`
    assert.equal(v.confirmed, expected.rejectedBy === null, `${at}: ${v.reason}`)
    if (expected.rejectedBy !== null) assert.equal(v.evidence?.rejectedBy, expected.rejectedBy, at)
  }
}
const CONFIRMED = { rejectedBy: null }
const UNPROVEN = { rejectedBy: 'signed_url_ablation_unusable' }
const CONTRADICTED = { rejectedBy: 'signed_url_ablation_escaped' }

test('TP: a silent arm does not outweigh the settled retry beside it', () => {
  for (const [note, silent] of silentArms('archive')) {
    everyOrder([CONTROL, PROBE], [silent, REFUSED], CONFIRMED, `${note} + refused`)
    everyOrder([CONTROL, PROBE], [silent, DEEPER], CONFIRMED, `${note} + deeper`)
  }
})

test('TP: a fixed root confirms beside silent arms', () => {
  for (const [note, silent] of silentArms('u-77/docs'))
    everyOrder([FIXED_CONTROL, FIXED_PROBE], [silent], CONFIRMED, note)
})

test('FP: a silent arm alone never proves the climb', () => {
  const arms = silentArms('archive')
  for (const [note, ablation] of arms) {
    everyOrder([CONTROL, PROBE], [ablation], UNPROVEN, note)
    const kernel = assessSignedUrlMintDifferential({ control: CONTROL, probe: PROBE, ablation })
    assert.equal(kernel.confirmed, false, `${note}: ${kernel.reason}`)
    assert.equal(kernel.evidence.ablationBound, true, note)
    assert.equal(kernel.evidence.ablationStanding, 'silent', note)
  }
  const all = arms.map(([, x]) => x)
  everyOrder([CONTROL, PROBE], all, UNPROVEN, 'every silent arm together')
})

test('FP: one contradicting settled arm rejects in any order', () => {
  for (const [note, silent] of silentArms('archive'))
    everyOrder([CONTROL, PROBE], [silent, REFUSED, OPEN_TREE], CONTRADICTED, note)
  for (const [note, silent] of silentArms('u-77/docs')) {
    const reachable = presign('u-77/docs', ['u-77/docs/a.txt'])
    everyOrder([FIXED_CONTROL, FIXED_PROBE], [silent, reachable], CONTRADICTED, `fixed ${note}`)
  }
})

test('FP: an error answer that leaks a signed URL at the probe depth contradicts a clean refusal', () => {
  for (const status of [401, 403, 404, 429, 500]) {
    const leak = presign('archive', ['archive/a.txt'], { status })
    everyOrder([CONTROL, PROBE], [leak, REFUSED], CONTRADICTED, `leak ${status}`)
    const fixedLeak = presign('u-77/docs', ['u-77/docs/a.txt'], { status })
    everyOrder([FIXED_CONTROL, FIXED_PROBE], [fixedLeak], CONTRADICTED, `fixed leak ${status}`)
    const v = assessSignedUrlMintDifferential({ control: CONTROL, probe: PROBE, ablation: leak })
    assert.equal(v.evidence.ablationStanding, 'settled', String(status))
  }
})

test('an error answer that leaks a deeper signed URL never proves the climb, and never outweighs a settled arm', () => {
  for (const status of [401, 403, 404, 429, 500]) {
    const leak = presign('archive', ['docs/archive/a.txt'], { status })
    const v = assessSignedUrlMintDifferential({ control: CONTROL, probe: PROBE, ablation: leak })
    assert.equal(v.confirmed, false, `${status}: ${v.reason}`)
    assert.equal(v.rejectedBy, 'signed_url_ablation_unusable', String(status))
    assert.equal(v.evidence.ablationStanding, 'silent', String(status))
    everyOrder([CONTROL, PROBE], [leak], UNPROVEN, `deeper leak ${status}`)
    everyOrder([CONTROL, PROBE], [leak, REFUSED], CONFIRMED, `deeper leak ${status} + refused`)
    everyOrder([CONTROL, PROBE], [leak, OPEN_TREE], CONTRADICTED, `deeper leak ${status} + open`)
    const inRoot = presign('u-77/docs', ['u-41/u-77/docs/a.txt'], { status })
    everyOrder([FIXED_CONTROL, FIXED_PROBE], [inRoot], CONFIRMED, `fixed in-root leak ${status}`)
  }
})
