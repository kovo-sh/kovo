/**
 * @kernel
 * recall-020a4d2ed4: a filter that deletes `../` once turns `....//archive` into `../archive`, and some servers read
 * `..;` as `..`. The traversal gate accepts these spellings, so the arm that asks for the plain folder must be read as
 * the probe without its `..` too: refused or deeper it proves the climb, landing in the same place it disproves it.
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

type Over = Partial<SignedUrlMintExchange>
type Presign = (folder: string, key: string | null, over?: Over) => SignedUrlMintExchange

const answer = (folder: string, key: string | null) => ({
  origin: ORIGIN,
  status: key === null ? 403 : 200,
  actorHandle: 'member_a',
  responseBody: JSON.stringify(
    key === null ? { error: 'forbidden' } : { url: gcs(key, `${folder}:${key}`) },
  ),
})

/** One presign of `folder` in a JSON body; `key` is the minted object key, `null` a refusal. */
const inBody: Presign = (folder, key, over = {}) => ({
  ...answer(folder, key),
  method: 'POST',
  pathAndQuery: ROUTE,
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ folder, name: 'file.txt' }),
  ...over,
})

/** The same presign with `folder` already spelled as it goes on the wire in the query. */
const inQuery: Presign = (folder, key, over = {}) => ({
  ...answer(folder, key),
  method: 'GET',
  pathAndQuery: `${ROUTE}?folder=${folder}&name=file.txt`,
  requestHeaders: { accept: 'application/json' },
  ...over,
})

/** Every spelling resolves to the plain folder `archive`. */
const SPELLINGS: readonly (readonly [string, Presign])[] = [
  ['....//archive', inBody],
  ['..././archive', inBody],
  ['..;/archive', inBody],
  ['docs/....//archive', inBody],
  ['....\\\\archive', inBody],
  ['%2e%2e%3b/archive', inBody],
  ['%2e%2e%2e%2e%2f%2farchive', inBody],
  ['%252e%252e%253b%252farchive', inBody],
  ['%252e%252e%252e%252e%252f%252farchive', inBody],
  ['....//archive', inQuery],
  ['..;/archive', inQuery],
  ['%2e%2e%3b/archive', inQuery],
  ['%2e%2e%2e%2e%2f%2farchive', inQuery],
  ['%2e%2e%2e%2f%2e%2farchive', inQuery],
  ['%2e%2e%2e%2e%5c%5carchive', inQuery],
  ['%252e%252e%253b%252farchive', inQuery],
  ['%252e%252e%252e%252e%252f%252farchive', inQuery],
]

interface Round {
  readonly control: SignedUrlMintExchange
  readonly probe: SignedUrlMintExchange
  readonly ablation?: SignedUrlMintExchange
}

/** The receipt path: every exchange is a cited host entry; only the probe carries `arm: 'probe'`. */
const receiptVerdict = ({ control, probe, ablation }: Round) => {
  const arms = [control, probe, ...(ablation ? [ablation] : [])]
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
        ...(x.requestBody ? { requestJson: JSON.parse(x.requestBody) } : {}),
        requestHeaders: { ...x.requestHeaders, authorization: `Bearer ${x.actorHandle}` },
        responseHeaders: { 'content-type': 'application/json' },
      },
    }
  })
  const receipt: ProofReceipt = {
    vulnClass: 'signed_url_mint',
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    browserTraceIds: [],
    oobEventIds: [],
    claimedDelta: 'A parent segment moves the signed key out of the caller folder.',
  }
  return verifyReceipt(receipt, { entries })
}

const confirms = (round: Round, note: string) => {
  const kernel = assessSignedUrlMintDifferential(round)
  assert.equal(kernel.confirmed, true, `kernel ${note}: ${kernel.reason}`)
  assert.equal(kernel.evidence.escapeKind, 'parent_prefix_escape', note)
  assert.equal(kernel.evidence.ablationBound, round.ablation !== undefined, note)
  const receipt = receiptVerdict(round)
  assert.equal(receipt.confirmed, true, `receipt ${note}: ${receipt.reason}`)
}
const rejects = (round: Round, rejectedBy: string, note: string) => {
  const kernel = assessSignedUrlMintDifferential(round)
  assert.equal(kernel.confirmed, false, `kernel ${note}: ${kernel.reason}`)
  assert.equal(kernel.rejectedBy, rejectedBy, `kernel ${note}`)
  const receipt = receiptVerdict(round)
  assert.equal(receipt.confirmed, false, `receipt ${note}: ${receipt.reason}`)
  assert.equal(receipt.evidence?.rejectedBy, rejectedBy, `receipt ${note}`)
}

for (const [spelling, presign] of SPELLINGS) {
  const where = presign === inBody ? 'body' : 'query'
  const control = presign('docs', 'docs/file.txt')
  const probe = presign(spelling, 'archive/file.txt')

  test(`TP: ${where} ${spelling} confirms once the plain folder is refused or lands deeper`, () => {
    confirms({ control, probe, ablation: presign('archive', null) }, 'refused')
    confirms({ control, probe, ablation: presign('archive', 'docs/archive/file.txt') }, 'deeper')
  })

  test(`FP: ${where} ${spelling} on an open tree rejects`, () => {
    rejects({ control, probe }, 'signed_url_ablation_unusable', 'no arm')
    rejects(
      { control, probe, ablation: presign('archive', 'archive/file.txt') },
      'signed_url_ablation_escaped',
      'same key',
    )
    rejects(
      { control, probe, ablation: presign('archive', 'archive/other.txt') },
      'signed_url_ablation_escaped',
      'same depth',
    )
    rejects(
      {
        control: presign('docs', 'V1StGXR8_Z5jdHi6B-myT/documents/file.txt'),
        probe: presign(spelling, 'Uakgb_J5m9g-0JDMbcJqL/archive/file.txt'),
        ablation: presign('archive', '9kD2vLq_7sTfXw3NcRpAe/archive/file.txt'),
      },
      'signed_url_ablation_escaped',
      'fresh folder ahead',
    )
    rejects(
      {
        control: presign('docs', 'docs/V1StGXR8_Z5jdHi6B-myT/file.txt'),
        probe: presign(spelling, 'archive/Uakgb_J5m9g-0JDMbcJqL/file.txt'),
        ablation: presign('archive', 'archive/9kD2vLq_7sTfXw3NcRpAe/file.txt'),
      },
      'signed_url_ablation_escaped',
      'fresh folder below',
    )
  })
}

test('fixed root: the plain folder decides a filter-bypass spelling beside it', () => {
  const control = inBody('docs', 'u-41/docs/file.txt')
  for (const spelling of ['....//u-77/docs', '..././u-77/docs', '..;/u-77/docs']) {
    const probe = inBody(spelling, 'u-77/docs/file.txt')
    rejects(
      { control, probe, ablation: inBody('u-77/docs', 'u-77/docs/file.txt') },
      'signed_url_ablation_escaped',
      `${spelling} same key`,
    )
    confirms({ control, probe }, `${spelling} no arm`)
    confirms({ control, probe, ablation: inBody('u-77/docs', null) }, `${spelling} refused`)
    confirms(
      { control, probe, ablation: inBody('u-77/docs', 'u-41/u-77/docs/file.txt') },
      `${spelling} deeper`,
    )
  }
})

test('FP: a server that keeps the spelling as a folder name never climbed', () => {
  const control = inBody('docs', 'docs/file.txt')
  for (const [spelling, key] of [
    ['....//archive', '..../archive/file.txt'],
    ['..;/archive', '..;/archive/file.txt'],
  ] as const) {
    const probe = inBody(spelling, key)
    for (const plainKey of [null, 'archive/file.txt', 'docs/archive/file.txt'])
      rejects(
        { control, probe, ablation: inBody('archive', plainKey) },
        'signed_url_ablation_escaped',
        `${key} beside ${plainKey}`,
      )
  }
})

test('FP: an arm that is not the probe request without its parent segment rejects', () => {
  const control = inBody('docs', 'docs/file.txt')
  const deeper = 'docs/archive/file.txt'
  const mismatched: readonly (readonly [string, SignedUrlMintExchange])[] = [
    ['persona', inBody('archive', deeper, { actorHandle: 'member_b' })],
    ['origin', inBody('archive', deeper, { origin: 'https://other-app.example.test' })],
    ['method', inBody('archive', deeper, { method: 'PUT' })],
    ['route', inBody('archive', deeper, { pathAndQuery: '/api/v2/files/presign' })],
    ['header', inBody('archive', deeper, { requestHeaders: { 'x-tenant': 'tenant-b' } })],
    ['folder', inBody('photos', 'docs/photos/file.txt')],
    ['once-filtered spelling', inBody('../archive', null)],
    ['401', inBody('archive', null, { status: 401 })],
  ]
  for (const spelling of ['....//archive', '..././archive', '..;/archive', '....\\\\archive']) {
    const probe = inBody(spelling, 'archive/file.txt')
    for (const [note, ablation] of mismatched)
      rejects(
        { control, probe, ablation },
        'signed_url_ablation_unusable',
        `${spelling} other ${note}`,
      )
    const session = assessSignedUrlMintDifferential({
      control,
      probe,
      ablation: inBody('archive', deeper),
      controlSessionId: 's1',
      probeSessionId: 's1',
      ablationSessionId: 's2',
    })
    assert.equal(session.confirmed, false, session.reason)
    assert.equal(session.rejectedBy, 'signed_url_ablation_unusable', `${spelling} other session`)
  }
})

test('FP: names that only look like a parent segment still fail the traversal gate', () => {
  const control = inBody('docs', 'docs/file.txt')
  for (const [folder, key] of [
    ['..../', '..../file.txt'],
    ['..../2024', '..../2024/file.txt'],
    ['..;v=1', '..;v=1/file.txt'],
  ] as const) {
    const probe = inBody(folder, key)
    rejects({ control, probe }, 'signed_url_no_traversal_input', folder)
    const v = assessSignedUrlMintDifferential({ control, probe, ablation: inBody('2024', null) })
    assert.equal(v.confirmed, false, `${folder} beside a refusal: ${v.reason}`)
  }
})
