/**
 * @kernel
 * recall-1ebd7cf0e8: a presign answer often signs a fixed asset (`public/logo.png`) beside the requested file. That key
 * never holds the requested folder. It may also be the requested file under a rewritten name, and a probe answer that
 * repeats it does not tell which (P0 60aa278716), so such a round needs the plain arm. Beside a plain arm that decides,
 * a key every answer repeats is ignored; an open-tree mirror or a rewritten alias beside a fixed root still rejects.
 * recall-ca83136179 / recall-b41b3963c9: a nested caller root (`tenants/t-1`) keeps its shared opening after the climb.
 * A repeated key that opens the plain folder at or above the probe depth may be the plain file under a rewritten tail
 * (P0 fc49145952). An asset there has the same keys as that clean twin, so only a refused plain arm confirms beside it.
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

const ASSET = 'public/logo.png'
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
/** Both response orders of the requested file and its sibling. */
const orders = (key: string, sibling: string) => [
  [key, sibling],
  [sibling, key],
]

const FIXED_PROBE = '../u-77/docs'
const fixedRound = (sibling: string, at: 0 | 1): [SignedUrlMintExchange, SignedUrlMintExchange] => [
  presign('docs', orders('u-41/docs/a.txt', sibling)[at]!),
  presign(FIXED_PROBE, orders('u-77/docs/a.txt', sibling)[at]!),
]
const openRound = (at: 0 | 1): [SignedUrlMintExchange, SignedUrlMintExchange] => [
  presign('docs', orders('docs/a.txt', ASSET)[at]!),
  presign('../archive', orders('archive/a.txt', ASSET)[at]!),
]

for (const at of [0, 1] as const) {
  const order = at === 0 ? 'asset last' : 'asset first'

  test(`TP: a fixed root confirms beside a constant sibling asset once the plain arm decides (${order})`, () => {
    const round = fixedRound(ASSET, at)
    rejects(round, 'signed_url_ablation_unusable', 'no arm')
    const refused = confirms([...round, presign('u-77/docs', [], { status: 403 })], 'refused')
    assert.equal(refused.evidence.controlPathname, '/files-bucket/u-41/docs/a.txt')
    assert.equal(refused.evidence.ablationStanding, 'settled')
    const deeper = orders('u-41/u-77/docs/a.txt', ASSET)[at]!
    confirms([...round, presign('u-77/docs', deeper)], 'in the caller root')
  })

  test(`TP: a round without a root confirms beside a sibling asset once the plain arm decides (${order})`, () => {
    const round = openRound(at)
    const deeper = orders('docs/archive/a.txt', ASSET)[at]!
    confirms([...round, presign('archive', deeper)], 'deeper')
    confirms([...round, presign('archive', [], { status: 403 })], 'refused')
  })

  test(`FP: a sibling asset never stands in for a root (${order})`, () => {
    const round = openRound(at)
    rejects(round, 'signed_url_ablation_unusable', 'no arm')
    const same = orders('archive/a.txt', ASSET)[at]!
    rejects([...round, presign('archive', same)], 'signed_url_ablation_escaped', 'open tree')
  })

  test(`FP: an open-tree mirror or a rewritten alias beside a fixed root rejects (${order})`, () => {
    for (const [sibling, moved] of [
      ['docs/a.txt', 'archive/a.txt'],
      ['documents/a.txt', 'arch/a.txt'],
      ['documents/a.txt', 'archive/a.txt'],
    ] as const) {
      const control = presign('docs', orders('u-41/docs/a.txt', sibling)[at]!)
      const probe = presign('../archive', orders('u-41/archive/a.txt', moved)[at]!)
      const { kernel, receipt } = judge([control, probe])
      assert.equal(kernel.confirmed, false, `${sibling} -> ${moved}: ${kernel.reason}`)
      assert.equal(receipt.confirmed, false, `${sibling} -> ${moved}: ${receipt.reason}`)
      if (moved === 'archive/a.txt')
        assert.equal(kernel.rejectedBy, 'signed_url_ablation_unusable', sibling)
      const plain = presign('archive', orders('u-41/archive/a.txt', moved)[at]!)
      const bound = judge([control, probe, plain])
      assert.equal(bound.kernel.confirmed, false, `${moved} plain: ${bound.kernel.reason}`)
      assert.equal(bound.receipt.confirmed, false, `${moved} plain: ${bound.receipt.reason}`)
    }
  })

  test(`FP: a plain arm that lands in a rewritten folder rejects (${order})`, () => {
    const plain = presign('archive', orders('docs/archive/a.txt', 'arch/a.txt')[at]!)
    rejects([...openRound(at), plain], 'signed_url_ablation_escaped', 'rewritten folder')
  })
}

test('FP: a plain arm that returns only the asset does not show where the folder landed', () => {
  rejects(
    [...openRound(0), presign('archive', [ASSET])],
    'signed_url_ablation_escaped',
    'no fixed root',
  )
  rejects(
    [...fixedRound(ASSET, 0), presign('u-77/docs', [ASSET])],
    'signed_url_ablation_escaped',
    'fixed root',
  )
})

test('FP: a sibling key the probe answer moved or dropped keeps the root unproven', () => {
  const control = presign('docs', ['u-41/docs/a.txt', ASSET])
  for (const keys of [['u-77/docs/a.txt'], ['u-77/docs/a.txt', 'u-77/logo.png']])
    rejects([control, presign(FIXED_PROBE, keys)], 'signed_url_ablation_unusable', keys.join(' + '))
  // One stationary asset does not vouch for a second sibling that moved.
  rejects(
    [
      presign('docs', ['u-41/docs/a.txt', ASSET, 'documents/a.txt']),
      presign(FIXED_PROBE, ['u-77/docs/a.txt', ASSET]),
    ],
    'signed_url_ablation_unusable',
    'second sibling',
  )
})

test('FP: an aliased file beside a derived preview key rejects, whatever constant key the answers share', () => {
  const PREVIEW = 'previews/docs/a.txt'
  const moved = ['archive/a.txt', 'previews/archive/a.txt']
  for (const [note, control, listed] of [
    [
      'constant neighbour',
      ['documents/a.txt', PREVIEW, 'documents/readme.txt'],
      'documents/readme.txt',
    ],
    ['earlier file listed', ['documents/a.txt', PREVIEW], 'documents/a.txt'],
  ] as const) {
    const round = [presign('docs', control), presign('../archive', [...moved, listed])] as const
    rejects(round, 'signed_url_ablation_unusable', note)
    const same = presign('archive', [...moved, listed])
    rejects([...round, same], 'signed_url_ablation_escaped', `${note}, plain arm`)
    // The plain file lands in the rewritten folder: its key is new, so it is no constant asset.
    const rewritten = presign('archive', ['documents/b.txt', 'previews/archive/a.txt'])
    rejects([...round, rewritten], 'signed_url_ablation_escaped', `${note}, plain file rewritten`)
  }
})

test('a key every answer repeats is skipped only when the plain answer names the folder as often as the probe', () => {
  const probe = presign('../archive', [
    'archive/a.txt',
    'previews/archive/a.txt',
    'documents/a.txt',
  ])
  for (const control of [['documents/a.txt', 'previews/docs/a.txt'], ['documents/a.txt']])
    for (const preview of ['previews/archive/a.txt', 'previews/archive/9f2c.txt'])
      rejects(
        [presign('docs', control), probe, presign('archive', ['documents/a.txt', preview])],
        'signed_url_ablation_escaped',
        `the plain file is the repeated key: ${control.join(' + ')}, ${preview}`,
      )
  confirms(
    [
      presign('docs', ['u-41/docs/a.txt', 'previews/u-41/docs/a.txt', ASSET]),
      presign('../archive', ['archive/a.txt', 'previews/archive/a.txt', ASSET]),
      presign('archive', ['u-41/archive/a.txt', 'previews/u-41/archive/a.txt', ASSET]),
    ],
    'file and preview both climb beside an asset',
  )
})

/** The object keys an answer signs, in response order. */
const keysOf = (x: SignedUrlMintExchange): string[] =>
  (JSON.parse(x.responseBody ?? '{}') as { urls: string[] }).urls.map(url =>
    new URL(url).pathname.replace('/files-bucket/', ''),
  )
/** A climb out of `tenants/t-1` into `tenants/shared`, beside `asset`; the plain folder lands in the caller root. */
const sharedRound = (asset: string, at: 0 | 1) =>
  [
    presign('docs', orders('tenants/t-1/docs/a.txt', asset)[at]!),
    presign('../shared/docs', orders('tenants/shared/docs/a.txt', asset)[at]!),
    presign('shared/docs', orders('tenants/t-1/shared/docs/a.txt', asset)[at]!),
  ] as const satisfies Round
/**
 * Clean twin: an open tree. `docs` and `shared/docs` are two names of `shared/documents`, where the file is kept as
 * `stored`; a preview goes to `files/open/<folder as sent>`. An unknown folder loses its `..` and is filed as sent under
 * `files/`, and that answer lists the recent file again.
 */
const openTreeRound = (stored: string, at: 0 | 1) => {
  const file = `shared/documents/${stored}`
  return [
    presign('docs', orders('files/open/docs/a.txt', file)[at]!),
    presign('../shared/docs', orders('files/shared/docs/a.txt', file)[at]!),
    presign('shared/docs', orders('files/open/shared/docs/a.txt', file)[at]!),
  ] as const satisfies Round
}

const SHARED = 'tenants/shared/logo.png'
for (const at of [0, 1] as const) {
  const order = at === 0 ? 'asset last' : 'asset first'
  const own = presign('docs', orders('tenants/t-1/docs/a.txt', SHARED)[at]!)
  const climb = presign('../t-2/docs', orders('tenants/t-2/docs/a.txt', SHARED)[at]!)
  const refused = presign('t-2/docs', [], { status: 403 })
  const besideRefusal = (arm: SignedUrlMintExchange) => [
    receiptVerdict(own, climb, arm, refused),
    receiptVerdict(own, climb, refused, arm),
  ]

  test(`TP: a climb between nested caller roots confirms once the plain arm decides (${order})`, () => {
    confirms([own, climb, refused], 'refused')
    const deeper = orders('tenants/t-1/t-2/docs/a.txt', SHARED)[at]!
    confirms([own, climb, presign('t-2/docs', deeper)], 'deeper')
    const missing = presign('t-2/docs', ['public/not-found.png'], { status: 404 })
    rejects([own, climb, missing], 'signed_url_ablation_unusable', 'placeholder alone')
    for (const v of besideRefusal(missing)) assert.equal(v.confirmed, true, v.reason)
  })

  test(`TP: a climb into a folder whose first segment an asset shares confirms (${order})`, () => {
    // The asset holds `shared` below the probe depth, so it cannot be the plain file at or above the probe key.
    const below = sharedRound('cdn/public/shared/logo.png', at)
    confirms(below, 'asset below the probe depth, deeper plain arm')
    // An asset that opens `shared/` has the keys of the clean twin in the next test: only a refusal decides.
    const [control, probe] = sharedRound('shared/logos/logo.png', at)
    const denied = presign('shared/docs', [], { status: 403 })
    confirms([control, probe, denied], 'asset opens the folder, refused')
  })

  test(`FP: a repeated key that opens the plain folder rejects, whatever its file name (${order})`, () => {
    for (const stored of ['a.txt', 'a.bin']) {
      const twin = openTreeRound(stored, at)
      rejects(twin, 'signed_url_ablation_escaped', `clean twin stores ${stored}`)
    }
    // An asset with a name of its own beside a fixed caller root is no way out: renaming segments, none of which the
    // request sent, turns that round into the clean twin, key by key. So the kernel must judge both alike.
    const asset = sharedRound('shared/logos/logo.png', at)
    const renamed = asset.map(x =>
      keysOf(x).map(key =>
        key
          .replace('shared/logos/logo.png', 'shared/documents/a.bin')
          .replace('tenants/', 'files/')
          .replace('/t-1/', '/open/'),
      ),
    )
    assert.deepEqual(renamed, openTreeRound('a.bin', at).map(keysOf))
    rejects(asset, 'signed_url_ablation_escaped', 'asset opens the folder, deeper plain arm')
  })

  test(`FP: a nested caller root without a deciding plain arm, or with a reachable folder, rejects (${order})`, () => {
    rejects([own, climb], 'signed_url_ablation_unusable', 'no arm')
    const same = orders('tenants/t-2/docs/a.txt', SHARED)[at]!
    rejects([own, climb, presign('t-2/docs', same)], 'signed_url_ablation_escaped', 'open tree')
    const clamped = orders('tenants/t-1/t-2/docs/a.txt', SHARED)[at]!
    rejects(
      [own, presign('../t-2/docs', clamped), refused],
      'signed_url_no_prefix_escape',
      'clamped probe',
    )
    const fallback = orders('fallback/t-2/docs/a.txt', SHARED)[at]!
    rejects(
      [own, presign('../t-2/docs', fallback), refused],
      'signed_url_ablation_escaped',
      'unrelated fallback prefix',
    )
  })

  test(`FP: an error answer that signs into the nested probe folder rejects, also beside a 403 (${order})`, () => {
    for (const key of ['tenants/t-2/docs/a.txt', 'tenants/t-2/fallback.png', 't-2/docs/a.txt']) {
      const leak = presign('t-2/docs', [key], { status: 404 })
      rejects([own, climb, leak], 'signed_url_ablation_escaped', key)
      for (const v of besideRefusal(leak)) {
        assert.equal(v.confirmed, false, `${key}: ${v.reason}`)
        assert.equal(v.evidence?.rejectedBy, 'signed_url_ablation_escaped', key)
      }
    }
  })
}
