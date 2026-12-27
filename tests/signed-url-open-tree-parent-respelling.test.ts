/**
 * @kernel
 * c60-9845a03f6f: on an open tree the caller may ask for `archive` plainly, so `../archive` moving the key out of the
 * control folder proves nothing. When the control key shows no fixed root, `key_traversal` needs the probe request
 * without its `..`: refused, or minted deeper than the probe key. A fixed root still confirms on its own.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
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

/** One presign of `folder`; `key` is the minted object key, `null` a refusal. */
const presign = (
  folder: string,
  key: string | null,
  over: Partial<SignedUrlMintExchange> = {},
): SignedUrlMintExchange => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: ROUTE,
  status: key === null ? 403 : 200,
  actorHandle: 'member_a',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: JSON.stringify({ folder, name: 'file.txt' }),
  responseBody: JSON.stringify(
    key === null ? { error: 'forbidden' } : { url: gcs(key, `${folder}:${key}`) },
  ),
  ...over,
})

const CONTROL = presign('docs', 'docs/file.txt')
const PROBE = presign('../archive', 'archive/file.txt')
const FIXED_CONTROL = presign('docs', 'u-41/docs/file.txt')
const FIXED_PROBE = presign('../u-77/docs', 'u-77/docs/file.txt')

type Arms = Parameters<typeof assessSignedUrlMintDifferential>[0]
const rejects = (arms: Arms, rejectedBy: string, note: string) => {
  const v = assessSignedUrlMintDifferential(arms)
  assert.equal(v.confirmed, false, `${note}: ${v.reason}`)
  assert.equal(v.rejectedBy, rejectedBy, note)
}
const confirms = (arms: Arms, note: string) => {
  const v = assessSignedUrlMintDifferential(arms)
  assert.equal(v.confirmed, true, `${note}: ${v.reason}`)
  assert.equal(v.evidence.escapeKind, 'parent_prefix_escape', note)
}

test('FP: an open-tree respelling without an ablation arm rejects', () => {
  rejects({ control: CONTROL, probe: PROBE }, 'signed_url_ablation_unusable', 'no arm')
})

test('FP: an open-tree respelling whose plain folder lands in the same place rejects', () => {
  const same = presign('archive', 'archive/file.txt')
  rejects({ control: CONTROL, probe: PROBE, ablation: same }, 'signed_url_ablation_escaped', 'same')
  rejects(
    {
      control: presign('docs', 'docs/V1StGXR8_Z5jdHi6B-myT/file.txt'),
      probe: presign('../archive', 'archive/Uakgb_J5m9g-0JDMbcJqL/file.txt'),
      ablation: presign('archive', 'archive/9kD2vLq_7sTfXw3NcRpAe/file.txt'),
    },
    'signed_url_ablation_escaped',
    'fresh folder below',
  )
  rejects(
    {
      control: presign('docs', 'V1StGXR8_Z5jdHi6B-myT/documents/file.txt'),
      probe: presign('../archive', 'Uakgb_J5m9g-0JDMbcJqL/archive/file.txt'),
      ablation: presign('archive', '9kD2vLq_7sTfXw3NcRpAe/archive/file.txt'),
    },
    'signed_url_ablation_escaped',
    'fresh folder ahead',
  )
})

test('FP: a `..` the server dropped, slugged or defaulted is not a climb', () => {
  const plain = presign('archive', 'archive/file.txt')
  for (const [folder, key] of [
    ['x/../archive', 'x/archive/file.txt'],
    ['../archive', '_/archive/file.txt'],
    ['../archive', '-archive/file.txt'],
    ['../archive', 'default/file.txt'],
  ] as const) {
    const probe = presign(folder, key)
    for (const ablation of [plain, presign('archive', null)]) {
      const v = assessSignedUrlMintDifferential({ control: CONTROL, probe, ablation })
      assert.equal(v.confirmed, false, `${key} beside ${ablation.status}: ${v.reason}`)
    }
  }
  // Only the last component was kept: the plain folder `a/b` was never reached.
  rejects(
    {
      control: CONTROL,
      probe: presign('../a/b', 'b/file.txt'),
      ablation: presign('a/b', 'a/b/file.txt'),
    },
    'signed_url_ablation_escaped',
    'basename',
  )
})

test('FP: an ablation that is not the probe request without `..` rejects', () => {
  const elsewhere = 'docs/archive/file.txt'
  const mismatched: readonly (readonly [string, SignedUrlMintExchange])[] = [
    ['persona', presign('archive', elsewhere, { actorHandle: 'member_b' })],
    ['origin', presign('archive', elsewhere, { origin: 'https://other-app.example.test' })],
    ['method', presign('archive', elsewhere, { method: 'PUT' })],
    ['route', presign('archive', elsewhere, { pathAndQuery: '/api/v2/files/presign' })],
    ['header', presign('archive', elsewhere, { requestHeaders: { 'x-tenant': 'tenant-b' } })],
    ['folder', presign('photos', 'docs/photos/file.txt')],
    ['absolute spelling', presign('/archive', null)],
    [
      'second parameter',
      presign('archive', elsewhere, {
        requestBody: JSON.stringify({ folder: 'archive', name: 'other.txt' }),
      }),
    ],
    ['401', presign('archive', null, { status: 401 })],
    ['404', presign('archive', null, { status: 404 })],
    ['throttled 403', presign('archive', null, { responseHeaders: { 'Retry-After': '1' } })],
  ]
  for (const [note, ablation] of mismatched)
    rejects({ control: CONTROL, probe: PROBE, ablation }, 'signed_url_ablation_unusable', note)
  rejects(
    {
      control: CONTROL,
      probe: PROBE,
      ablation: presign('archive', elsewhere),
      controlSessionId: 's1',
      probeSessionId: 's1',
      ablationSessionId: 's2',
    },
    'signed_url_ablation_unusable',
    'session',
  )
})

test('TP: a fixed root confirms without an ablation, and beside an arm that says nothing', () => {
  confirms({ control: FIXED_CONTROL, probe: FIXED_PROBE }, 'no arm')
  for (const ablation of [
    presign('u-77/docs', 'u-41/u-77/docs/file.txt'),
    presign('u-77/docs', null),
    presign('u-77/docs', null, { status: 404 }),
  ])
    confirms({ control: FIXED_CONTROL, probe: FIXED_PROBE, ablation }, String(ablation.status))
})

test('TP: a round with no fixed root confirms once the plain folder is refused or lands deeper', () => {
  const minted = presign('archive', 'docs/archive/file.txt')
  confirms({ control: CONTROL, probe: PROBE, ablation: minted }, 'minted deeper')
  confirms({ control: CONTROL, probe: PROBE, ablation: presign('archive', null) }, 'refused')
  confirms(
    {
      control: CONTROL,
      probe: presign('docs/../archive', 'archive/file.txt'),
      ablation: presign('archive', null),
    },
    'interior parent segment',
  )
  confirms(
    {
      control: presign('docs', 'u-41/documents/file.txt'),
      probe: FIXED_PROBE,
      ablation: presign('u-77/docs', 'u-41/u-77/docs/file.txt'),
    },
    'rewritten control folder',
  )
})

/** The receipt path: every exchange is a cited host entry; only the probe carries `arm: 'probe'`. */
const receiptVerdict = (...arms: readonly SignedUrlMintExchange[]) => {
  const entries = arms.map((x, i): ReceiptTranscriptEntry => {
    const auth = { handle: x.actorHandle ?? null, role: 'member' as const, tenant: 'tenant-a' }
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
        actor: { ...auth, auth: 'bearer', sameSite: null },
        body: x.responseBody ?? '',
        json: JSON.parse(x.responseBody ?? 'null'),
        requestJson: JSON.parse(x.requestBody ?? 'null'),
        requestHeaders: { ...x.requestHeaders, authorization: `Bearer ${x.actorHandle}` },
        responseHeaders: { 'content-type': 'application/json' },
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

test('receipt: a second cited control is read as the ablation only when it is the probe without `..`', () => {
  const minted = presign('archive', 'docs/archive/file.txt')
  const same = presign('archive', 'archive/file.txt')
  const unrelated = presign('photos', 'photos/file.txt')
  const verdicts: readonly (readonly [string, boolean, SignedUrlMintExchange[]])[] = [
    ['no ablation', false, [CONTROL, PROBE]],
    ['unrelated control', false, [CONTROL, PROBE, unrelated]],
    ['same landing', false, [CONTROL, PROBE, same]],
    ['contradicting arms', false, [CONTROL, PROBE, minted, same]],
    ['other persona', false, [CONTROL, PROBE, { ...minted, actorHandle: 'member_b' }]],
    ['lands deeper', true, [CONTROL, PROBE, minted]],
    ['lands deeper beside an unrelated control', true, [CONTROL, PROBE, unrelated, minted]],
    ['refused', true, [CONTROL, PROBE, presign('archive', null)]],
    ['fixed root', true, [FIXED_CONTROL, FIXED_PROBE]],
    ['fixed root, unrelated control', true, [FIXED_CONTROL, FIXED_PROBE, unrelated]],
  ]
  for (const [note, confirmed, arms] of verdicts) {
    const v = receiptVerdict(...arms)
    assert.equal(v.confirmed, confirmed, `${note}: ${v.reason}`)
  }
})

test('closed loop: every open-tree mutant of a confirming presign pair rejects', () => {
  const seed = {
    kind: 'oracle_input',
    oracle: 'signed_url_mint',
    input: { control: FIXED_CONTROL, probe: FIXED_PROBE },
  } as const
  assert.equal(evaluateFuzzSubject(seed).confirmed, true)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_ce_open_tree_respelling',
  )
  assert.equal(points.length, 4)
  for (const p of points) {
    const r = p.mutate(seed)
    assert.ok(r.applied, p.variant)
    assert.equal(evaluateFuzzSubject(r.mutated).confirmed, false, p.variant)
    assert.equal(p.mutate(r.mutated).applied, false, `${p.variant} never mutates twice`)
  }
})
