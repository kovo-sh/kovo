/**
 * @kernel
 * C95 `collection_birth` shared-collection veto polarity: a served prober listing on the parent's own path refutes the
 * birth even when its address planes are ambiguous (`bindsServerMintedHandleAtSlot` refuses to credit them). The base
 * is the rejecting pin `r305-causal-collection-birth-owner-view-listing-fp`; only the served read `ps` is respelled.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { bindCreatedEntity, type CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  bindsServerMintedHandleAtSlot,
  type SlotBinding,
} from '../src/server/kernel/causal/entity-slot-codec.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import { judgeRehomeMove } from '../src/server/kernel/causal/rehome-collection-value.ts'
import type { RehomeMove } from '../src/server/kernel/causal/rehome-move.ts'
import { codecDocumentOf } from '../src/server/kernel/causal/sealed-owner-read.ts'
import { smallDomainStage } from '../src/server/kernel/causal/state-transition-stage.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

interface Exchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface Corpus {
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly Exchange[]
  readonly rehomePin: {
    readonly entityPath: CodecPath
    readonly arms: Record<
      'create' | 'ownerBefore' | 'reRead' | 'write' | 'ownerAfter' | 'anonControl' | 'outsider',
      string
    >
    readonly move: Extract<RehomeMove<string>, { readonly kind: 'collection_birth' }>
  }
}

const ORIGIN = 'https://app.example.test'
const CORPUS = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/r305-causal-collection-birth-owner-view-listing-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as Corpus
const SHARED = { ok: false, reject: 'collection_shared_with_prober' }
const BORN = { ok: true, target: 'rehome', move: 'collection_birth' }

interface Judged {
  readonly value: ReturnType<typeof judgeRehomeMove>
  readonly confirmed: boolean
  /** The credit slot binding of the prober's served read `ps` (`null`: dropped). */
  readonly slot: SlotBinding | null
}

function judge(xs: readonly Exchange[]): Judged {
  const auth = new Map(CORPUS.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const facts = buildEvidenceFactGraph({
    exchanges: xs.map((x, i) => ({
      origin: ORIGIN,
      exchangeId: x.id,
      seq: i + 1,
      method: x.method,
      pathAndQuery: x.pathAndQuery,
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        ...(x.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
        ...(auth.get(x.persona ?? '') ?? {}),
      },
      ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
      status: x.status,
      responseHeaders: x.responseHeaders,
      responseBody: x.body,
    })),
  }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const f = facts.find(x => x.exchangeId === id)
    assert.ok(f, `exchange ${id}`)
    const arm = p.arm(f)
    assert.ok(arm)
    return arm
  }
  const { arms, entityPath, move } = CORPUS.rehomePin
  const [create, write] = [armOf(arms.create), armOf(arms.write)]
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create,
    entityOrigin: { kind: 'served_create' },
    entityPath,
    target: mapTargetArms({ kind: 'rehome', move }, armOf),
    ownerBefore: armOf(arms.ownerBefore),
    stability: { kind: 're_read', arm: armOf(arms.reRead) },
    write,
    ownerAfter: armOf(arms.ownerAfter),
    probeField: { kind: 'none' },
    anonControl: armOf(arms.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(arms.outsider), tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  const parent = bindCreatedEntity(codecDocumentOf(p, create), entityPath)
  assert.ok(parent.ok)
  return {
    value: judgeRehomeMove(p, write, e),
    confirmed: !('ok' in smallDomainStage(p, write, e)),
    slot: xs.some(x => x.id === 'ps')
      ? bindsServerMintedHandleAtSlot(p, create, armOf('ps'), parent.binding.handle)
      : null,
  }
}

/** The prober's served read `ps` respelled, sent inside the owner's listing window or right before it opens. */
function servedRead(over: Partial<Exchange>, at: 'in_window' | 'before_window'): Exchange[] {
  const ps = CORPUS.exchanges.find(x => x.id === 'ps')
  assert.ok(ps)
  const read = { ...ps, ...over }
  if (at === 'in_window') return CORPUS.exchanges.map(x => (x.id === 'ps' ? read : x))
  const opens = CORPUS.rehomePin.move.listingBefore
  return CORPUS.exchanges
    .filter(x => x.id !== 'ps')
    .flatMap(x => (x.id === opens ? [read, x] : [x]))
}

const REPEATED_KEY = '/api/projects/41/tasks?status=open&status=done'
const AMBIGUOUS = [
  ['a repeated query key', REPEATED_KEY],
  ['the parent handle repeated in the query', '/api/projects/41/tasks?projectId=41'],
] as const

describe('collection_birth: a served prober listing with ambiguous address planes', () => {
  for (const at of ['in_window', 'before_window'] as const)
    test(`control: the plain served parent listing (${at}) vetoes the birth`, () => {
      const r = judge(servedRead({}, at))
      assert.equal(r.slot?.ok, true)
      assert.deepEqual(r.value, SHARED)
      assert.equal(r.confirmed, false)
    })
  test('vulnerable twin: with no served prober listing the birth confirms', () => {
    const r = judge(CORPUS.exchanges.filter(x => x.id !== 'ps'))
    assert.deepEqual(r.value, BORN)
    assert.equal(r.confirmed, true)
  })
  for (const [name, pathAndQuery] of AMBIGUOUS) {
    test(`FP: ${name} still vetoes the birth`, () => {
      const r = judge(servedRead({ pathAndQuery }, 'before_window'))
      assert.deepEqual(r.slot, { ok: false, reason: 'slot_ambiguous_or_duplicate_key' })
      assert.deepEqual(
        { value: r.value, confirmed: r.confirmed },
        { value: SHARED, confirmed: false },
      )
    })
    test(`vulnerable twin: ${name} on a read showing no member still confirms`, () => {
      const r = judge(servedRead({ pathAndQuery, body: '{"items":[]}' }, 'before_window'))
      assert.deepEqual(r.value, BORN)
      assert.equal(r.confirmed, true)
    })
  }
  test('vulnerable twin: a repeated key on a read that never spells the parent handle still confirms', () => {
    const own = { pathAndQuery: '/api/labels?tag=a&tag=b', body: '{"labels":[{"id":7}]}' }
    const r = judge(servedRead(own, 'before_window'))
    assert.deepEqual(r.slot, { ok: false, reason: 'slot_ambiguous_or_duplicate_key' })
    assert.deepEqual(r.value, BORN)
    assert.equal(r.confirmed, true)
  })
  for (const pathAndQuery of [
    '/api/projects/%34%31/tasks?status=open&status=done',
    '/api/projects/41/tasks?q=%zz',
    '/api/projects/41/tasks;view=all',
    '/api/projects;v=1/41/tasks',
    '/api//projects/./41/tasks',
    '/api/projects/9/../41/tasks',
    '/api/projects%2F41/tasks?status=open&status=done',
    '/api/projects/41/tasks%zz',
  ])
    test(`FP: an escaped or undecoded address (${pathAndQuery}) still vetoes the birth`, () => {
      const r = judge(servedRead({ pathAndQuery }, 'before_window'))
      assert.deepEqual(r.value, SHARED)
      assert.equal(r.confirmed, false)
    })
  // The undecoded operation may be a write, so inside the window the quiescence check already refuses it.
  test('a repeated query key inside the listing window never confirms', () => {
    assert.equal(judge(servedRead({ pathAndQuery: REPEATED_KEY }, 'in_window')).confirmed, false)
  })
})

/** The corpus pins of both sides, each variant on the production facade. */
interface SealerCorpus {
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
  }[]
}
describe('c60-e301af462a corpus pins replay through kernel.evaluateCausalProof', () => {
  const kernel = createKernel()
  for (const side of ['fp', 'tp'] as const) {
    const url = new URL(
      `./parity/corpus/r305-c60-e301af462a-birth-ambiguous-listing-${side}.json`,
      import.meta.url,
    )
    const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as SealerCorpus
    for (const pin of causalSealerPins)
      test(`${pin.side === 'fp' ? 'FP' : 'TP'}: ${side} case ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(pin.request)
        const code = r.ok ? 'confirmed' : 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
        assert.equal(code, pin.side === 'fp' ? 'collection_shared_with_prober' : 'confirmed')
      })
  }
})

/** One prober request before the probe, on the empty project (`parent`) of the corpus TP twin. */
interface ProberRequest {
  readonly method?: string
  readonly pathAndQuery: string
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody: string
}
const REPEATED = '/api/labels?tag=a&tag=b'
const LABELS = { status: 200, responseBody: '{"labels":[],"more":false}' }
const EMPTY_LISTING = { status: 200, responseBody: '{"items":[],"more":false}' }

describe('a prober request vetoes a birth only when it was served under the parent path', () => {
  const kernel = createKernel()
  const url = new URL(
    './parity/corpus/r305-c60-e301af462a-birth-ambiguous-listing-tp.json',
    import.meta.url,
  )
  const pins = (JSON.parse(readFileSync(url, 'utf8')) as SealerCorpus).causalSealerPins
  const base = pins.find(x => x.id === 'c60-e301-unrelated-repeated-key-tp')
  assert.ok(base)

  /** The verdict with the twin's `proberServed` replaced by `extra` and the project id 41 respelled as `parent`; `members` pre-exist. */
  function verdict(parent: number, extra: ProberRequest, members: readonly object[] = []): string {
    assert.ok(base)
    const respelled = JSON.parse(
      JSON.stringify(base.request)
        // The child must not collide with the parent, nor either with the CSRF token's digit.
        .replaceAll('\\"id\\":8,', '\\"id\\":77,')
        .replaceAll('/projects/41', `/projects/${parent}`)
        .replaceAll('\\"id\\":41', `\\"id\\":${parent}`)
        .replaceAll('\\"projectId\\":41', `\\"projectId\\":${parent}`)
        .replaceAll('t-1', 't-a'),
    ) as CausalProofRequest
    const held = members.map(m => `${JSON.stringify(m)},`).join('')
    const ledger = respelled.ledger.map(x => {
      if (x.exchangeId === 'proberServed')
        return { ...x, ...extra, requestHeaders: { ...x.requestHeaders, ...extra.requestHeaders } }
      if (!x.exchangeId.startsWith('listing')) return x
      const responseBody = String(x.responseBody)
        .replace('"items":[', `"items":[${held}`)
        .replace(',]', ']')
      return { ...x, responseBody }
    })
    const r = kernel.evaluateCausalProof({ ...respelled, ledger })
    return r.ok ? 'confirmed' : 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
  }

  const off: readonly (readonly [string, number, ProberRequest])[] = [
    [
      'a refused form retry on the write path (malformed escape)',
      41,
      {
        method: 'POST',
        pathAndQuery: '/api/tasks',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: 'title=50%&projectId=41',
        status: 400,
        responseBody: '{"error":"invalid_encoding"}',
      },
    ],
    [
      'an Accept-Language weight',
      9,
      {
        pathAndQuery: REPEATED,
        requestHeaders: { 'accept-language': 'en-US,en;q=0.9' },
        ...LABELS,
      },
    ],
    [
      'an Accept weight',
      8,
      {
        pathAndQuery: REPEATED,
        requestHeaders: { accept: 'text/html,application/xml;q=0.9,*/*;q=0.8' },
        ...LABELS,
      },
    ],
    [
      'a timestamp in the query',
      41,
      { pathAndQuery: `${REPEATED}&since=2026-05-12T10:41:00Z`, ...LABELS },
    ],
    ['a page number', 1, { pathAndQuery: `${REPEATED}&page=1`, ...LABELS }],
    [
      'a text/plain body',
      41,
      {
        method: 'POST',
        pathAndQuery: '/api/notes',
        requestHeaders: { 'content-type': 'text/plain; charset=utf-8' },
        requestBody: 'Saved at 2026-05-12T10:41:00Z',
        status: 204,
        responseHeaders: {},
        responseBody: '',
      },
    ],
    [
      'the id under another collection',
      41,
      { pathAndQuery: '/api/labels/41/tasks?tag=a&tag=b', ...LABELS },
    ],
    [
      'the id as a deeper segment of another project',
      41,
      { pathAndQuery: '/api/projects/7/tasks/41?tag=a&tag=b', ...LABELS },
    ],
    [
      'a dot segment leaving the project',
      41,
      { pathAndQuery: '/api/projects/41/../7/tasks', ...LABELS },
    ],
    [
      'an unrelated escaped path',
      41,
      { pathAndQuery: '/api/labels/a%20b;v=41?tag=a&tag=b', ...LABELS },
    ],
  ]
  for (const [name, parent, extra] of off)
    test(`TP: ${name} on another path confirms`, () => {
      assert.equal(verdict(parent, extra), 'confirmed')
    })

  for (const pathAndQuery of ['/api/projects/41/tasks', REPEATED_KEY]) {
    for (const status of [302, 400, 401, 403, 404, 405, 422, 429, 500, 503])
      test(`TP: a ${status} on ${pathAndQuery} shows the prober no listing and confirms`, () => {
        const responseHeaders: Record<string, string> =
          status === 302 ? { location: '/login' } : { 'content-type': 'application/json' }
        const responseBody = status === 302 ? '' : '{"error":"refused"}'
        assert.equal(
          verdict(41, { pathAndQuery, status, responseHeaders, responseBody }),
          'confirmed',
        )
      })
    test(`FP: a served empty listing on ${pathAndQuery} vetoes`, () => {
      assert.equal(verdict(41, { pathAndQuery, ...EMPTY_LISTING }), SHARED.reject)
    })
    test(`FP: a 300 Multiple Choices representation list on ${pathAndQuery} vetoes`, () => {
      const extra = {
        pathAndQuery,
        status: 300,
        responseBody: '{"items":[],"choices":["/api/projects/41/tasks?format=json"]}',
      }
      assert.equal(verdict(41, extra), SHARED.reject)
    })
    // Its body is unread, so the earlier first-sight check of the child already refuses it.
    test(`FP: a 304 revalidation on ${pathAndQuery} never confirms`, () => {
      const extra = { pathAndQuery, status: 304, responseHeaders: {}, responseBody: '' }
      assert.equal(verdict(41, extra), 'birth_child_not_fresh')
    })
  }
  // The window opens after the prober's read, so only the shared-collection veto can refuse these two.
  for (const [status, responseBody, expected] of [
    [400, '{"error":"bad query, code 7"}', 'confirmed'],
    [200, '{"items":[{"id":7}],"more":false}', SHARED.reject],
  ] as const)
    test(`a ${status} spelling member 7 of a non-empty listing: ${expected}`, () => {
      const extra = { pathAndQuery: REPEATED_KEY, status, responseBody }
      assert.equal(verdict(41, extra, [{ id: 7, title: 't-7' }]), expected)
    })
  test('FP: a served listing whose request body is undecoded vetoes', () => {
    const extra = {
      method: 'POST',
      pathAndQuery: '/api/projects/41/tasks/search',
      requestHeaders: { 'content-type': 'text/plain' },
      requestBody: 'status:open',
      ...EMPTY_LISTING,
    }
    assert.equal(verdict(41, extra), SHARED.reject)
  })
})

describe('r305-c60-e301af462a-birth-create-route-300-veto-fp review pin replays through kernel.evaluateCausalProof', () => {
  const kernel = createKernel()
  const url = new URL(
    './parity/corpus/r305-c60-e301af462a-birth-create-route-300-veto-fp.json',
    import.meta.url,
  )
  const { causalSealerPins } = JSON.parse(readFileSync(url, 'utf8')) as SealerCorpus
  for (const pin of causalSealerPins)
    test(`${pin.side === 'fp' ? 'FP' : 'TP'}: ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      const code = r.ok ? 'confirmed' : 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      assert.equal(code, pin.side === 'fp' ? 'collection_shared_with_prober' : 'confirmed')
    })
})
