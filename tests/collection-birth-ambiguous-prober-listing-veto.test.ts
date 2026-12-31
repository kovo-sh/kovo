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
