/**
 * @kernel
 * C95 `collection_birth` listing binding (R3-05 P0 fix-forward): the 2T-1 shared-collection refutation must bind to
 * the collection the probe writes into. Every cited listing arm (the owner's before / re-read / after reads and the
 * prober's denied read) addresses the probe's FK parent at its item path slot; an unrelated owner-private aggregate
 * that denies the prober and also gains the minted child never stands in for the parent's own listing (which the
 * rejecting pin serves to the prober: a shared drop-box).
 *
 * The rejecting pin's clean twin re-points the listing arms at the parent's listing and confirms through the value
 * layer and the whole stage, so each rejection here is non-vacuous.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms } from '../src/server/kernel/causal/linked-existence.ts'
import {
  judgeRehomeMove,
  type RehomeResult,
} from '../src/server/kernel/causal/rehome-collection-value.ts'
import type { RehomeMove } from '../src/server/kernel/causal/rehome-move.ts'
import { smallDomainStage } from '../src/server/kernel/causal/state-transition-stage.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const PIN_ID = 'r305-causal-collection-birth-aggregate-listing-2075f7127e0b-fp'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
type Birth = Extract<RehomeMove<string>, { readonly kind: 'collection_birth' }>
interface BirthCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly rehomePin: {
    readonly entityPath: CodecPath
    readonly arms: Record<
      'create' | 'ownerBefore' | 'reRead' | 'write' | 'ownerAfter' | 'anonControl' | 'outsider',
      string
    >
    readonly otherWrites: readonly string[]
    readonly move: Birth
    readonly expectedReason: string
    readonly cleanTwin: {
      readonly drop: readonly string[]
      readonly patch: Record<string, Partial<CorpusExchange>>
    }
  }
}

const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const CORPUS = readRepoJson(`tests/parity/corpus/${PIN_ID}.json`) as BirthCorpus
const SIG = readRepoJson(`tests/parity/pin-signatures/${PIN_ID}.json`) as { readonly id: string }
const PIN = CORPUS.rehomePin

/** The vulnerable base: the pin's clean twin (listing arms on the parent's own listing, the prober denied). */
const BASE: readonly CorpusExchange[] = CORPUS.exchanges
  .filter(x => !PIN.cleanTwin.drop.includes(x.id))
  .map(x => ({ ...x, ...PIN.cleanTwin.patch[x.id] }))

function seal(xs: readonly CorpusExchange[]): {
  readonly p: FactEvidenceProjection
  readonly write: CustodyArm
  readonly e: SmallDomainTransitionEffect
} {
  const headerOf = new Map(CORPUS.personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const raws: RawFactExchangeInput[] = xs.map((x, i) => ({
    origin: ORIGIN,
    exchangeId: x.id,
    seq: i + 1,
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(x.requestJson === undefined ? {} : JSON_HDR),
      ...(headerOf.get(x.persona ?? '') ?? {}),
    },
    ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
    status: x.status,
    responseHeaders: x.responseHeaders,
    responseBody: x.body,
  }))
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const f = facts.find(x => x.exchangeId === id)
    assert.ok(f, `exchange ${id}`)
    const a = p.arm(f)
    assert.ok(a)
    return a
  }
  const a = PIN.arms
  const write = armOf(a.write)
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: armOf(a.create),
    entityOrigin: { kind: 'served_create' },
    entityPath: PIN.entityPath,
    target: mapTargetArms({ kind: 'rehome', move: PIN.move }, armOf),
    ownerBefore: armOf(a.ownerBefore),
    stability: { kind: 're_read', arm: armOf(a.reRead) },
    write,
    ownerAfter: armOf(a.ownerAfter),
    probeField: { kind: 'none' },
    anonControl: armOf(a.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(a.outsider), tenancy: 'cross_tenant' },
    otherWrites: PIN.otherWrites.filter(id => xs.some(x => x.id === id)),
  }
  return { p, write, e }
}

const judge = (xs: readonly CorpusExchange[]): RehomeResult | null => {
  const { p, write, e } = seal(xs)
  return judgeRehomeMove(p, write, e)
}
const confirmed = (xs: readonly CorpusExchange[]): boolean => {
  const { p, write, e } = seal(xs)
  return !('ok' in smallDomainStage(p, write, e))
}
const rejects = (xs: readonly CorpusExchange[], reason: string): void => {
  assert.deepEqual(judge(xs), { ok: false, reject: reason })
  assert.equal(confirmed(xs), false)
}
/** Re-points every cited listing arm at `path` (the prober's arm stays wire-denied). */
const listingsAt = (path: string): readonly CorpusExchange[] =>
  BASE.map(x => (['lb', 'lr', 'la', 'pl'].includes(x.id) ? { ...x, pathAndQuery: path } : x))

describe(`C95 R3-05: ${PIN_ID} corpus pin (@kernel)`, () => {
  test('is a rejecting FP pin covering the collection-birth value layer', () => {
    assert.equal(CORPUS.id, PIN_ID)
    assert.equal(SIG.id, PIN_ID)
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    assert.ok(CORPUS.covers.files.includes('src/server/kernel/causal/rehome-collection-value.ts'))
  })
  test(`FP: an owner-private aggregate listing never refutes a served parent listing (${PIN.expectedReason})`, () => {
    assert.equal(PIN.expectedReason, 'birth_listing_parent_unbound')
    rejects(CORPUS.exchanges, PIN.expectedReason)
  })
  test('clean twin: the listing arms on the parent listing with the prober denied confirm', () => {
    assert.deepEqual(judge(BASE), { ok: true, target: 'rehome', move: 'collection_birth' })
    assert.equal(confirmed(BASE), true)
  })
})

describe('C95 collection_birth: every listing arm addresses the probe FK parent', () => {
  test("another of the owner's parents' listing (handle 51) is unbound", () => {
    rejects(listingsAt('/api/projects/51/tasks'), 'birth_listing_parent_unbound')
  })
  test('a parent handle carried only in the query is no item-path address', () => {
    rejects(listingsAt('/api/tasks?projectId=41'), 'birth_listing_parent_unbound')
  })
})
