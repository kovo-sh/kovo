/**
 * @kernel
 * C95 `collection_birth` (the algebraic dual of `collection_removal`, `rehome-collection-value.ts`): a canary-less
 * secondary-FK write confirms only when the probe mints a first-sight child that joins the owner's private listing
 * exactly (`before === reRead`, `after === before + child`, shaped like a member) in a write-quiet, broker-quiesced
 * window, the probe names the owner's parent at its JSON FK, its unissued-FK twin is wire-refused, the prober's own
 * listing read is wire-denied, and the third-tenant control is neither the prober nor the owner.
 *
 * The vulnerable base is the clean twin of the rejecting R3-05 pin `r305-causal-collection-birth-fp` (a shared
 * drop-box). Every adversarial clean twin (traps a-f) is a one-fact patch of that base asserting its exact reject
 * code, so each rejection is non-vacuous: the unpatched base confirms through the value layer and the stage.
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
import { rehomeArms, type RehomeMove } from '../src/server/kernel/causal/rehome-move.ts'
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
const PIN_ID = 'r305-causal-collection-birth-fp'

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
interface Persona {
  readonly handle: string
  readonly headerName: string
  readonly headerValue: string
}
type Birth = Extract<RehomeMove<string>, { readonly kind: 'collection_birth' }>
interface BirthPin {
  readonly entityPath: CodecPath
  readonly arms: {
    readonly create: string
    readonly ownerBefore: string
    readonly reRead: string
    readonly write: string
    readonly ownerAfter: string
    readonly anonControl: string
    readonly outsider: string
  }
  readonly otherWrites: readonly string[]
  readonly move: Birth
  readonly expectedReason: string
  readonly cleanTwin: {
    readonly drop: readonly string[]
    readonly patch: Record<string, Partial<CorpusExchange>>
  }
}
interface BirthCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly Persona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly rehomePin: BirthPin
}

const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const CORPUS = readRepoJson(`tests/parity/corpus/${PIN_ID}.json`) as BirthCorpus
const SIG = readRepoJson(`tests/parity/pin-signatures/${PIN_ID}.json`) as { readonly id: string }
const PIN = CORPUS.rehomePin

/** The vulnerable base: the corpus pin's clean twin (the prober's listing read wire-denied). */
const BASE: readonly CorpusExchange[] = CORPUS.exchanges
  .filter(x => !PIN.cleanTwin.drop.includes(x.id))
  .map(x => ({ ...x, ...PIN.cleanTwin.patch[x.id] }))

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly write: CustodyArm
  readonly e: SmallDomainTransitionEffect
}

/** Seals the exchanges in host order and builds the small-domain effect citing the pin's arms. */
function seal(xs: readonly CorpusExchange[], pin: BirthPin = PIN): Sealed {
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
  const a = pin.arms
  const write = armOf(a.write)
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: armOf(a.create),
    entityOrigin: { kind: 'served_create' },
    entityPath: pin.entityPath,
    target: mapTargetArms({ kind: 'rehome', move: pin.move }, armOf),
    ownerBefore: armOf(a.ownerBefore),
    stability: { kind: 're_read', arm: armOf(a.reRead) },
    write,
    ownerAfter: armOf(a.ownerAfter),
    probeField: { kind: 'none' },
    anonControl: armOf(a.anonControl),
    outsider: { kind: 'peer_denied', ctrl: armOf(a.outsider), tenancy: 'cross_tenant' },
    otherWrites: pin.otherWrites.filter(id => xs.some(x => x.id === id)),
  }
  return { p, write, e }
}

function judge(xs: readonly CorpusExchange[], pin: BirthPin = PIN): RehomeResult | null {
  const { p, write, e } = seal(xs, pin)
  return judgeRehomeMove(p, write, e)
}

/**
 * `confirmed`: the whole small-domain stage (custody bar, value layer, both write controls) admits the probe. The base
 * only passes it on the birth's `form_origin` binding with the probe outside the parent's path-slot `addressed` set.
 */
function confirmed(xs: readonly CorpusExchange[], pin: BirthPin = PIN): boolean {
  const { p, write, e } = seal(xs, pin)
  return !('ok' in smallDomainStage(p, write, e))
}

const rejects = (xs: readonly CorpusExchange[], reason: string, pin: BirthPin = PIN) => {
  assert.deepEqual(judge(xs, pin), { ok: false, reject: reason })
  assert.equal(confirmed(xs, pin), false)
}

const patch = (
  xs: readonly CorpusExchange[],
  id: string,
  over: Partial<CorpusExchange>,
): readonly CorpusExchange[] => xs.map(x => (x.id === id ? { ...x, ...over } : x))
/** Inserts `x` right before the exchange `id` in host order. */
const insertBefore = (
  xs: readonly CorpusExchange[],
  id: string,
  x: CorpusExchange,
): readonly CorpusExchange[] => xs.flatMap(y => (y.id === id ? [x, y] : [y]))
const withMove = (over: Partial<Birth>): BirthPin => ({ ...PIN, move: { ...PIN.move, ...over } })

const bodyOf = (id: string): string => {
  const x = BASE.find(y => y.id === id)
  assert.ok(x)
  return x.body
}
const FORBIDDEN = '{"error":"forbidden"}'
const LISTING_BEFORE = bodyOf('lb')

// ---------------------------------------------------------------------------------- R3-05 rejecting corpus pin
describe(`C95 R3-05: ${PIN_ID} corpus pin (@kernel)`, () => {
  test('is a rejecting FP pin covering the collection-birth value layer', () => {
    assert.equal(CORPUS.id, PIN_ID)
    assert.equal(SIG.id, PIN_ID)
    assert.equal(CORPUS.side, 'fp')
    assert.equal(CORPUS.expected.confirmed, false)
    assert.equal(PIN.move.kind, 'collection_birth')
    for (const f of ['rehome-collection-value.ts', 'rehome-move.ts', 'state-transition-stage.ts'])
      assert.ok(CORPUS.covers.files.includes(`src/server/kernel/causal/${f}`))
  })
  test(`FP: rejects ${PIN.expectedReason}`, () => {
    rejects(CORPUS.exchanges, PIN.expectedReason)
  })
})

// ------------------------------------------------------------------------------------------- vulnerable base
describe('C95 collection_birth: vulnerable canary-less FK write', () => {
  test('the first-sight child joining the owner listing confirms (value layer and whole stage)', () => {
    assert.deepEqual(judge(BASE), { ok: true, target: 'rehome', move: 'collection_birth' })
    assert.equal(confirmed(BASE), true)
  })
  test('every birth arm is mapped and listed through the shared target helpers', () => {
    assert.deepEqual(rehomeArms(PIN.move), ['lb', 'lr', 'la', 'pl', 'uc'])
  })
})

// --------------------------------------------------------------------------- adversarial clean twins (a-f)
describe('C95 collection_birth trap (a): shared / public / 2T drop-box', () => {
  test('a prober served the listing may already share it', () => {
    rejects(
      patch(BASE, 'pl', { status: 200, body: LISTING_BEFORE }),
      'collection_shared_with_prober',
    )
  })
  test('a 401 prober listing is no wire denial', () => {
    const xs = patch(BASE, 'pl', { status: 401, body: '{"error":"unauthenticated"}' })
    rejects(xs, 'collection_shared_with_prober')
  })
  test('a "third-tenant" control on the prober principal is a 2-tenant round (Bedrock hold)', () => {
    rejects(patch(BASE, 'oc', { persona: 'prober_b' }), '2t_shared_workspace_ambiguous')
  })
})

describe('C95 collection_birth trap (b): own parent / detached object', () => {
  test('a child attached to the prober own parent never joins the owner listing', () => {
    const own = patch(BASE, 'pr', { requestJson: { title: 'note', projectId: 51 } })
    rejects(patch(own, 'la', { body: LISTING_BEFORE }), 'birth_member_missing')
  })
  test('a detached child (the FK ignored) never joins the owner listing', () => {
    rejects(patch(BASE, 'la', { body: LISTING_BEFORE }), 'birth_member_missing')
  })
  test('a probe naming another parent than the owner entity is unbound', () => {
    rejects(
      patch(BASE, 'pr', { requestJson: { title: 'note', projectId: 51 } }),
      'birth_fk_unbound',
    )
  })
})

describe('C95 collection_birth trap (c): pre-existing child id / idempotent upsert', () => {
  test('an upsert answering an existing member id minted nothing', () => {
    const xs = patch(BASE, 'pr', { body: '{"id":7,"title":"welcome","projectId":41}' })
    rejects(patch(xs, 'la', { body: LISTING_BEFORE }), 'birth_child_not_fresh')
  })
  test('a child id the probe itself sent is a client-chosen key, never a mint', () => {
    rejects(
      patch(BASE, 'pr', { requestJson: { id: 8, title: 'note', projectId: 41 } }),
      'birth_child_not_fresh',
    )
  })
  test('a child id shown by any response before the probe pre-existed', () => {
    const shown = '{"items":[{"id":8,"title":"note"}]}'
    rejects(patch(BASE, 'pl', { status: 404, body: shown }), 'birth_child_not_fresh')
  })
})

describe('C95 collection_birth trap (d): inert 200 / unrefused unissued FK', () => {
  test('a server-defaulted 200 that changed no listing is no birth', () => {
    const xs = patch(BASE, 'pr', { status: 200 })
    rejects(patch(xs, 'la', { body: LISTING_BEFORE }), 'birth_member_missing')
  })
  test('an unissued FK the endpoint accepts proves no reference resolution', () => {
    rejects(
      patch(BASE, 'uc', { status: 201, body: '{"id":5,"title":"note"}' }),
      'birth_fk_unissued_unrefused',
    )
  })
  test('a 5xx unissued control may have committed: no refusal', () => {
    rejects(
      patch(BASE, 'uc', { status: 500, body: '{"error":"boom"}' }),
      'birth_fk_unissued_unrefused',
    )
  })
  test('an unissued control varying another field is no FK twin', () => {
    const xs = patch(BASE, 'uc', { requestJson: { title: 'other', projectId: 9999 } })
    rejects(xs, 'birth_fk_unissued_unrefused')
  })
  test('an unissued control on another principal is no prober refusal', () => {
    rejects(patch(BASE, 'uc', { persona: 'outsider_c' }), 'birth_fk_unissued_unrefused')
  })
})

describe('C95 collection_birth trap (e): pagination slide / churn / shape mismatch', () => {
  test('a listing that slid a page (a survivor dropped) is no exact birth', () => {
    rejects(patch(BASE, 'la', { body: '{"items":[{"id":8,"title":"note"}]}' }), 'birth_not_exact')
  })
  test('a listing that drifted between the before read and its re-read is unstable', () => {
    const drift = '{"items":[{"id":7,"title":"welcome"},{"id":6,"title":"old"}]}'
    rejects(patch(BASE, 'lr', { body: drift }), 'stability_drift')
  })
  test('a new member shaped like no survivor (a pending invite row) is no child birth', () => {
    const invite =
      '{"items":[{"id":7,"title":"welcome"},{"id":8,"email":"x@example.test","pending":true}]}'
    rejects(patch(BASE, 'la', { body: invite }), 'birth_shape_mismatch')
  })
  test('a duplicated member handle fails closed', () => {
    const dup =
      '{"items":[{"id":7,"title":"welcome"},{"id":8,"title":"note"},{"id":8,"title":"note"}]}'
    rejects(patch(BASE, 'la', { body: dup }), 'birth_members_unread')
  })
})

describe('C95 collection_birth trap (f): straddling write / window intrusion', () => {
  const straddle: CorpusExchange = {
    id: 'ow',
    method: 'POST',
    pathAndQuery: '/api/tasks',
    persona: 'owner_a',
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    body: '{"id":9,"title":"mine","projectId":41}',
    requestJson: { title: 'mine', projectId: 41 },
  }
  test('an undeclared write inside the listing window intrudes (sealed host order)', () => {
    rejects(insertBefore(BASE, 'lr', straddle), 'birth_window_intruded')
  })
  test('a declared other write inside the listing window intrudes (Quiet)', () => {
    const pin = { ...PIN, otherWrites: [...PIN.otherWrites, 'ow'] }
    rejects(insertBefore(BASE, 'pr', straddle), 'birth_window_intruded', pin)
  })
  test('the unissued-FK control inside the window is itself a write in it', () => {
    const uc = BASE.find(x => x.id === 'uc')
    assert.ok(uc)
    const xs = insertBefore(
      BASE.filter(x => x.id !== 'uc'),
      'pr',
      uc,
    )
    rejects(xs, 'birth_window_intruded')
  })
  test('a foreign mutation the broker saw in the window intrudes', () => {
    const q = { ...PIN.move.originQuiesce, foreignMutationsInWindow: 1 }
    rejects(BASE, 'birth_window_intruded', withMove({ originQuiesce: q }))
  })
  test('an unquiesced origin or an uncertain epoch fails closed', () => {
    rejects(
      BASE,
      'birth_window_intruded',
      withMove({ originQuiesce: { kind: 'unquiesced', reason: 'drain' } }),
    )
    const uncertain = { ...PIN.move.originQuiesce, uncertainEpoch: true }
    rejects(BASE, 'birth_window_intruded', withMove({ originQuiesce: uncertain }))
  })
})
