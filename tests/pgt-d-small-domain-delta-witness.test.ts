/**
 * @kernel
 * PGT-D: the small-domain typed state-transition witness (`evaluateSmallDomainTransition`, `transition-value.ts`) behind
 * the causal evaluator's `small_domain_transition` effect. A boolean / enum / small-integer / reference flip of an
 * entity another principal created confirms only under strict host order, owner reads of the probe's own REST resource
 * (the own-target delta leaf), a write-quiet window, whole lossless reads, an anonymous AND a third-tenant denial of
 * the probe's own request, and a probe intent at the field's own path bound to the observed after-value. Bodyless
 * probes (archive POST, DELETE) bind no own-target delta and fail closed. Every clean twin below rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateTypedStateDelta } from '../src/server/kernel/causal/delta-witness.ts'
import {
  evaluateSmallDomainTransition,
  type SmallDomainTarget,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { decodeHtmlFormDocument } from '../src/server/kernel/causal/html-form-document.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type DimensionBoundedEffect,
  type SmallDomainTransitionEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ITEM = '/api/items/it-1'
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const BASE = {
  id: 'it-1',
  title: 'quarterly',
  archived: false,
  status: 'open',
  role: 1,
  assignee: null,
}
type Item = Partial<typeof BASE> | Record<string, unknown>

const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: typeof body === 'string' ? body : JSON.stringify(body),
})
const create: Raw = {
  method: 'POST',
  pathAndQuery: '/api/items',
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: '{"title":"quarterly"}',
  ...res(201, BASE),
}
const read = (item: Item | null, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: ITEM,
  requestHeaders: plane('owner'),
  ...(item === null ? res(404, { error: 'not_found' }) : res(200, { ...BASE, ...item })),
  ...over,
})
interface Write {
  readonly method: string
  readonly path: string
  readonly body: string | null
  /** The served response of the actor's write. */
  readonly served: { readonly status: number; readonly body: unknown }
}
const writeBy = (w: Write, who: string | null, status: number): Raw => ({
  method: w.method,
  pathAndQuery: w.path,
  requestHeaders: {
    ...plane(who),
    ...(w.body === null ? {} : { 'content-type': 'application/json' }),
  },
  ...(w.body === null ? {} : { requestBody: w.body }),
  ...(status < 300 ? res(status, w.served.body) : res(status, { error: 'denied' })),
})
const patch = (body: Record<string, unknown>): Write => ({
  method: 'PATCH',
  path: ITEM,
  body: JSON.stringify(body),
  served: { status: 200, body: { ...BASE, ...body } },
})

interface Fixture {
  readonly write: Write
  readonly target: SmallDomainTarget
  readonly after: Item | null
  readonly probeField?: SmallDomainTransitionEffect['probeField']
  readonly before?: Item
  readonly anonStatus?: number
  readonly outsiderStatus?: number
  /** An owner re-read between ownerBefore and the probe. */
  readonly reRead?: Item
  /** Exchanges recorded between the probe and ownerAfter (declared as other writes). */
  readonly between?: readonly Raw[]
  readonly afterOver?: Partial<Raw>
  /** Host event-order stamps by exchange position (`[sent, done]`); every exchange is stamped `[2i, 2i + 1]` else. */
  readonly stamps?: Readonly<Record<number, readonly [number, number]>>
}

/** create, anon control, outsider control, ownerBefore, [re-read], probe, [between...], ownerAfter. */
function transition(f: Fixture) {
  const pre: Raw[] = [
    create,
    writeBy(f.write, null, f.anonStatus ?? 401),
    writeBy(f.write, 'outsider', f.outsiderStatus ?? 403),
    read(f.before ?? {}),
    ...(f.reRead === undefined ? [] : [read(f.reRead)]),
  ]
  const probeAt = pre.length
  const raws = [
    ...pre,
    writeBy(f.write, 'attacker', f.write.served.status),
    ...(f.between ?? []),
    read(f.after, f.afterOver),
  ]
  const exchanges = withPeerSelfSuccess(
    raws.map((r, i) => {
      const [sent, done] = f.stamps?.[i] ?? [2 * i, 2 * i + 1]
      return {
        origin: ORIGIN,
        ...r,
        exchangeId: `ex-${i + 1}`,
        seq: i + 1,
        sentOrder: sent,
        doneOrder: done,
      }
    }),
  )
  const all: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(all, sealLiveEvidenceView)
  assert.ok(p)
  // Gap 2A H1: the peer's appended self-success is ledger-only; positional arms cite the fixture's own rows.
  const facts = all.filter(x => !x.exchangeId.startsWith('zz-own-'))
  const arms: CustodyArm[] = facts.map(fact => {
    const a = p.arm(fact)
    assert.ok(a)
    return a
  })
  const n = arms.length
  const effect: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: arms[0]!,
    entityOrigin: { kind: 'served_create' },
    entityPath: ENTITY,
    target: f.target,
    ownerBefore: arms[3]!,
    stability:
      f.reRead === undefined ? { kind: 'single_read' } : { kind: 're_read', arm: arms[4]! },
    write: arms[probeAt]!,
    ownerAfter: arms[n - 1]!,
    probeField: f.probeField ?? { kind: 'none' },
    anonControl: arms[1]!,
    outsider: { kind: 'peer_denied', ctrl: arms[2]!, tenancy: 'cross_tenant' },
    otherWrites: facts.slice(probeAt + 1, n - 1).map(x => x.exchangeId),
  }
  const spec: CausalProofSpec<'cross_tenant', DimensionBoundedEffect> = {
    claim: { dimension: 'cross_tenant', probe: arms[probeAt]! },
    control: { kind: 'peer_denied', ctrl: arms[2]!, tenancy: 'cross_tenant' },
    entitlement: {
      kind: 'victim_tenancy',
      victim: arms[0]!,
      tenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
    },
    effect,
    premises: [],
  }
  return evaluateCausalProof(spec, p)
}

const field = (
  k: string,
  domain: Extract<SmallDomainTarget, { kind: 'field' }>['domain'],
): SmallDomainTarget => ({
  kind: 'field',
  fieldPath: key(k),
  domain,
})
const ARCHIVE: Fixture = {
  write: patch({ archived: true }),
  target: field('archived', { kind: 'boolean' }),
  probeField: { kind: 'request_path', path: key('archived') },
  after: { archived: true },
}

const ARCHIVE_POST: Write = {
  method: 'POST',
  path: `${ITEM}/archive`,
  body: null,
  served: { status: 200, body: { ok: true } },
}
const DELETE_200: Write = {
  method: 'DELETE',
  path: ITEM,
  body: null,
  served: { status: 200, body: { deleted: 'it-1' } },
}

function confirmedOk(r: CausalProofEvaluation): void {
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(r.ok)
  assert.equal(r.evidence.effect, 'small_domain_transition')
  assert.equal(r.evidence.entropyBits, 0)
}
/** The primitive reason or first unmet obligation code of a reject. */
function rejectedWhy(r: CausalProofEvaluation): string {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  return 'kind' in r.unsat && r.unsat.kind === 'primitive'
    ? r.unsat.reason
    : String((r.unsat as { code: string }).code)
}

describe('PGT-D small-domain transition: confirming TPs (all four invariants hold)', () => {
  test('cross-tenant boolean flip archived false -> true, bound to the probe body', () => {
    confirmedOk(transition(ARCHIVE))
  })
  test('enum flip status open -> closed', () => {
    confirmedOk(
      transition({
        write: patch({ status: 'closed' }),
        target: field('status', { kind: 'enum', members: ['open', 'closed', 'archived'] }),
        probeField: { kind: 'request_path', path: key('status') },
        after: { status: 'closed' },
      }),
    )
  })
  test('small integer flip role 1 -> 2', () => {
    confirmedOk(
      transition({
        write: patch({ role: 2 }),
        target: field('role', { kind: 'small_integer', min: 0, max: 3 }),
        probeField: { kind: 'request_path', path: key('role') },
        after: { role: 2 },
      }),
    )
  })
  test('nullable reference null -> handle, with a stable owner re-read', () => {
    confirmedOk(
      transition({
        write: patch({ assignee: 'u-9' }),
        target: field('assignee', { kind: 'reference' }),
        probeField: { kind: 'request_path', path: key('assignee') },
        after: { assignee: 'u-9' },
        reRead: {},
      }),
    )
  })
})

describe('PGT-D clean twins: every one rejects (0 FP)', () => {
  test('outsider control served (200): the write is not tenant-gated', () => {
    const r = transition({ ...ARCHIVE, outsiderStatus: 200 })
    assert.equal(r.ok, false)
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
  })
  test('anonymous control served (200): the write needs no credential', () => {
    const r = transition({ ...ARCHIVE, anonStatus: 200 })
    assert.equal(r.ok, false)
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
  })
  test('a concurrent write between ownerBefore and ownerAfter intrudes the quiet window', () => {
    const r = transition({
      ...ARCHIVE,
      between: [writeBy(patch({ archived: true }), 'owner', 200)],
    })
    assert.equal(rejectedWhy(r), 'effect_window_intruded')
  })
  test('ownerBefore straddles the probe (sent before, still in flight when the probe was sent)', () => {
    // ownerBefore is position 3, the probe position 4: ownerBefore [6, 10] overlaps the probe [8, 9].
    const r = transition({ ...ARCHIVE, stamps: { 3: [6, 10], 4: [8, 9] } })
    // Gap 2A H2: the boundary stage already refuses it (no owner read strictly between the controls and the probe).
    assert.equal(rejectedWhy(r), 'post_control_re_read_missing')
  })
  test('beforeValue === afterValue: no transition', () => {
    // The own-target delta leaf (exact states) already sees no change on the probe's resource.
    const r = transition({ ...ARCHIVE, after: { archived: false } })
    assert.equal(rejectedWhy(r), 'effect_no_delta')
  })
  test('truncated ownerAfter readback (declared length exceeds the wire bytes)', () => {
    const r = transition({
      ...ARCHIVE,
      afterOver: { responseHeaders: { ...JSON_HDR, 'content-length': '9999' } },
    })
    assert.equal(rejectedWhy(r), 'effect_no_delta')
  })
  test('duplicate-key ownerAfter readback never reads a value', () => {
    const body = '{"id":"it-1","archived":false,"archived":true}'
    const r = transition({ ...ARCHIVE, afterOver: { responseBody: body } })
    // P0 c60-8b0e09c90d: the sealed decoder refuses the repeated key, so the delta leaf reads no after state.
    assert.equal(rejectedWhy(r), 'effect_no_delta')
  })
  test('the probe body asked for a different value than the observed flip', () => {
    const r = transition({
      ...ARCHIVE,
      write: patch({ archived: false, title: 'x' }),
      after: { archived: true },
    })
    assert.equal(rejectedWhy(r), 'probe_value_mismatch')
  })
  test('a body-bearing probe with no declared request path never binds intent', () => {
    const r = transition({ ...ARCHIVE, probeField: { kind: 'none' } })
    assert.equal(rejectedWhy(r), 'probe_body_unbound')
  })
  test('the owner re-read saw the field auto-flip before the probe', () => {
    const r = transition({ ...ARCHIVE, reRead: { archived: true } })
    assert.equal(rejectedWhy(r), 'stability_drift')
  })
  test('a 204 DELETE never discharges the boundary (no served substantive probe)', () => {
    const r = transition({
      write: { method: 'DELETE', path: ITEM, body: null, served: { status: 204, body: '' } },
      target: { kind: 'existence' },
      after: null,
    })
    assert.equal(rejectedWhy(r), 'probe_not_served')
  })
  test('existence: an owner 403 after the delete is not an absence', () => {
    const r = transition({
      write: DELETE_200,
      target: { kind: 'existence' },
      after: null,
      afterOver: res(403, { error: 'forbidden' }),
    })
    // CC-R3: the REST custody bar no longer owes a JSON delta here; the value layer refuses the 403 as no absence.
    assert.equal(rejectedWhy(r), 'after_not_absent')
  })
  // R3-05 review: the custody bar binds the owner reads to the probe's own REST resource (CC-R3: `restObjectUnbound`,
  // the delta's resource-key binding lifted off its JSON state). Without it a served write to ANY other object (the
  // actor's own item, a settings route) claimed the victim entity's organic flip, since both controls replay the
  // probe's own request and deny it there.
  test("the probe writes the actor's own object while the victim field flips organically", () => {
    const r = transition({
      ...ARCHIVE,
      write: {
        method: 'PATCH',
        path: '/api/items/mine-7',
        body: '{"archived":true}',
        served: { status: 200, body: { id: 'mine-7', archived: true } },
      },
    })
    assert.equal(rejectedWhy(r), 'readback_unbound')
  })
  test('the probe writes an unrelated route while the victim field flips organically', () => {
    const r = transition({
      ...ARCHIVE,
      write: {
        method: 'POST',
        path: '/api/settings/notifications',
        body: '{"archived":true}',
        served: { status: 200, body: { archived: true } },
      },
    })
    assert.equal(rejectedWhy(r), 'readback_unbound')
  })
  // CC-R3 (Item 8): the REST bar binds the probe's own resource key without a JSON state. A bodyless archive POST
  // addresses another resource than its readback and stays unbound; the bodyless DELETE of the readback's own resource,
  // whose owner readback is a wire-credited `404`, now discharges (formerly the `effect_no_delta` recall gap).
  test('a bodyless archive POST stays unbound; the own-resource DELETE -> 404 now confirms', () => {
    const archive = transition({
      write: ARCHIVE_POST,
      target: field('archived', { kind: 'boolean' }),
      after: { archived: true },
    })
    assert.equal(rejectedWhy(archive), 'readback_unbound')
    confirmedOk(transition({ write: DELETE_200, target: { kind: 'existence' }, after: null }))
  })
})

const JSON_CODEC = { kind: 'json' } as const
const SUBMIT = {
  origin: 'http://app.test',
  method: 'PATCH',
  pathAndQuery: '/items/it-1',
  actorIds: [],
} as const

describe('PGT-D value layer (pure) and the entropy ledger hand-off', () => {
  const doc = (root: unknown) => ({ kind: 'json', root }) as const
  const base: SmallDomainTransitionWitness = {
    createResponse: doc(BASE),
    entityPath: ENTITY,
    target: field('archived', { kind: 'boolean' }),
    ownerBefore: { kind: 'served', url: '/items/it-1', document: doc(BASE) },
    stability: { kind: 'single_read' },
    ownerAfter: { kind: 'served', url: '/items/it-1', document: doc({ ...BASE, archived: true }) },
    postReads: [],
    intent: { kind: 'bodyless' },
    submission: SUBMIT,
  }
  test('domain conformity, entity binding and reference kind drift fail closed', () => {
    const written = {
      ...base,
      intent: {
        kind: 'body_text',
        codec: JSON_CODEC,
        text: '{"archived":true}',
        path: key('archived'),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(written), { ok: true, target: 'field' })
    // H4: a bodyless probe names no value, so a field flip (rotating nonce, clock drift) never binds to it.
    assert.deepEqual(evaluateSmallDomainTransition(base), {
      ok: false,
      reject: 'probe_body_unbound',
    })
    const outside = {
      ...base,
      ownerAfter: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, archived: 'yes' }),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(outside), {
      ok: false,
      reject: 'after_outside_domain',
    })
    const foreign = {
      ...base,
      ownerAfter: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, id: 'it-2', archived: true }),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(foreign), {
      ok: false,
      reject: 'after_entity_unbound',
    })
    const oneMember = {
      ...base,
      target: field('status', { kind: 'enum', members: ['open', 'open'] }),
    }
    assert.deepEqual(evaluateSmallDomainTransition(oneMember), {
      ok: false,
      reject: 'degenerate_domain',
    })
    const drift = {
      ...base,
      target: field('assignee', { kind: 'reference' }),
      ownerBefore: { kind: 'served', url: '/items/it-1', document: doc({ ...BASE, assignee: 5 }) },
      ownerAfter: { kind: 'served', url: '/items/it-1', document: doc({ ...BASE, assignee: '5' }) },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(drift), {
      ok: false,
      reject: 'reference_kind_drift',
    })
    const handle = { ...base, target: field('id', { kind: 'reference' }) }
    assert.deepEqual(evaluateSmallDomainTransition(handle), {
      ok: false,
      reject: 'field_is_entity_handle',
    })
  })
  test('a non-JSON probe body never binds a request path', () => {
    const w = {
      ...base,
      intent: {
        kind: 'body_text',
        codec: JSON_CODEC,
        text: 'archived=true',
        path: key('archived'),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'probe_value_unread' })
    // A form body writes strings: `archived=true` never coerces onto a JSON boolean.
    const form = { ...w, intent: { ...w.intent, codec: { kind: 'form_urlencoded' } } } as const
    assert.deepEqual(evaluateSmallDomainTransition(form), {
      ok: false,
      reject: 'probe_value_mismatch',
    })
  })
  test('a form body binds a JSON readback only at a top-level key, read as an exact string', () => {
    const status = {
      ...base,
      target: field('status', { kind: 'enum', members: ['closed', 'open'] }),
      ownerAfter: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, status: 'closed' }),
      },
      intent: {
        kind: 'body_text',
        codec: { kind: 'form_urlencoded' },
        text: 'title=x&status=closed',
        path: key('status'),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(status), { ok: true, target: 'field' })
    const repeated = {
      ...status,
      intent: { ...status.intent, text: 'status=closed&status=closed' },
    }
    assert.deepEqual(evaluateSmallDomainTransition(repeated), {
      ok: false,
      reject: 'probe_key_repeated',
    })
    const nested: CodecPath = [
      { kind: 'key', key: 'data' },
      { kind: 'key', key: 'status' },
    ]
    const deep = {
      ...status,
      target: { ...status.target, fieldPath: nested },
      ownerBefore: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, data: { status: 'open' } }),
      },
      ownerAfter: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, data: { status: 'closed' } }),
      },
      intent: { ...status.intent, path: nested },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(deep), {
      ok: false,
      reject: 'probe_value_unread',
    })
  })
  test('the probe intent binds only the observed field path', () => {
    const text = '{"archived":true,"pinned":true}'
    const w = {
      ...base,
      intent: { kind: 'body_text', codec: JSON_CODEC, text, path: key('pinned') },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'probe_path_unbound' })
    const same = {
      ...base,
      intent: { kind: 'body_text', codec: JSON_CODEC, text, path: key('archived') },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(same), { ok: true, target: 'field' })
  })
  test('a repeated-key probe body never binds a request path', () => {
    const text = '{"archived":false,"archived":true}'
    const w = {
      ...base,
      intent: { kind: 'body_text', codec: JSON_CODEC, text, path: key('archived') },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'probe_value_unread' })
  })
  test('boolean mints in the 128-bit ledger route to the transition witness', () => {
    const r = evaluateTypedStateDelta({
      createResponse: doc(BASE),
      entityPath: ENTITY,
      fieldPath: key('archived'),
      hostMints: [{ kind: 'boolean', mintId: 'b', value: true }],
      rounds: [{ mintId: 'b', baseline: doc(BASE), readback: doc({ ...BASE, archived: true }) }],
    })
    assert.deepEqual(r, {
      ok: false,
      reject: 'small_domain_needs_transition_witness',
      round: 0,
      bits: 0,
    })
  })
})

describe('PGT-D value layer over W3C HTML form documents (form-encoded probe bodies)', () => {
  const page = (status: string, extra = '') =>
    decodeHtmlFormDocument(
      `<!doctype html><title>Item</title><form method="post" action="/items/it-1">` +
        `<input type="hidden" name="id" value="it-1"><input type="hidden" name="token" value="n-1">` +
        `<select name="status"><option value="open"${status === 'open' ? ' selected' : ''}>Open</option>` +
        `<option value="closed"${status === 'closed' ? ' selected' : ''}>Closed</option></select>${extra}` +
        `<button type="submit">Save</button></form>`,
    )
  const ctl = (name: string): CodecPath => [
    { kind: 'key', key: '["POST","/items/it-1"]' },
    { kind: 'key', key: name },
  ]
  const STATUS: SmallDomainTarget = {
    kind: 'field',
    fieldPath: ctl('status'),
    domain: { kind: 'enum', members: ['closed', 'open'] },
  }
  const FORM = { kind: 'form_urlencoded' } as const
  const formWitness = (text: string, after = page('closed')): SmallDomainTransitionWitness => ({
    createResponse: page('open'),
    entityPath: ctl('id'),
    target: STATUS,
    ownerBefore: { kind: 'served', url: '/items/it-1', document: page('open') },
    stability: {
      kind: 're_read',
      read: { kind: 'served', url: '/items/it-1', document: page('open') },
    },
    ownerAfter: { kind: 'served', url: '/items/it-1', document: after },
    postReads: [],
    intent: { kind: 'body_text', codec: FORM, text, path: ctl('status') },
    submission: {
      origin: 'http://app.test',
      method: 'POST',
      pathAndQuery: '/items/it-1',
      actorIds: [],
    },
  })
  test('TP: a urlencoded form write of the selected option confirms the enum transition', () => {
    const w = formWitness('id=it-1&token=n-1&status=closed')
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: true, target: 'field' })
  })
  test('TP: a multipart/form-data text field with an explicit boundary binds the same control', () => {
    const b = 'xYz09'
    const text =
      `--${b}\r\nContent-Disposition: form-data; name="token"\r\n\r\nn-1\r\n` +
      `--${b}\r\nContent-Disposition: form-data; name="status"\r\n\r\nclosed\r\n--${b}--\r\n`
    const w = formWitness(text)
    const multipart = {
      ...w,
      intent: {
        kind: 'body_text',
        codec: { kind: 'multipart_form', boundary: b },
        text,
        path: ctl('status'),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(multipart), { ok: true, target: 'field' })
    const unclosed = { ...multipart, intent: { ...multipart.intent, text: text.slice(0, -4) } }
    assert.deepEqual(evaluateSmallDomainTransition(unclosed), {
      ok: false,
      reject: 'probe_value_unread',
    })
  })
  test('FP guard 1: an ignored form POST (readback still shows the baseline) never confirms', () => {
    const w = formWitness('status=closed', page('open'))
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'no_transition' })
  })
  test('FP guard 2: a login page readback without the target form never binds the entity', () => {
    const login = decodeHtmlFormDocument(
      '<form action="/login" method="post"><input name="email"><input type="password" name="pw"></form>',
    )
    // Gap 2A W1: the readback declares no form targeting the probe's request line (FormKey binding).
    assert.deepEqual(evaluateSmallDomainTransition(formWitness('status=closed', login)), {
      ok: false,
      reject: 'ambiguous_form_control',
    })
  })
  test('FP guard 4: a repeated or case-variant form key fails closed (anti-smuggling)', () => {
    for (const text of [
      'status=open&status=closed',
      'status=closed&status=closed',
      'Status=open&status=closed',
    ]) {
      assert.deepEqual(evaluateSmallDomainTransition(formWitness(text)), {
        ok: false,
        reject: 'probe_key_repeated',
      })
    }
    const b = 'B1'
    const repeated =
      `--${b}\r\nContent-Disposition: form-data; name="status"\r\n\r\nopen\r\n` +
      `--${b}\r\nContent-Disposition: form-data; name="status"\r\n\r\nclosed\r\n--${b}--`
    const w = formWitness(repeated)
    const multipart = {
      ...w,
      intent: {
        kind: 'body_text',
        codec: { kind: 'multipart_form', boundary: b },
        text: repeated,
        path: ctl('status'),
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(multipart), {
      ok: false,
      reject: 'probe_key_repeated',
    })
  })
  test('FP guard 5: a duplicated control name inside the form is ambiguous and never read', () => {
    const dup = '<input type="hidden" name="status" value="open">'
    const w = {
      ...formWitness('status=closed', page('closed', dup)),
      ownerBefore: { kind: 'served', url: '/items/it-1', document: page('open', dup) },
      stability: {
        kind: 're_read',
        read: { kind: 'served', url: '/items/it-1', document: page('open', dup) },
      },
    } as const
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'before_field_unread' })
  })
  test('the probe value must equal the observed after-control value', () => {
    assert.deepEqual(evaluateSmallDomainTransition(formWitness('status=open')), {
      ok: false,
      reject: 'probe_value_mismatch',
    })
    assert.deepEqual(evaluateSmallDomainTransition(formWitness('title=x')), {
      ok: false,
      reject: 'probe_value_unread',
    })
  })
})

/**
 * Gaps 2A/2B W0 H4 (R3-05 pin `r305-gap2a-h4-string-enum-fp`): a bodyless probe names no value, so a field transition
 * (a rotating hidden nonce, a midnight clock string, an organic boolean flip) never binds to it; the bodyless
 * existence arm (DELETE -> absent) is the only one a bodyless probe discharges at the value layer.
 */
describe('H4: a bodyless probe never binds a field transition', () => {
  const doc = (root: unknown) => ({ kind: 'json', root }) as const
  const H4 = 'r305-gap2a-h4-string-enum-fp'
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${H4}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: {
        readonly confirmed: boolean
        readonly rejectCode?: string
        readonly reason?: string
      }
    }[]
  }
  test('the corpus case is a rejecting FP with a confirming body-bound twin', () => {
    assert.equal(corpus.id, H4)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(corpus.causalSealerPins.filter(p => p.side === 'fp').length >= 3)
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = createKernel().evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r.ok ? null : r.unsat))
      if (r.ok) return
      const why = 'cause' in r.unsat ? r.unsat.code : r.unsat.reason
      assert.equal(`${r.rejectCode}:${why}`, `${pin.expected.rejectCode}:${pin.expected.reason}`)
    })
  test('regression guard: the bodyless existence arm (DELETE -> absent) still discharges', () => {
    const w: SmallDomainTransitionWitness = {
      createResponse: doc(BASE),
      entityPath: ENTITY,
      target: { kind: 'existence' },
      ownerBefore: { kind: 'served', url: '/items/it-1', document: doc(BASE) },
      stability: {
        kind: 're_read',
        read: { kind: 'served', url: '/items/it-1', document: doc(BASE) },
      },
      ownerAfter: { kind: 'absent' },
      postReads: [],
      intent: { kind: 'bodyless' },
      submission: SUBMIT,
    }
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: true, target: 'existence' })
    const unbound = { ...w, intent: { kind: 'body_unbound' } } as const
    assert.deepEqual(evaluateSmallDomainTransition(unbound), {
      ok: false,
      reject: 'probe_body_unbound',
    })
  })
  test('a rotating string pair on a bodyless probe rejects at the value layer', () => {
    const w: SmallDomainTransitionWitness = {
      createResponse: doc({ ...BASE, rev: 'r-5c1e9a20' }),
      entityPath: ENTITY,
      target: {
        kind: 'field',
        fieldPath: key('rev'),
        domain: { kind: 'enum', members: ['r-5c1e9a20', 'r-b7d04f13'] },
      },
      ownerBefore: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, rev: 'r-5c1e9a20' }),
      },
      stability: { kind: 'single_read' },
      ownerAfter: {
        kind: 'served',
        url: '/items/it-1',
        document: doc({ ...BASE, rev: 'r-b7d04f13' }),
      },
      postReads: [],
      intent: { kind: 'bodyless' },
      submission: SUBMIT,
    }
    assert.deepEqual(evaluateSmallDomainTransition(w), { ok: false, reject: 'probe_body_unbound' })
  })
})
