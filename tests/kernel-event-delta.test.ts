// @kernel
/**
 * Sealed EvidenceEvent + field-projected observed delta contract: events project request custody, the codec's
 * operation, a REST resource key or positional non-REST handle, and a typed payload (JSON / HTML document / redirect
 * / unobserved); the delta judges events only, with the `debt_regex` normalization unrepresentable and a `c v v c`
 * self-churn control that can only ever mask a delta, never mint one. Rejecting FP cases pin each fail-closed arm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  deltaReason,
  type DeltaCustody,
  type DeltaNormalizationPolicy,
  type SelfChurnControl,
} from '../src/server/kernel/evidence-view/delta.ts'
import { sealEvidenceEventView } from '../src/server/kernel/evidence-view/event-seal.ts'
import type { EventSealInput } from '../src/server/kernel/evidence-view/event-types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  assessDecodedValue,
  type EvidenceView,
  type SealInput,
  type SealInputRequest,
  type WireBody,
} from '../src/server/kernel/evidence-view/types.ts'
import {
  assessEnvelopeCompleteness,
  decodeRawWireJson,
} from '../src/server/kernel/evidence-view/wire-completeness.ts'
import { stableCanonicalJson } from '../src/server/kernel/support/json-leaves.ts'
import { requestOperation } from '../src/server/kernel/support/observed-operation.ts'
import { exactResourceKey } from '../src/server/kernel/support/resource-identity.ts'
import {
  foldStatus,
  outcomeIsOk,
  outcomeIsRedirect,
} from '../src/server/kernel/support/typed-outcome.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'https://app.example.test'

const rawBody = (text: string): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: new TextEncoder().encode(text).length,
  declaredBytes: null,
  captureTruncated: false,
})

const truncated = (text: string): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: new TextEncoder().encode(text).length,
  declaredBytes: null,
  captureTruncated: true,
})

const request = (over: Partial<SealInputRequest> = {}): SealInputRequest => ({
  origin: ORIGIN,
  method: 'GET',
  headers: { authorization: 'Bearer delta-bob', accept: 'application/json' },
  attestedAuthHeaders: ['authorization'],
  body: null,
  ...over,
})

const graphqlRequest = (id: string): SealInputRequest =>
  request({
    method: 'POST',
    headers: {
      authorization: 'Bearer delta-bob',
      'content-type': 'application/json',
    },
    body: JSON.stringify({
      query: 'query Item($id: ID!) { item(id: $id) { id title } }',
      operationName: 'Item',
      variables: { id },
    }),
  })

/** One raw exchange as the seal holds it; `admitRaw` decodes it the way the seal's event adapter does. */
type RawInput = {
  readonly target: string
  readonly status: number
  readonly body: WireBody
  readonly responseHeaders: readonly (readonly [string, string])[] | null
  readonly request: SealInputRequest | null
  readonly requestHeadersUnrecorded: boolean
}
function admitRaw(raw: RawInput): EventSealInput {
  const req = raw.request
  const lossy = req !== null && typeof req.body === 'object' && req.body !== null
  const request =
    req === null
      ? 'absent'
      : lossy
        ? 'pre_parsed_lossy'
        : raw.requestHeadersUnrecorded
          ? 'headers_unrecorded'
          : 'recorded'
  const op =
    request === 'recorded' && req !== null
      ? requestOperation({
          origin: req.origin,
          method: req.method,
          pathAndQuery: raw.target,
          requestHeaders: req.headers as Readonly<Record<string, string>>,
          requestBody: typeof req.body === 'string' ? req.body : undefined,
        })
      : null
  const outcome = foldStatus(raw.status)
  const folded = assessDecodedValue(decodeRawWireJson(raw.body))
  return {
    request,
    operation: op,
    resourceKey: exactResourceKey({ pathAndQuery: raw.target }),
    status: outcomeIsOk(outcome) ? 'ok' : outcomeIsRedirect(outcome) ? 'redirect' : 'not_ok',
    body:
      assessEnvelopeCompleteness(raw.body).kind !== 'complete'
        ? { kind: 'incomplete' }
        : folded.kind === 'decoded'
          ? { kind: 'decoded', value: folded.value }
          : { kind: 'undecodable' },
    responseHeaders: raw.responseHeaders,
  }
}
const eventView = <P extends { readonly input: RawInput }>() =>
  sealEvidenceEventView<P>({ admit: h => admitRaw(h.input), canonical: stableCanonicalJson })

const sealInput = (over: Partial<RawInput> = {}): RawInput => ({
  target: '/api/items/item-1',
  status: 200,
  body: rawBody('{"id":"item-1","title":"one"}'),
  responseHeaders: null,
  request: request(),
  requestHeadersUnrecorded: false,
  ...over,
})

/** The one canonical test arm + custody-port factory: arms carry their own host order and read plane. */
type Arm = { readonly order: number; readonly reader: string; readonly input: RawInput }
function armPort(): {
  arm: (order: number, input: RawInput, reader?: string) => Arm
  port: DeltaCustody<Arm>
} {
  const events = eventView<Arm>()
  return {
    arm: (order, input, reader = 'bob') => Object.freeze({ order, reader, input }),
    port: {
      event: events.eventOf,
      precedes: (a, b) => a.order < b.order,
      sameImpactTarget: (a, b) => a.input.target === b.input.target,
      sameRead: (a, b) => a.reader === b.reader,
      sameOrigin: () => true,
    },
  }
}

const NO_CONTROL: SelfChurnControl<Arm> = { kind: 'unobserved' }
const WRITE = request({ method: 'PATCH', body: '{"title":"two"}' })

describe('sealed EvidenceEvent projection', () => {
  it('REST requests address their exact resource key; payloads project to complete 2xx JSON', () => {
    const { eventOf } = eventView<{ input: RawInput }>()
    const handle = { input: sealInput() }
    const event = eventOf(handle)
    assert.equal(eventOf(handle), event, 'one handle seals once per view')
    assert.equal(event.request, 'recorded')
    assert.equal(event.operation.kind === 'decoded' && event.operation.transport, 'rest')
    assert.equal(event.address.kind, 'rest_resource')
    assert.deepEqual(
      event.payload.kind === 'json' && event.payload.canonical,
      '{"id":"item-1","title":"one"}',
    )
    assert.ok(Object.isFrozen(event))
  })

  it('non-REST operations address their object positionally (codec arg slots), never by the shared path', () => {
    const { eventOf } = eventView<{ input: RawInput }>()
    const one = eventOf({
      input: sealInput({ target: '/graphql', request: graphqlRequest('item-1') }),
    })
    const two = eventOf({
      input: sealInput({ target: '/graphql', request: graphqlRequest('item-2') }),
    })
    assert.equal(one.address.kind, 'positional_handle')
    assert.equal(two.address.kind, 'positional_handle')
    if (one.address.kind !== 'positional_handle' || two.address.kind !== 'positional_handle') return
    assert.equal(one.address.transport, 'graphql')
    assert.equal(one.address.operationKey, two.address.operationKey)
    assert.notEqual(one.address.handle, two.address.handle, 'one shared endpoint, two objects')
  })

  it('HTML documents, redirects, truncated and non-2xx bodies never project to a JSON state', () => {
    const { eventOf } = eventView<{ input: RawInput }>()
    const kindOf = (over: Partial<RawInput>) => eventOf({ input: sealInput(over) }).payload
    const html = {
      body: rawBody('<p>one</p>'),
      responseHeaders: [['Content-Type', 'text/html; charset=utf-8']] as const,
    }
    assert.deepEqual(kindOf(html), { kind: 'html_document' })
    assert.deepEqual(kindOf({ status: 303 }), { kind: 'redirect' })
    assert.deepEqual(kindOf({ status: 404 }), { kind: 'unobserved', reason: 'status_not_ok' })
    assert.deepEqual(kindOf({ body: truncated('{"id":') }), {
      kind: 'unobserved',
      reason: 'envelope_incomplete',
    })
    // Two content-type lines name no single media type: never an HTML document.
    const twoTypes = [
      ['content-type', 'text/html'],
      ['content-type', 'application/json'],
    ] as const
    assert.deepEqual(kindOf({ body: rawBody('<p/>'), responseHeaders: twoTypes }), {
      kind: 'unobserved',
      reason: 'body_undecodable',
    })
  })

  it('lossy, absent or header-unrecorded request custody decodes no operation and addresses nothing', () => {
    const { eventOf } = eventView<{ input: RawInput }>()
    const cases = [
      [{ request: request({ body: { kind: 'pre_parsed_lossy' } }) }, 'pre_parsed_lossy'],
      [{ request: null }, 'absent'],
      [{ requestHeadersUnrecorded: true }, 'headers_unrecorded'],
    ] as const
    for (const [over, custody] of cases) {
      const event = eventOf({ input: sealInput(over) })
      assert.equal(event.request, custody)
      assert.deepEqual(event.operation, { kind: 'undecoded' })
      assert.deepEqual(event.address, { kind: 'unaddressed', reason: 'request_unrecorded' })
    }
  })
})

describe('field-projected observed delta', () => {
  it('the debt_regex normalization is unrepresentable in the kernel delta policy', () => {
    const debt = { kind: 'debt_regex', debtId: 'debt:VOLATILE_METADATA_FIELD_RE' } as const
    // @ts-expect-error -- the regex debt arm of `ir/types-delta.ts` is banned by type.
    const banned: DeltaNormalizationPolicy = debt
    assert.equal(banned.kind, 'debt_regex')
  })

  it('exact: a changed same-resource readback after the claim binds; key order alone is no delta', () => {
    const { arm, port } = armPort()
    const base = arm(1, sealInput())
    const claim = arm(2, sealInput({ request: WRITE }))
    const changed = arm(3, sealInput({ body: rawBody('{"title":"two","id":"item-1"}') }))
    const reordered = arm(3, sealInput({ body: rawBody('{"title":"one","id":"item-1"}') }))
    assert.equal(deltaReason(port, { claim, cite: changed, base, churn: NO_CONTROL }), null)
    assert.equal(
      deltaReason(port, { claim, cite: reordered, base, churn: NO_CONTROL }),
      'absent_baseline_delta',
    )
    assert.equal(
      deltaReason(port, { claim, cite: changed, base: null, churn: NO_CONTROL }),
      'absent_baseline_delta',
    )
  })

  it('rejecting FP: a positional non-REST readback never binds a delta (handle custody premise pending)', () => {
    const { arm, port } = armPort()
    const gql = (order: number, body: string) =>
      arm(
        order,
        sealInput({ target: '/graphql', request: graphqlRequest('item-1'), body: rawBody(body) }),
      )
    const claim = arm(
      2,
      sealInput({ target: '/graphql', request: request({ method: 'POST', body: '{}' }) }),
    )
    const reason = deltaReason(port, {
      claim,
      cite: gql(3, '{"data":{"item":{"id":"item-1","title":"two"}}}'),
      base: gql(1, '{"data":{"item":{"id":"item-1","title":"one"}}}'),
      churn: NO_CONTROL,
    })
    assert.equal(reason, 'readback_unbound')
  })

  it('rejecting FP: HTML or redirect states never compare as a JSON delta', () => {
    const { arm, port } = armPort()
    const htmlHeaders = [['content-type', 'text/html']] as const
    const claim = arm(2, sealInput({ request: WRITE }))
    const htmlBase = arm(
      1,
      sealInput({ body: rawBody('<p>one</p>'), responseHeaders: htmlHeaders }),
    )
    const htmlRb = arm(3, sealInput({ body: rawBody('<p>two</p>'), responseHeaders: htmlHeaders }))
    assert.equal(
      deltaReason(port, { claim, cite: htmlRb, base: htmlBase, churn: NO_CONTROL }),
      'unobserved_fact',
    )
    const redirect = arm(
      3,
      sealInput({ status: 302, body: rawBody('{"id":"item-1","title":"two"}') }),
    )
    assert.equal(
      deltaReason(port, { claim, cite: redirect, base: arm(1, sealInput()), churn: NO_CONTROL }),
      'unobserved_fact',
    )
  })

  it('rejecting FP: an unordered, written or other-reader baseline never binds', () => {
    const { arm, port } = armPort()
    const claim = arm(2, sealInput({ request: WRITE }))
    const cite = arm(3, sealInput({ body: rawBody('{"id":"item-1","title":"two"}') }))
    const after = arm(4, sealInput())
    assert.equal(
      deltaReason(port, { claim, cite, base: after, churn: NO_CONTROL }),
      'readback_unbound',
    )
    const otherReader = arm(1, sealInput(), 'alice')
    assert.equal(
      deltaReason(port, { claim, cite, base: otherReader, churn: NO_CONTROL }),
      'readback_unbound',
    )
    const writeReadback = arm(3, sealInput({ request: WRITE, body: rawBody('{"title":"two"}') }))
    assert.equal(
      deltaReason(port, {
        claim,
        cite: writeReadback,
        base: arm(1, sealInput()),
        churn: NO_CONTROL,
      }),
      'readback_unbound',
    )
  })

  describe('c v v c observed self-churn masking', () => {
    const VICTIM = '/api/items/101'
    const state = (title: string, stamp: string) =>
      rawBody(JSON.stringify({ id: '101', title, stamp }))
    const control = (stamp: string) =>
      sealInput({
        target: '/api/items/109',
        body: rawBody(JSON.stringify({ id: '109', title: 'x', stamp })),
      })
    const vvcc = (after: RawInput['body']) => {
      const { arm, port } = armPort()
      const c1 = arm(0, control('t0'))
      const base = arm(1, sealInput({ target: VICTIM, body: state('one', 't1') }))
      const claim = arm(2, sealInput({ target: VICTIM, request: WRITE }))
      const cite = arm(3, sealInput({ target: VICTIM, body: after }))
      const c2 = arm(4, control('t4'))
      return { arm, port, c1, base, claim, cite, c2 }
    }

    it('rejecting FP: a change confined to fields the control churned is no delta', () => {
      const { port, c1, base, claim, cite, c2 } = vvcc(state('one', 't3'))
      // Exact comparison (no control) would credit the self-churning field.
      assert.equal(deltaReason(port, { claim, cite, base, churn: NO_CONTROL }), null)
      const churn = { kind: 'observed', first: c1, second: c2 } as const
      assert.equal(deltaReason(port, { claim, cite, base, churn }), 'absent_baseline_delta')
    })

    it('a change on a field the control held still binds under the mask', () => {
      const { port, c1, base, claim, cite, c2 } = vvcc(state('two', 't3'))
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: c1, second: c2 },
        }),
        null,
      )
    })

    it('rejecting FP: a control that does not bracket the window, or reads the victim, fails closed', () => {
      const { arm, port, c1, base, claim, cite, c2 } = vvcc(state('two', 't3'))
      const late = arm(1.5, control('t1'))
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: late, second: c2 },
        }),
        'readback_unbound',
      )
      const victim1 = arm(0, sealInput({ target: VICTIM, body: state('one', 't0') }))
      const victim2 = arm(4, sealInput({ target: VICTIM, body: state('two', 't4') }))
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: victim1, second: victim2 },
        }),
        'readback_unbound',
      )
      const otherReader = arm(4, sealInput({ target: '/api/items/109' }), 'alice')
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: c1, second: otherReader },
        }),
        'readback_unbound',
      )
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: c1, second: c1 },
        }),
        'readback_unbound',
      )
    })

    it('rejecting FP: a control without a JSON state never licenses a mask', () => {
      const { arm, port, c1, base, claim, cite } = vvcc(state('two', 't3'))
      const notOk = arm(4, sealInput({ target: '/api/items/109', status: 500 }))
      assert.equal(
        deltaReason(port, {
          claim,
          cite,
          base,
          churn: { kind: 'observed', first: c1, second: notOk },
        }),
        'unobserved_fact',
      )
    })
  })
})

describe('seal bind path delegates its delta dimension to the event delta', () => {
  let clock = 0
  const exchange = (id: string, target: string, req: SealInputRequest, body: string): SealInput => {
    clock += 10
    return {
      exchangeId: id,
      epoch: { id: 'epoch-1' },
      seq: clock,
      sent: clock,
      done: clock + 1,
      target,
      status: 200,
      responseBody: rawBody(body),
      request: req,
    }
  }
  const refOf = (view: EvidenceView, id: string): AttestedExchangeRef => {
    const ref = view.ref(id)
    if ('kind' in ref) throw new Error(`no ref ${id}`)
    return ref
  }

  it('rejecting FP: a GraphQL readback on the shared endpoint binds no delta through the view', () => {
    const view = sealLiveEvidenceView([
      exchange('base', '/graphql', graphqlRequest('item-1'), '{"data":{"item":{"title":"one"}}}'),
      exchange('claim', '/graphql', request({ method: 'POST', body: '{}' }), '{}'),
      exchange('rb', '/graphql', graphqlRequest('item-1'), '{"data":{"item":{"title":"two"}}}'),
    ])
    const result = view.bind(refOf(view, 'claim'), refOf(view, 'rb'), ['delta'], {
      baseline: refOf(view, 'base'),
    })
    assert.ok('kind' in result && result.kind === 'miss')
  })

  it('a REST readback that differs from its pre-claim baseline binds through the view', () => {
    const view = sealLiveEvidenceView([
      exchange('base', '/api/items/item-1', request(), '{"id":"item-1","title":"one"}'),
      exchange('claim', '/api/items/item-1', WRITE, '{}'),
      exchange('rb', '/api/items/item-1', request(), '{"id":"item-1","title":"two"}'),
    ])
    const result = view.bind(refOf(view, 'claim'), refOf(view, 'rb'), ['delta'], {
      baseline: refOf(view, 'base'),
    })
    assert.equal('kind' in result, false)
  })
})
