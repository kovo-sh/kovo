/**
 * @kernel
 * QA P1 c60-55430f6672: `aliveAfter` (object-binding-credential-plane.ts) is the live-session leg of every object-binding
 * outsider control. It accepted ANY later 2xx on the denied principal's credential, so an expired-session 403 followed
 * only by a 200 on a public route (`GET /health`, also served 200 credential-free) passed as an authorization denial.
 * A liveness 2xx on a request line a credential-free exchange was also served 2xx on never shows the session is live.
 *   - clean twin (rejecting): 403 control + public `/health` 200 only -> `negative_control_missing_or_csrf` (0 FP);
 *   - vulnerable twin (binding): 403 control + `/api/me` 200, refused 401 credential-free -> `read_reveals`.
 * Corpus pin: `tests/parity/corpus/r305-qa-c60-55430f6672-alive-after-fp.json` (`objectGraphPins`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import { aliveAfter } from '../src/server/kernel/support/object-binding-credential-plane.ts'
import { resolveObjectBindingGraph } from '../src/server/kernel/support/object-binding-graph.ts'
import type {
  BindingExchange,
  BindingView,
  ObjectBindingVerdict,
} from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4700'
const CORPUS_ID = 'r305-qa-c60-55430f6672-alive-after-fp'

interface Who {
  readonly principal: string
  readonly tenant: string
  readonly tier: string
}
interface Arm {
  readonly id: string
  readonly who: Who | null
  readonly method: string
  readonly target: string
  readonly status: number
  readonly body?: unknown
  readonly response?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface PinArm extends Omit<Arm, 'who'> {
  readonly who: string | null
}
interface GraphPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly arms: readonly PinArm[]
  readonly probe: string
  readonly origin: {
    readonly kind: 'wire_created'
    readonly mint: string
    readonly mintedId: string
  }
  readonly anchors: readonly { readonly kind: 'parent_scope'; readonly value: string }[]
  readonly expected:
    | { readonly kind: 'bound'; readonly effect: string }
    | { readonly kind: 'rejected'; readonly code: string }
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly objectGraphPersonas: readonly Who[]
  readonly objectGraphCanary: string
  readonly objectGraphPins: readonly GraphPin[]
}

const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CORPUS_ID}.json`, import.meta.url), 'utf8'),
) as CorpusCase

const json = (v: unknown): string | null =>
  v === undefined || v === null ? null : typeof v === 'string' ? v : JSON.stringify(v)
const headersOf = (a: Arm): Record<string, string> => ({
  ...(a.headers ?? {}),
  ...(a.who === null ? {} : { authorization: `Bearer ${a.who.principal}-token` }),
  ...(a.body === undefined ? {} : { 'content-type': 'application/json' }),
})

interface Sealed {
  readonly view: BindingView
  readonly ledger: readonly BindingExchange[]
  readonly ref: (id: string) => AttestedExchangeRef
}

/** Seals the arms in array order (one disjoint host stamp pair each) and builds the custody ledger. */
function seal(arms: readonly Arm[]): Sealed {
  const view = sealLiveEvidenceView(
    arms.map((a, i) => {
      const headers = headersOf(a)
      const response = json(a.response)
      return {
        exchangeId: a.id,
        epoch: { id: 'epoch-qa-c60-5543' },
        seq: i + 1,
        sent: i * 10 + 1,
        done: i * 10 + 5,
        target: a.target,
        status: a.status,
        responseBody:
          response === null
            ? { kind: 'absent' as const }
            : {
                kind: 'raw_wire' as const,
                text: response,
                wireBytes: Buffer.byteLength(response),
                declaredBytes: null,
                captureTruncated: false,
              },
        request: {
          origin: ORIGIN,
          method: a.method,
          headers,
          attestedAuthHeaders: a.who === null ? [] : ['authorization'],
          body: json(a.body),
        },
        wire: {
          requestHeaders: Object.entries(headers),
          responseHeaders: [['content-type', 'application/json']],
        },
      }
    }),
  )
  const refs = new Map<string, AttestedExchangeRef>()
  const ledger = arms.map((a): BindingExchange => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), `${a.id} sealed`)
    refs.set(a.id, ref as AttestedExchangeRef)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who?.principal ?? null,
      credentialFingerprint: a.who?.principal ?? null,
      tenant: hostTenantHandle(a.who?.tenant),
      roleTier: a.who === null ? { kind: 'absent' } : { kind: 'host_attested', tier: a.who.tier },
      origin: ORIGIN,
      generation: 'current',
      responseHeaderValues: null,
      request: {
        method: a.method,
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: a.who === null ? [] : ['authorization'],
        body: json(a.body),
      },
    }
  })
  return { view, ledger, ref: id => refs.get(id)! }
}

const who = new Map(corpus.objectGraphPersonas.map(p => [p.principal, p]))
const armsOf = (pin: GraphPin): Arm[] =>
  pin.arms.map(a => {
    const w = a.who === null ? null : who.get(a.who)
    assert.ok(w !== undefined, `${pin.id}: persona ${a.who}`)
    return { ...a, who: w }
  })

function run(pin: GraphPin, arms: readonly Arm[] = armsOf(pin)): ObjectBindingVerdict {
  const s = seal(arms)
  return resolveObjectBindingGraph({
    view: s.view,
    ledger: s.ledger,
    probe: s.ref(pin.probe),
    owner: 'alice',
    origin: {
      kind: 'wire_created',
      mintRef: s.ref(pin.origin.mint),
      slot: { plane: 'body_json', slotPath: 'id' },
      mintedId: objectBindingKey(victimPrivateObjectHandle(pin.origin.mintedId)),
    },
    canary: corpus.objectGraphCanary,
    anchors: pin.anchors,
    effect: { kind: 'read' },
    isShareFlag: () => false,
  })
}

function assertVerdict(v: ObjectBindingVerdict, expected: GraphPin['expected'], msg: string): void {
  if (expected.kind === 'bound') {
    assert.equal(
      v.kind,
      'bound',
      `${msg}: ${v.kind === 'rejected' ? `${v.code} (${v.detail})` : ''}`,
    )
    if (v.kind === 'bound') {
      assert.equal(v.effect.kind, expected.effect, msg)
      assert.equal(v.audience.kind, 'outsider_http_denied', msg)
    }
  } else {
    assert.equal(v.kind, 'rejected', msg)
    if (v.kind === 'rejected') assert.equal(v.code, expected.code, `${msg}: ${v.detail}`)
  }
}

const pin = (id: string): GraphPin => corpus.objectGraphPins.find(p => p.id === id)!
const PUBLIC = pin('expired-403-then-public-health-200-only')
const GATED = pin('live-403-then-auth-gated-me-200')
const REJECTED = PUBLIC.expected
const BOUND = GATED.expected

test('corpus r305-qa-c60-55430f6672: a rejecting FP case with a binding clean twin', () => {
  assert.equal(corpus.id, CORPUS_ID)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  for (const f of ['object-binding-credential-plane.ts', 'object-binding-controls.ts'])
    assert.ok(corpus.covers.files.includes(`src/server/kernel/support/${f}`), f)
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'fp'))
  assert.ok(corpus.objectGraphPins.some(p => p.side === 'tp'))
})

for (const p of corpus.objectGraphPins)
  test(`corpus ${CORPUS_ID} / ${p.id} (${p.side})`, () => {
    const v = run(p)
    assertVerdict(v, p.expected, p.id)
    assert.equal(p.side === 'tp', v.kind === 'bound', `${p.id}: side`)
  })

test('aliveAfter: a later 2xx on a route also served 2xx credential-free never shows liveness', () => {
  const s = seal(armsOf(PUBLIC))
  const ctl = s.ledger.find(x => x.ref === s.ref('ctl'))!
  assert.equal(aliveAfter(s.view, s.ledger, ctl), false)
  const g = seal(armsOf(GATED))
  assert.equal(
    aliveAfter(
      g.view,
      g.ledger,
      g.ledger.find(x => x.ref === g.ref('ctl'))!,
    ),
    true,
  )
})

test('clean twin: the anonymous 2xx proves the route public in any order and with any other header', () => {
  const arms = armsOf(PUBLIC)
  const anon = arms.find(a => a.id === 'anon')!
  const rest = arms.filter(a => a.id !== 'anon')
  const atEnd = [...rest, anon]
  assertVerdict(run(PUBLIC, atEnd), REJECTED, 'anonymous 2xx after the probe')
  const atStart = [{ ...anon, headers: { 'x-request-id': 'r-1' } }, ...rest]
  assertVerdict(run(PUBLIC, atStart), REJECTED, 'anonymous 2xx before the control, other header')
})

test('vulnerable twin: an auth-gated later 2xx keeps the control beside a public one', () => {
  const extra = armsOf(GATED).filter(a => a.id === 'anon' || a.id === 'alive')
  const arms = armsOf(PUBLIC).flatMap(a =>
    a.id === 'prb' ? [{ ...extra[0]!, id: 'anon-me' }, { ...extra[1]!, id: 'alive-me' }, a] : [a],
  )
  assertVerdict(run(PUBLIC, arms), BOUND, 'public + auth-gated liveness')
})

test('recall: a later 2xx on a route never served credential-free still shows liveness', () => {
  const arms = armsOf(GATED).filter(a => a.id !== 'anon')
  assertVerdict(run(GATED, arms), BOUND, 'no anonymous exchange on /api/me')
})

test('a later 2xx on another principal never stands in for the control session', () => {
  const arms = armsOf(GATED).map(a => (a.id === 'alive' ? { ...a, who: who.get('mallory')! } : a))
  assertVerdict(run(GATED, arms), REJECTED, 'liveness on the prober, not the control')
})
