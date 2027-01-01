/**
 * @kernel
 * R3-05: a stored browser execution whose clean twin rendered another page than the one the payload ran in. Opaque URLs
 * (`/b/<slug>`) never fold to one route, so the twin of a freshly created object is often such a page.
 *  - The page check runs last. A round that also fails an earlier seal (twin not served, binding custody, a twin that
 *    carries the nonce, write / order / persona seals, another delivery of the nonce) is named by that seal, with the same
 *    reason it gets on one page.
 *  - A round whose only gap is the twin's page rejects as `clean_twin_not_same_page`. It never confirms.
 * Each case replays through the `kernel.evaluateCausalProof` facade; the corpus pin persists the same requests.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostPersonaBinding,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type {
  BrowserSinkCustody,
  BrowserWriterPrivilege,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { browserSinkEffectModule } from '../src/server/kernel/causal/effects/browser-sink-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import {
  browserNavigation,
  browserSinkCustody,
  SINK_NONCE,
} from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
/** Two boards of one app behind opaque slugs: no id fold makes them one route. */
const PAGE = '/b/spring-launch-plan'
const OTHER_PAGE = '/b/welcome-tour'
const CASE = 'r305-opaque-stored-sink-page-order-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Row = readonly [id: string, raw: Raw]
/** One persona's session, or `null`: a broker-attested anonymous hop. */
type Who = string | null
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

type Wire = Pick<Raw, 'requestHeaders' | 'wireAuthCustody'>
function wireOf(who: Who, headers: Readonly<Record<string, string>>): Wire {
  const sid = `${who}-session`
  const atom: WireCredentialAtom = { carrier: 'cookie', name: 'sid', valueHmac: hmac(sid) }
  const hostPersonaBinding: HostPersonaBinding =
    who === null
      ? { kind: 'unbound' }
      : { kind: 'persona', personaHandle: who, atomHmacs: [hmac(sid)] }
  return {
    requestHeaders: { ...(who === null ? {} : { cookie: `sid=${sid}` }), ...headers },
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms: who === null ? [] : [atom],
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding,
      },
    },
  }
}
const load = (who: Who, pathAndQuery: string, extra: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery,
  ...wireOf(who, { accept: 'text/html' }),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>board</main></body></html>',
  ...extra,
})
const JSON_TYPE = { 'content-type': 'application/json' } as const
const send = (who: Who, pathAndQuery: string, body: unknown, answer: Partial<Raw> = {}): Raw => ({
  method: 'POST',
  pathAndQuery,
  ...wireOf(who, JSON_TYPE),
  requestBody: JSON.stringify(body),
  status: 201,
  responseHeaders: JSON_TYPE,
  responseBody: '{"id":"c-1"}',
  ...answer,
})
const CARDS = '/api/cards'
const plant = (who: Who, answer: Partial<Raw> = {}): Raw =>
  send(who, CARDS, { board: 'spring-launch-plan', body: SINK_NONCE }, answer)
const graphqlPlant = (who: Who, answer: Partial<Raw> = {}): Raw =>
  send(
    who,
    '/graphql',
    {
      operationName: 'AddCard',
      query: 'mutation AddCard($body: String!) { addCard(body: $body) { id } }',
      variables: { body: SINK_NONCE },
    },
    { status: 200, responseBody: '{"data":{"addCard":{"id":"c-1"}}}', ...answer },
  )

/** The viewer's clean visit, the cited write and the executing view, with optional rows and custody faults. */
interface Story {
  readonly twin?: Raw
  readonly write?: Raw
  readonly view?: Raw
  readonly writer?: BrowserWriterPrivilege
  /** Rows sealed between the clean twin and the cited write. */
  readonly between?: readonly Row[]
  readonly twinAfterWrite?: boolean
  readonly custody?: (c: BrowserSinkCustody) => BrowserSinkCustody
}
function stored(s: Story, twinPage: string): CausalProofRequest {
  const twin = { ...(s.twin ?? load('viewer', twinPage)), pathAndQuery: twinPage }
  const twinRow: Row = ['twin-load', twin]
  const planted: readonly Row[] = [...(s.between ?? []), ['write-load', s.write ?? plant('writer')]]
  const rows: readonly Row[] = [
    ...(s.twinAfterWrite === true ? [...planted, twinRow] : [twinRow, ...planted]),
    ['view-load', s.view ?? load('viewer', PAGE)],
  ]
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  const execution = { kind: 'stored', writer: s.writer ?? 'low' } as const
  const base = browserSinkCustody(ORIGIN, PAGE, loads, execution)
  const twinNav = browserNavigation('nav-twin', ORIGIN, twinPage, 'twin-load')
  const custody = { ...base, twin: { ...twinNav, bindingInvoked: false, witnesses: [] } }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: rows.map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: s.custody?.(custody) ?? custody,
    premises: [],
  }
}

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: {
    readonly confirmed: boolean
    readonly rejectCode?: CausalRejectCode
    readonly reason?: string
  }
}
const UNCONTROLLED = 'causal_boundary_uncontrolled'
const UNWITNESSED = 'causal_effect_unwitnessed'
const NOT_SAME_PAGE = 'clean_twin_not_same_page'

/** Rounds with no gap but, on the rejecting side, the twin's page: each confirms on one page and rejects across two. */
const SOUND: readonly (readonly [id: string, story: Story])[] = [
  ['member-write', {}],
  ['anonymous-write', { write: plant(null), writer: 'anon' }],
  ['anonymous-visitor', { twin: load(null, PAGE), view: load(null, PAGE) }],
  ['graphql-write', { write: graphqlPlant('writer') }],
  [
    'redirected-write-after-refused-draft',
    {
      between: [
        ['draft', plant('writer', { status: 422, responseBody: '{"error":"title is required"}' })],
      ],
      write: plant('writer', {
        status: 303,
        responseHeaders: { location: PAGE },
        responseBody: '',
      }),
    },
  ],
  // An admin adds the viewer to the board between the two visits: the clean visit still shows nothing about `PAGE`.
  [
    'intervening-grant',
    { between: [['grant', send('admin', '/api/boards/members', { user: 'viewer' })]] },
  ],
  // The write itself creates the page, in a collection the writer may only add to.
  [
    'create-into-restricted-collection',
    { write: send('writer', '/api/boards', { slug: 'spring-launch-plan', title: SINK_NONCE }) },
  ],
]

/** The viewer's visit also sends a token the broker never bound to that persona. */
const UNBOUND_TOKEN = wireOf('viewer', { accept: 'text/html', 'private-token': 'other' })

interface Fault {
  readonly id: string
  readonly code: CausalRejectCode
  readonly reason: string
  readonly story: Story
}
const fault = (id: string, code: CausalRejectCode, reason: string, story: Story): Fault => ({
  id,
  code,
  reason,
  story,
})
/** One broken seal each, in kernel order. */
const FAULTS: readonly Fault[] = [
  fault('twin-not-served', UNCONTROLLED, 'clean_twin_unserved', {
    twin: load('viewer', PAGE, { status: 500 }),
  }),
  fault('binding-not-invoked', UNWITNESSED, 'binding_not_invoked', {
    custody: c => ({ ...c, probe: { ...c.probe, bindingInvoked: false, witnesses: [] } }),
  }),
  fault('executing-context-dropped', UNWITNESSED, 'executing_context_unattested', {
    custody: c => ({ ...c, probe: { ...c.probe, executingContexts: { tuples: [], omitted: 1 } } }),
  }),
  fault('write-lacks-nonce', UNWITNESSED, 'stored_write_lacks_sink_nonce', {
    write: send('writer', CARDS, { body: 'hello' }),
  }),
  fault('anonymous-writer-sent-a-session', UNCONTROLLED, 'anon_writer_credentialed', {
    writer: 'anon',
  }),
  fault('privileged-writer', UNCONTROLLED, 'xss_stored_privileged_writer', {
    write: plant('admin'),
    writer: 'privileged',
  }),
  fault('twin-fired', UNCONTROLLED, 'clean_twin_fired', {
    custody: c => ({ ...c, twin: { ...c.twin, bindingInvoked: true } }),
  }),
  fault('twin-carries-nonce', UNCONTROLLED, 'clean_twin_load_carries_payload', {
    twin: load('viewer', PAGE, wireOf('viewer', { accept: 'text/html', 'x-trace': SINK_NONCE })),
  }),
  fault('nonce-not-host-minted', UNWITNESSED, 'stored_nonce_not_host_minted', {
    custody: c => ({ ...c, mint: { ...c.mint, mintedByHost: false } }),
  }),
  fault('write-refused-missing-csrf-header', UNWITNESSED, 'stored_write_unserved', {
    write: plant('writer', { status: 403, responseBody: '{"error":"missing csrf header"}' }),
  }),
  fault('graphql-write-refused-missing-csrf-header', UNWITNESSED, 'stored_write_unserved', {
    write: graphqlPlant('writer', { status: 403, responseBody: '{"errors":[{"message":"csrf"}]}' }),
  }),
  fault('twin-after-write', UNCONTROLLED, 'clean_twin_after_sink_write', { twinAfterWrite: true }),
  fault('view-carries-nonce', UNWITNESSED, 'stored_render_carries_payload', {
    view: load('viewer', PAGE, wireOf('viewer', { accept: 'text/html', 'x-trace': SINK_NONCE })),
  }),
  fault('anonymous-writer-unattested-viewer', UNCONTROLLED, 'viewer_not_attested_persona', {
    ...{ write: plant(null), writer: 'anon' },
    ...{ twin: load('viewer', PAGE, UNBOUND_TOKEN), view: load('viewer', PAGE, UNBOUND_TOKEN) },
  }),
  fault('anonymous-writer-twin-of-another-persona', UNCONTROLLED, 'clean_twin_not_viewer', {
    ...{ write: plant(null), writer: 'anon', twin: load('member', PAGE) },
  }),
  fault('writer-views-own-card', UNCONTROLLED, 'frame_is_writer_self_render', {
    write: plant('viewer'),
  }),
  fault('admin-planted-first', UNWITNESSED, 'sink_nonce_delivered_off_probe', {
    between: [['admin-plant', plant('admin')]],
  }),
]

const reject = (id: string, request: CausalProofRequest, code: CausalRejectCode, reason: string) =>
  ({
    id: `page-order-${id}-fp`,
    side: 'fp',
    request,
    expected: { confirmed: false, rejectCode: code, reason },
  }) satisfies Pin

const TP_PINS = SOUND.map(([id, story]): Pin => ({
  id: `page-order-${id}-tp`,
  side: 'tp',
  request: stored(story, PAGE),
  expected: { confirmed: true },
}))
const PAGE_ONLY_PINS: readonly Pin[] = [
  ...SOUND.map(([id, story]) => reject(id, stored(story, OTHER_PAGE), UNCONTROLLED, NOT_SAME_PAGE)),
  // The twin is the parent collection of the page, not the page.
  reject('parent-page-twin', stored({}, '/b'), UNCONTROLLED, NOT_SAME_PAGE),
  reject('child-page-twin', stored({}, `${PAGE}/cards`), UNCONTROLLED, NOT_SAME_PAGE),
]
const FAULT_PINS = FAULTS.map(f => reject(f.id, stored(f.story, OTHER_PAGE), f.code, f.reason))
const PINS: readonly Pin[] = [...TP_PINS, ...PAGE_ONLY_PINS, ...FAULT_PINS]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
  const u: object = r.unsat
  const reason: unknown = Reflect.get(u, 'reason') ?? Reflect.get(u, 'code')
  assert.equal(reason, pin.expected.reason, JSON.stringify(u))
}

describe('browser_sink stored: one page confirms', () => {
  for (const pin of TP_PINS) test(`TP twin: ${pin.id}`, () => check(pin))
})

describe('browser_sink stored: a clean twin of another page is the only gap, and never confirms', () => {
  for (const pin of PAGE_ONLY_PINS) test(`FP pin: ${pin.id}`, () => check(pin))
})

describe('browser_sink stored: an earlier broken seal is never masked by the page of the twin', () => {
  for (const pin of FAULT_PINS) test(`FP pin: ${pin.id}`, () => check(pin))
  for (const f of FAULTS)
    test(`same reason on one page: ${f.id}`, () =>
      check(reject(f.id, stored(f.story, PAGE), f.code, f.reason)))
})

test(`${CASE} is a rejecting FP corpus case persisting exactly these requests`, () => {
  const corpus: Record<string, unknown> = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  )
  assert.equal(browserSinkEffectModule.kind, 'browser_sink')
  assert.equal(corpus['id'], CASE)
  assert.equal(corpus['side'], 'fp')
  assert.deepEqual(corpus['expected'], { confirmed: false })
  assert.deepEqual(corpus['causalSealerPins'], JSON.parse(JSON.stringify(PINS)))
})
