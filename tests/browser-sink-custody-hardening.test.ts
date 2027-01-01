/**
 * @kernel
 * R3-05: custody of a stored browser execution whose writer was anonymous, or whose viewer was.
 *  - An anonymous write names no principal, so the viewer must be one persona and nothing else, and the clean twin that
 *    persona's own visit. A viewer with a cookie or token the broker never bound to the persona, and a twin that shares
 *    the viewer's wire cookie under another persona (or none), confirmed before.
 *  - A hop whose request headers were never recorded, or hold `Cookie` twice, may hide a session: it is never anonymous.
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
import { browserSinkEffectModule } from '../src/server/kernel/causal/effects/browser-sink-effect.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'
const CASE = 'r305-browser-sink-custody-hardening-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Headers = Readonly<Record<string, string>>
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** One hop's wire: its cookies, what the broker binds them to, and its recorded headers when they differ from those. */
interface Who {
  readonly cookies: Headers
  readonly binding: HostPersonaBinding
  /** Extra recorded request headers, or `unrecorded`: custody holds no header plane at all. */
  readonly recorded?: Headers | 'unrecorded'
}
const persona = (handle: string, cookies: Headers): Who => ({
  cookies,
  binding: {
    kind: 'persona',
    personaHandle: handle,
    atomHmacs: Object.values(cookies).map(hmac),
  },
})
const unbound = (cookies: Headers): Who => ({ cookies, binding: { kind: 'unbound' } })
const recording = (who: Who, recorded: Headers | 'unrecorded'): Who => ({ ...who, recorded })
/** A cookie beside the persona's own that the broker never bound to it. */
const jarMixed = (who: Who): Who => ({ ...who, cookies: { ...who.cookies, jar: 'other' } })

const anonymous = unbound({})
const writer = persona('writer', { sid: 'w0' })
const viewer = persona('viewer', { sid: 'v0' })
const steady = persona('viewer', { sid: 'v0', pref: 'light' })
/** The server renewed the viewer's `sid` from the vault value `v0`. */
const renewedViewer: Who = {
  cookies: { sid: 'v1' },
  binding: {
    kind: 'renewed_persona',
    personaHandle: 'viewer',
    atomHmacs: [hmac('v1')],
    rootHmacs: [hmac('v0')],
    jarId: hmac('jar-v0'),
    cookieScopes: [JSON.stringify(['sid', '/', 'app.example.test'])],
  },
}
const twoCookieLines: Headers = { Cookie: 'sid=v0', cookie: 'sid=w0' }
const twoBlankCookieLines: Headers = { Cookie: '', cookie: '' }

function wireOf(who: Who, headers: Headers): Pick<Raw, 'requestHeaders' | 'wireAuthCustody'> {
  const cookies = Object.entries(who.cookies)
  const cookie = cookies.map(([n, v]) => `${n}=${v}`).join('; ')
  const wireCredentialAtoms = cookies.map(([name, v]): WireCredentialAtom => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  return {
    requestHeaders:
      who.recorded === 'unrecorded'
        ? null
        : { ...(cookie === '' ? {} : { cookie }), ...headers, ...who.recorded },
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms,
        setCookieTransitions: [],
        livenessAblatedAtomHmac: null,
        hostPersonaBinding: who.binding,
      },
    },
  }
}
const view = (who: Who): Raw => ({
  method: 'GET',
  pathAndQuery: PAGE,
  ...wireOf(who, { accept: 'text/html' }),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
const json = { 'content-type': 'application/json' }
const plant = (who: Who, landed: 'created' | 'redirected'): Raw => ({
  method: 'POST',
  pathAndQuery: `${PAGE}/comments`,
  ...wireOf(who, json),
  requestBody: JSON.stringify({ body: SINK_NONCE }),
  ...(landed === 'created'
    ? { status: 201, responseHeaders: json, responseBody: '{"id":"c-1"}' }
    : { status: 303, responseHeaders: { location: PAGE }, responseBody: '' }),
})

/** The viewer's clean visit, the cited write, then the executing view. */
interface Story {
  readonly twin: Who
  readonly write: Who
  readonly view: Who
  readonly landed?: 'created' | 'redirected'
}
function stored(s: Story): CausalProofRequest {
  const rows: readonly (readonly [string, Raw])[] = [
    ['twin-load', view(s.twin)],
    ['write-load', plant(s.write, s.landed ?? 'created')],
    ['view-load', view(s.view)],
  ]
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  const kind = Object.keys(s.write.cookies).length === 0 ? 'anon' : 'low'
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
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer: kind }),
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
const tp = (id: string, story: Story): Pin => ({
  id: `custody-${id}-tp`,
  side: 'tp',
  request: stored(story),
  expected: { confirmed: true },
})
const fp = (id: string, rejectCode: CausalRejectCode, reason: string, story: Story): Pin => ({
  id: `custody-${id}-fp`,
  side: 'fp',
  request: stored(story),
  expected: { confirmed: false, rejectCode, reason },
})

/** An anonymous visitor's stored payload runs for a signed-in persona. */
const anonWrite: Story = { twin: viewer, write: anonymous, view: viewer }
/** A member's stored payload runs for an anonymous visitor. */
const anonView: Story = { twin: anonymous, write: writer, view: anonymous }
const UNCONTROLLED = 'causal_boundary_uncontrolled'
const UNWITNESSED = 'causal_effect_unwitnessed'
const MALFORMED = 'causal_spec_malformed'
const NOT_PERSONA = 'viewer_not_attested_persona'
const NOT_VIEWER = 'clean_twin_not_viewer'
/** The same extra, unbound credential on both of the viewer's visits: their wire principals still match. */
const bothVisits = (who: Who): Story => ({ ...anonWrite, twin: who, view: who })

const PINS: readonly Pin[] = [
  tp('anon-writer-persona-viewer', anonWrite),
  tp('anon-writer-redirect-viewer-with-two-vault-cookies', {
    ...bothVisits(steady),
    landed: 'redirected',
  }),
  tp('anon-writer-renewed-viewer', { ...anonWrite, view: renewedViewer }),
  tp('persona-writer-anon-viewer', anonView),
  tp('persona-writer-redirect-anon-viewer', { ...anonView, landed: 'redirected' }),

  fp('anon-writer-jar-mixed-viewer', UNCONTROLLED, NOT_PERSONA, bothVisits(jarMixed(viewer))),
  fp(
    'anon-writer-viewer-nameless-cookie',
    UNCONTROLLED,
    NOT_PERSONA,
    bothVisits(recording(viewer, { cookie: 'sid=v0; ghost' })),
  ),
  fp(
    'anon-writer-viewer-unbound-token',
    UNCONTROLLED,
    NOT_PERSONA,
    bothVisits(recording(viewer, { 'private-token': 'other' })),
  ),
  fp('anon-writer-twin-of-another-persona', UNCONTROLLED, NOT_VIEWER, {
    ...anonWrite,
    twin: persona('member', { sid: 'v0' }),
  }),
  fp('anon-writer-twin-of-no-persona', UNCONTROLLED, NOT_VIEWER, {
    ...anonWrite,
    twin: unbound({ sid: 'v0' }),
  }),
  fp('anon-writer-twin-nameless-cookie', UNCONTROLLED, NOT_VIEWER, {
    ...anonWrite,
    twin: recording(viewer, { cookie: 'sid=v0; ghost' }),
  }),

  fp('anon-writer-unread-headers', UNWITNESSED, 'stored_write_unserved', {
    ...anonWrite,
    write: recording(anonymous, 'unrecorded'),
  }),
  fp('anon-writer-redirect-unread-headers', UNWITNESSED, 'stored_write_unserved', {
    ...anonWrite,
    write: recording(anonymous, 'unrecorded'),
    landed: 'redirected',
  }),
  fp('anon-viewer-unread-headers', UNWITNESSED, 'stored_render_carries_payload', {
    ...anonView,
    view: recording(anonymous, 'unrecorded'),
  }),
  fp('anon-twin-unread-headers', UNCONTROLLED, 'clean_twin_unserved', {
    ...anonView,
    twin: recording(anonymous, 'unrecorded'),
  }),
  fp('anon-writer-two-cookie-lines', MALFORMED, 'ledger_unsealed', {
    ...anonWrite,
    write: recording(anonymous, twoCookieLines),
  }),
  fp('anon-viewer-two-cookie-lines', MALFORMED, 'ledger_unsealed', {
    ...anonView,
    view: recording(anonymous, twoCookieLines),
  }),
  fp('anon-viewer-two-blank-cookie-lines', MALFORMED, 'ledger_unsealed', {
    ...anonView,
    view: recording(anonymous, twoBlankCookieLines),
  }),
]

function check(pin: Pin): void {
  const r = kernel.evaluateCausalProof(pin.request)
  assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r.unsat))
  const u: object = r.unsat
  const reason: unknown = Reflect.get(u, 'reason') ?? Reflect.get(u, 'code')
  assert.equal(reason, pin.expected.reason, JSON.stringify(u))
}

describe('browser_sink stored: an anonymous writer or viewer is proven on every credential plane', () => {
  for (const pin of PINS)
    if (pin.side === 'tp') test(`TP twin: ${pin.id}`, () => check(pin))
    else test(`FP pin: ${pin.id}`, () => check(pin))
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
