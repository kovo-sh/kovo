/**
 * @kernel
 * S2-B: an app that rotates its session cookie on every answer. The browser then sends a cookie the server renewed, not
 * the vault value, and the broker attests it as that persona's (`renewed_persona`, or a `companionRenewal` beside vault
 * cookies that never change). A member's stored payload that runs for another persona confirms on such cookies, too. One
 * account's two sessions, a jar-mixed cookie, a vault value behind both personas and an unproven rotation still reject.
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
const CASE = 'a2102-s2b-browser-sink-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Row = readonly [string, Raw]
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** One hop's wire: its cookies by name, what the broker binds them to, and whether it withheld a credential. */
interface Who {
  readonly cookies: Readonly<Record<string, string>>
  readonly binding: HostPersonaBinding
  readonly ablated?: boolean
}
const renewal = (value: string, root: string) => ({
  atomHmacs: [hmac(value)],
  rootHmacs: [hmac(root)],
  jarId: hmac(`jar-${root}`),
  cookieScopes: [JSON.stringify(['sid', '/', 'app.example.test'])],
})
const vault = (handle: string, sid: string): Who => ({
  cookies: { sid },
  binding: { kind: 'persona', personaHandle: handle, atomHmacs: [hmac(sid)] },
})
/** `sid` was renewed by the server from the persona's vault value `root`. */
const renewed = (handle: string, sid: string, root: string): Who => ({
  cookies: { sid },
  binding: { kind: 'renewed_persona', personaHandle: handle, ...renewal(sid, root) },
})
/** A steady vault cookie beside the one session cookie the server renewed. */
const companion = (handle: string, sid: string, root: string, pref: string): Who => ({
  cookies: { pref, sid },
  binding: {
    kind: 'persona',
    personaHandle: handle,
    atomHmacs: [hmac(pref)],
    companionRenewal: renewal(sid, root),
  },
})
const unbound = (cookies: Who['cookies']): Who => ({ cookies, binding: { kind: 'unbound' } })
const jarMixed = (who: Who): Who => ({ ...who, cookies: { ...who.cookies, jar: 'other' } })
const anonymous = unbound({})

function wireOf(who: Who, headers: Readonly<Record<string, string>>) {
  const cookies = Object.entries(who.cookies)
  const cookie = cookies.map(([n, v]) => `${n}=${v}`).join('; ')
  const wireCredentialAtoms = cookies.map(([name, v]): WireCredentialAtom => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  return {
    requestHeaders: { ...(cookie === '' ? {} : { cookie }), ...headers },
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        wireCredentialAtoms,
        setCookieTransitions: [],
        livenessAblatedAtomHmac: who.ablated === true ? hmac('withheld') : null,
        hostPersonaBinding: who.binding,
      },
    },
  } as const
}
const view = (who: Who): Raw => ({
  method: 'GET',
  pathAndQuery: PAGE,
  ...wireOf(who, { accept: 'text/html' }),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
const plant = (who: Who, status = 201): Raw => ({
  method: 'POST',
  pathAndQuery: `${PAGE}/comments`,
  ...wireOf(who, { 'content-type': 'application/json' }),
  requestBody: JSON.stringify({ body: SINK_NONCE }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status < 300 ? '{"id":"c-1"}' : '{"error":"title is required"}',
})

/** The viewer's clean visit, an optional earlier plant, the cited write, then the executing view. */
interface Story {
  readonly twin: Who
  readonly prior?: Who
  readonly write: Who
  readonly view: Who
}
function stored(s: Story): CausalProofRequest {
  const rows: Row[] = [
    ['twin-load', view(s.twin)],
    ...(s.prior === undefined ? [] : [['prior-plant', plant(s.prior, 422)] as const]),
    ['write-load', plant(s.write)],
    ['view-load', view(s.view)],
  ]
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  const writer = Object.keys(s.write.cookies).length === 0 ? 'anon' : 'low'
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
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer }),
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
  id: `s2b-${id}-tp`,
  side: 'tp',
  request: stored(story),
  expected: { confirmed: true },
})
const fp = (
  id: string,
  reason: string,
  story: Story,
  rejectCode: CausalRejectCode = 'causal_boundary_uncontrolled',
): Pin => ({
  id: `s2b-${id}-fp`,
  side: 'fp',
  request: stored(story),
  expected: { confirmed: false, rejectCode, reason },
})

/** The member's stored payload runs for another persona; every answer renewed the caller's `sid`. */
const rotating: Story = {
  twin: vault('viewer', 'v0'),
  write: renewed('writer', 'w1', 'w0'),
  view: renewed('viewer', 'v1', 'v0'),
}
const SELF = 'frame_is_writer_self_render'
const UNATTESTED = 'writer_viewer_persona_unattested'
const NOT_VIEWER = 'clean_twin_not_viewer'

const PINS: readonly Pin[] = [
  tp('rotating-session', rotating),
  tp('rotating-session-writer-retry', { ...rotating, prior: vault('writer', 'w0') }),
  tp('both-visits-renewed', { ...rotating, twin: renewed('viewer', 'v7', 'v0') }),
  tp('renewed-writer-steady-viewer', { ...rotating, view: vault('viewer', 'v0') }),
  tp('renewed-beside-steady-cookie', {
    twin: companion('viewer', 'v1', 'v0', 'light'),
    write: companion('writer', 'w1', 'w0', 'dark'),
    view: companion('viewer', 'v2', 'v0', 'light'),
  }),
  tp('renewed-writer-anonymous-visitor', { ...rotating, twin: anonymous, view: anonymous }),
  tp('anonymous-writer-renewed-viewer', { ...rotating, write: anonymous }),

  fp('one-account-two-sessions', SELF, {
    ...rotating,
    twin: vault('writer', 'v0'),
    view: renewed('writer', 'v1', 'v0'),
  }),
  fp('one-root-behind-both-personas', SELF, { ...rotating, write: renewed('writer', 'w1', 'v0') }),
  fp('viewer-root-is-writer-vault-cookie', SELF, { ...rotating, write: vault('writer', 'v0') }),
  fp('jar-mixed-view', NOT_VIEWER, { ...rotating, view: jarMixed(rotating.view) }),
  fp('jar-mixed-twin-and-view', NOT_VIEWER, {
    ...rotating,
    twin: jarMixed(rotating.twin),
    view: jarMixed(rotating.view),
  }),
  fp('jar-mixed-same-cookies-on-both-visits', UNATTESTED, {
    ...rotating,
    twin: jarMixed(rotating.view),
    view: jarMixed(rotating.view),
  }),
  fp('jar-mixed-writer', UNATTESTED, { ...rotating, write: jarMixed(rotating.write) }),
  fp('twin-is-another-persona', NOT_VIEWER, { ...rotating, twin: vault('member', 'm0') }),
  fp('twin-from-another-vault-session', NOT_VIEWER, { ...rotating, twin: vault('viewer', 'x0') }),
  fp('unproven-view-rotation', NOT_VIEWER, { ...rotating, view: unbound({ sid: 'v1' }) }),
  fp('unproven-writer-rotation', UNATTESTED, { ...rotating, write: unbound({ sid: 'w1' }) }),
  fp('ablated-view', NOT_VIEWER, { ...rotating, view: { ...rotating.view, ablated: true } }),
  fp('renewal-names-itself-as-root', NOT_VIEWER, {
    ...rotating,
    view: renewed('viewer', 'v1', 'v1'),
  }),
  fp(
    'renewed-admin-planted-first',
    'sink_nonce_delivered_off_probe',
    { ...rotating, prior: renewed('admin', 'a1', 'a0') },
    'causal_effect_unwitnessed',
  ),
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

describe('browser_sink stored: a renewed session cookie is its persona', () => {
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
