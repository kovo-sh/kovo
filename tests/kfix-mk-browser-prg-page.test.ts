/**
 * @kernel
 * KFIX-MK-BROWSER-PRG-PAGE: two `browser_sink` stored-write regressions of the 2B-3 microkernel cut, pinned both ways.
 *  1. A server-rendered form commits with Post-Redirect-Get (`POST -> 302 / 303` back to a same-origin page): the
 *     stored write is committed on the wire exactly as a `2xx` one (`exchangeIsPostRedirectGet`, never a login sink,
 *     never a read), while the stored-view seals stay strict: twin before write before view, and writer != viewer (a
 *     validation flash re-rendered into the writer's own session never confirms).
 *  2. Page identity is `pageRoute` (`browser-page-route.ts`): an uploaded file served at `/temp/<uuidA>.svg` and the
 *     viewer's clean twin of `/temp/<uuidB>.svg` are one page, while another extension, another directory or another
 *     HTTP method is another page (`clean_twin_not_same_page`).
 * Every FP pin is a one-fact twin of a confirming TP and rejects with its typed reason (strict 0.0% FP).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { BrowserSinkCustody } from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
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
const NOTE = '/notes/n-1'
const UUID_A = '3f6c2a9e-8b1d-4c7a-9e2f-5d4b3a2c1f0e'
const UUID_B = '9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** A principal's wire: `sid` cookie session, broker-bound to the vault persona of the same name. */
type Who = string | null

function custodyOf(who: Who): Raw['wireAuthCustody'] {
  const atoms: WireCredentialAtom[] =
    who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(who) }]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      who === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: who, atomHmacs: atoms.map(a => a.valueHmac) },
  }
  return { kind: 'projected', custody }
}
const plane = (who: Who): Record<string, string> => (who === null ? {} : { cookie: `sid=${who}` })

/** `who`'s top-level document load of `path` (the viewer's clean twin, or the executing view). */
const load = (who: Who, path: string, method = 'GET'): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: { ...plane(who), accept: 'text/html,image/svg+xml' },
  wireAuthCustody: custodyOf(who),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>page</main></body></html>',
})

/** `who`'s form post of the sink nonce, answered by a redirect to `location` (PRG) or a `2xx`. */
const formPost = (
  who: Who,
  o: { status?: number; location?: string; method?: string } = {},
): Raw => {
  const status = o.status ?? 302
  const method = o.method ?? 'POST'
  const body = new URLSearchParams({ body: SINK_NONCE }).toString()
  return {
    method,
    pathAndQuery: method === 'GET' ? `${NOTE}/comments?${body}` : `${NOTE}/comments`,
    requestHeaders: {
      ...plane(who),
      ...(method === 'GET' ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    },
    wireAuthCustody: custodyOf(who),
    ...(method === 'GET' ? {} : { requestBody: body }),
    status,
    responseHeaders:
      status >= 300 && status < 400
        ? { location: o.location ?? NOTE, 'content-type': 'text/html' }
        : { 'content-type': 'text/html' },
    responseBody: '',
  }
}

/** `who`'s JSON upload of an SVG planting the sink nonce (served later at `/temp/<uuid>.svg`). */
const upload = (who: Who): Raw => ({
  method: 'POST',
  pathAndQuery: '/temp',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  wireAuthCustody: custodyOf(who),
  requestBody: JSON.stringify({
    filename: 'a.svg',
    content: `<svg><desc>${SINK_NONCE}</desc></svg>`,
  }),
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: `{"url":"/temp/${UUID_A}.svg"}`,
})

interface Opts {
  readonly write: Raw
  /** The executing view's page (default: the note). */
  readonly viewPath?: string
  /** The clean twin's page (default: the view's page) and method. */
  readonly twinPath?: string
  readonly twinMethod?: string
  readonly viewBy?: Who
  readonly twinBy?: Who
  readonly writer?: 'low' | 'anon'
  /** Host order of the three sealed rows (default: twin, write, view). */
  readonly order?: readonly ('twin' | 'write' | 'view')[]
}

/** The viewer's clean twin, the writer's committed write, the viewer's executing load of the stored nonce. */
function storedSink(o: Opts): CausalProofRequest {
  const viewPath = o.viewPath ?? NOTE
  const twinPath = o.twinPath ?? viewPath
  const viewBy = o.viewBy !== undefined ? o.viewBy : 'viewer'
  const rows = {
    twin: load(o.twinBy !== undefined ? o.twinBy : viewBy, twinPath, o.twinMethod),
    write: o.write,
    view: load(viewBy, viewPath),
  }
  const ledger = (o.order ?? ['twin', 'write', 'view']).map((k, i) => ({
    origin: ORIGIN,
    ...rows[k],
    exchangeId: `${k}-load`,
    seq: i + 1,
  }))
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  const base = browserSinkCustody(ORIGIN, viewPath, loads, {
    kind: 'stored',
    writer: o.writer ?? 'low',
  })
  const twinNav = browserNavigation('nav-twin', ORIGIN, twinPath, 'twin-load')
  const sinkCustody: BrowserSinkCustody = {
    ...base,
    twin: { ...twinNav, bindingInvoked: false, witnesses: [] },
  }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody,
    premises: [],
  }
}

type Settled = CausalProofFacadeResult | ReturnType<typeof settleCausalProofRequest>
function confirmed(r: Settled): void {
  assert.ok(r.ok, JSON.stringify(r))
}
function rejected(r: Settled, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, reason, JSON.stringify(u))
}

const svgA = `/temp/${UUID_A}.svg`
const TPS: readonly { readonly id: string; readonly opts: Opts }[] = [
  { id: 'PRG POST -> 302 back to the note, distinct viewer', opts: { write: formPost('writer') } },
  {
    id: 'PRG POST -> 303 with an absolute same-origin Location',
    opts: { write: formPost('writer', { status: 303, location: `${ORIGIN}${NOTE}?saved=1` }) },
  },
  {
    id: 'PRG POST -> 302 by a credential-free anon writer, persona viewer',
    opts: { write: formPost(null), writer: 'anon' },
  },
  {
    id: 'uploaded SVG at /temp/<uuidA>.svg vs clean twin /temp/<uuidB>.svg',
    opts: { write: upload('writer'), viewPath: svgA, twinPath: `/temp/${UUID_B}.svg` },
  },
  {
    id: 'uploaded SVG via PRG, twin of another uploaded object of the same route',
    opts: {
      write: { ...upload('writer'), status: 302, responseHeaders: { location: svgA } },
      viewPath: svgA,
      twinPath: `/temp/${UUID_B}.svg`,
    },
  },
]

describe('kfix-mk-browser-prg-page: PRG stored writes and :id.<ext> page routes confirm (TPs)', () => {
  for (const tp of TPS)
    test(`TP ${tp.id}`, () => {
      const req = storedSink(tp.opts)
      confirmed(settleCausalProofRequest(req))
      const facade = kernel.evaluateCausalProof(req)
      confirmed(facade)
      if (facade.ok) assert.equal(facade.verdict.reason, 'causal_proof_confirmed')
    })
})

const FPS: readonly {
  readonly id: string
  readonly opts: Opts
  readonly code: CausalRejectCode
  readonly reason: string
}[] = [
  // FP 1: a PRG validation flash is a self-render, never a stored commit another principal sees.
  {
    id: 'PRG validation redirect re-rendered to its own writer (writer == viewer)',
    opts: { write: formPost('writer'), viewBy: 'writer' },
    code: 'causal_boundary_uncontrolled',
    reason: 'frame_is_writer_self_render',
  },
  {
    id: 'PRG write whose clean twin loaded after the write',
    opts: { write: formPost('writer'), order: ['write', 'twin', 'view'] },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_after_sink_write',
  },
  {
    id: 'PRG write viewed before it was sealed',
    opts: { write: formPost('writer'), order: ['twin', 'view', 'write'] },
    code: 'causal_boundary_uncontrolled',
    reason: 'frame_precedes_sink_write',
  },
  {
    id: 'POST -> 302 bounced to a cross-origin Location (no PRG commit)',
    opts: { write: formPost('writer', { location: 'https://sso.other.test/return' }) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_unserved',
  },
  {
    id: 'POST -> 307 (a redirect that is not Post-Redirect-Get)',
    opts: { write: formPost('writer', { status: 307 }) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_unserved',
  },
  {
    id: 'POST -> 302 without a Location header',
    opts: {
      write: { ...formPost('writer'), responseHeaders: { 'content-type': 'text/html' } },
    },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_unserved',
  },
  {
    id: 'a read (GET -> 302) carrying the nonce is never a committed write',
    opts: { write: formPost('writer', { method: 'GET' }) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_unserved',
  },
  // FP 2: another extension, directory or method is another page: its silence controls nothing.
  {
    id: 'clean twin of another extension (/temp/<uuidB>.png)',
    opts: { write: formPost('writer'), viewPath: svgA, twinPath: `/temp/${UUID_B}.png` },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_same_page',
  },
  {
    id: 'clean twin of another directory (/other/<uuidB>.svg)',
    opts: { write: formPost('writer'), viewPath: svgA, twinPath: `/other/${UUID_B}.svg` },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_same_page',
  },
  {
    id: 'clean twin of a literal file of the same directory (/temp/logo.svg)',
    opts: { write: upload('writer'), viewPath: svgA, twinPath: '/temp/logo.svg' },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_same_page',
  },
  {
    id: 'clean twin with another HTTP method on the same route',
    opts: { write: upload('writer'), viewPath: svgA, twinMethod: 'POST' },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_same_page',
  },
]

describe('kfix-mk-browser-prg-page: one-fact FP twins reject (strict 0.0% FP)', () => {
  for (const fp of FPS)
    test(`FP ${fp.id}`, () => {
      const req = storedSink(fp.opts)
      rejected(settleCausalProofRequest(req), fp.code, fp.reason)
      assert.equal(kernel.evaluateCausalProof(req).ok, false)
    })
})

const CASE = 'r305-kfix-mk-browser-prg-page-fp'
describe(`R3-05: ${CASE} corpus sealer pins`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalSealerPins: readonly {
      readonly id: string
      readonly side: 'tp' | 'fp'
      readonly request: CausalProofRequest
      readonly expected: {
        readonly confirmed: boolean
        readonly rejectCode?: CausalRejectCode
        readonly reason?: string
      }
    }[]
  }
  test('the case is a rejecting FP pin covering the browser_sink effect', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes('src/server/kernel/causal/effects/browser-sink-effect.ts'),
    )
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp'))
    assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
  })
  for (const pin of corpus.causalSealerPins)
    test(`${pin.side} ${pin.id}`, () => {
      const r = kernel.evaluateCausalProof(pin.request)
      assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
      if (pin.expected.rejectCode !== undefined && pin.expected.reason !== undefined)
        rejected(r, pin.expected.rejectCode, pin.expected.reason)
    })
})
