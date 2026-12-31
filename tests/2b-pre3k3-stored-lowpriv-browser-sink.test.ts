/**
 * @kernel
 * P2-2B-Pre-3k3: an authorized low-privilege / anonymous stored write executed by a DISTINCT viewer confirms through
 * the causal microkernel. A `browser_exec` request tagged `delivery: 'authorized_stored_write'` settles
 * (`settleCausalProofRequest` and the `kernel.evaluateCausalProof` facade) as the self-controlled `browser_sink` leaf:
 * the writer's own sealed, served write planted the host-minted sink nonce, the viewer's later sealed page load executed
 * it, and the viewer's silent clean twin of the same page (before the write) stayed quiet. No boundary claim
 * (`writerOutranked`) is needed: the second principal is the boundary. Every FP pin is a one-fact twin of a confirming
 * TP and rejects with its typed reason (strict 0.0% FP): writer === viewer, a privileged / undeclared writer, a fired /
 * uninstalled clean twin, an opaque / srcdoc / off-page frame, and a missing / mismatched / unminted sink nonce.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CausalRejectCode,
} from '../src/server/kernel/index.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import { causalKisVerdictOf } from '../src/server/verify/replay/kis-causal-capsule.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/notes/n-1'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac

/** A principal's wire: `sid` cookie session; broker custody binds the vault persona `persona` (default: the session). */
interface Who {
  readonly sid: string
  readonly persona?: string | null
}
const viewer: Who = { sid: 'viewer' }
const writer: Who = { sid: 'writer' }

/** Broker wire-auth custody of `who` (`null`: an anonymous, credential-free hop). */
function custodyOf(who: Who | null): Raw['wireAuthCustody'] {
  const atoms: WireCredentialAtom[] =
    who === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(who.sid) }]
  const persona = who === null ? null : who.persona === undefined ? who.sid : who.persona
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      persona === null
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: persona, atomHmacs: atoms.map(a => a.valueHmac) },
  }
  return { kind: 'projected', custody }
}
const plane = (who: Who | null): Record<string, string> =>
  who === null ? {} : { cookie: `sid=${who.sid}` }

/** `who`'s page load of the note (the viewer's clean twin, or the executing view). */
const view = (who: Who | null, pathAndQuery = PAGE): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: { ...plane(who), accept: 'text/html' },
  wireAuthCustody: custodyOf(who),
  status: 200,
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: '<!doctype html><html><body><main>note</main></body></html>',
})
/** `who`'s own authorized comment on the note (it plants `planted`, the host sink nonce by default). */
const comment = (who: Who | null, planted = SINK_NONCE, status = 201): Raw => ({
  method: 'POST',
  pathAndQuery: `${PAGE}/comments`,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  wireAuthCustody: custodyOf(who),
  requestBody: JSON.stringify({ body: planted }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: status < 300 ? '{"id":"c-1"}' : '{"error":"denied"}',
})

type Writer = 'low' | 'anon' | 'privileged' | 'undeclared'
interface Opts {
  readonly writer?: Writer
  /** The writer's wire (default: `writer`; an `anon` writer is credential-free). */
  readonly writeBy?: Who | null
  readonly viewBy?: Who | null
  readonly twinBy?: Who | null
  readonly write?: Raw
  readonly probeLoad?: Raw
  readonly twinLoad?: Raw
  /** Host order of the three sealed rows (default: twin, write, view). */
  readonly order?: readonly ('twin' | 'write' | 'view')[]
  readonly custody?: (c: BrowserSinkCustody) => BrowserSinkCustody
  readonly writeId?: string
}

/** The confirming request: the viewer's twin load, the writer's authorized comment, the viewer's executing load. */
function storedLowPriv(o: Opts = {}): CausalProofRequest {
  const kind = o.writer ?? 'low'
  const writeBy = o.writeBy !== undefined ? o.writeBy : kind === 'anon' ? null : writer
  const viewBy = o.viewBy !== undefined ? o.viewBy : viewer
  const rows = {
    twin: o.twinLoad ?? view(o.twinBy !== undefined ? o.twinBy : viewBy),
    write: o.write ?? comment(writeBy),
    view: o.probeLoad ?? view(viewBy),
  }
  const ledger = (o.order ?? ['twin', 'write', 'view']).map((k, i) => ({
    origin: ORIGIN,
    ...rows[k],
    exchangeId: `${k}-load`,
    seq: i + 1,
  }))
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  const custody = browserSinkCustody(ORIGIN, PAGE, loads, { kind: 'stored', writer: kind })
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger,
    write: o.writeId ?? 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: (o.custody ?? (c => c))(custody),
    premises: [],
  }
}

const probeNav =
  (f: (n: BrowserNavigation) => BrowserNavigation) =>
  (c: BrowserSinkCustody): BrowserSinkCustody => ({ ...c, probe: f(c.probe) })
const twinNav =
  (f: (n: BrowserNavigation) => BrowserNavigation) =>
  (c: BrowserSinkCustody): BrowserSinkCustody => ({ ...c, twin: f(c.twin) })
const contexts = (frameUrl: string, runtimeOrigin: string) =>
  probeNav(n => ({
    ...n,
    executingContexts: { tuples: [{ frameUrl, runtimeOrigin }], omitted: 0 },
  }))

type Settled = CausalProofFacadeResult | ReturnType<typeof settleCausalProofRequest>
function rejected(r: Settled, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, reason, JSON.stringify(u))
}

describe('browser_exec authorized_stored_write: low / anon writer, distinct viewer (TPs)', () => {
  for (const writerKind of ['low', 'anon'] as const)
    test(`TP ${writerKind} writer: settleCausalProofRequest discharges the browser_sink leaf`, () => {
      const req = storedLowPriv({ writer: writerKind })
      const r = settleCausalProofRequest(req)
      assert.ok(r.ok, JSON.stringify(r))
      assert.equal(r.family, 'browser_exec')
      assert.deepEqual(r.evidence, {
        effect: 'browser_sink',
        entropyBits: SINK_NONCE.length * 6,
        premises: [],
      })
      const facade = kernel.evaluateCausalProof(req)
      assert.ok(facade.ok, JSON.stringify(facade))
      assert.equal(facade.verdict.reason, 'causal_proof_confirmed')
      // KIS capture -> sanitize -> JSON -> parse -> replay through the unchanged kernel.
      const snap = sanitizeKernelInputSnapshot(
        captureCausalProofSnapshot(req, facade, { opId: 'op-1' }),
      )
      const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
      assert.ok(parsed, 'the persisted capsule passes its structural gate')
      const replay = evaluateSnapshot(parsed)
      assert.ok(replay)
      assert.deepEqual(
        { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
        causalKisVerdictOf(facade),
      )
    })
})

/** One-fact FP twins of the TPs: each must reject with its typed reason (strict 0.0% FP). */
const FP_PINS: readonly {
  readonly id: string
  readonly opts: Opts
  readonly code: CausalRejectCode
  readonly reason: string
}[] = [
  // (a) writer === viewer
  {
    id: 'a: the writer views its own stored write (self-XSS)',
    opts: { viewBy: writer, twinBy: writer },
    code: 'causal_boundary_uncontrolled',
    reason: 'frame_is_writer_self_render',
  },
  {
    id: 'a: a second session of the writer persona views it (atoms disjoint, one persona)',
    opts: {
      viewBy: { sid: 'writer-tab-2', persona: 'writer' },
      twinBy: { sid: 'writer-tab-2', persona: 'writer' },
    },
    code: 'causal_boundary_uncontrolled',
    reason: 'frame_is_writer_self_render',
  },
  // R3-05 P0 e8df76ae8b: a credentialed writer whose persona the broker never attested is indistinguishable on the
  // sealed wire from a second session of the viewer's own account (disjoint atoms, one principal): fail closed.
  {
    id: 'a: a persona-unbound credentialed writer viewed by a persona-bound session (writer may be the viewer)',
    opts: { writeBy: { sid: 'viewer-tab-2', persona: null } },
    code: 'causal_boundary_uncontrolled',
    reason: 'writer_viewer_persona_unattested',
  },
  {
    id: 'a: a persona-unbound credentialed writer viewed by a persona-unbound session',
    opts: {
      writeBy: { sid: 'viewer-tab-2', persona: null },
      viewBy: { sid: 'viewer', persona: null },
    },
    code: 'causal_boundary_uncontrolled',
    reason: 'writer_viewer_persona_unattested',
  },
  {
    id: 'a: a persona-bound writer viewed by a persona-unbound session',
    opts: { viewBy: { sid: 'viewer', persona: null } },
    code: 'causal_boundary_uncontrolled',
    reason: 'writer_viewer_persona_unattested',
  },
  {
    id: 'a: an anon writer viewed by an anonymous viewer (no second principal)',
    opts: { writer: 'anon', viewBy: null },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_viewer',
  },
  {
    id: 'a: an anon writer viewed by a credentialed but persona-unbound session',
    opts: { writer: 'anon', viewBy: { sid: 'ghost', persona: null } },
    code: 'causal_boundary_uncontrolled',
    reason: 'viewer_not_attested_persona',
  },
  {
    id: 'a: the clean twin is another principal, never the viewer',
    opts: { twinBy: { sid: 'bystander' } },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_not_viewer',
  },
  // (b) / (c) writer privilege
  {
    id: 'b: a privileged writer authors markup by design',
    opts: { writer: 'privileged' },
    code: 'causal_boundary_uncontrolled',
    reason: 'xss_stored_privileged_writer',
  },
  {
    id: 'c: an undeclared writer privilege',
    opts: { writer: 'undeclared' },
    code: 'causal_boundary_uncontrolled',
    reason: 'xss_stored_writer_undeclared',
  },
  {
    id: 'c: a replayed unknown writer privilege reads as undeclared',
    opts: {
      custody: c => ({ ...c, execution: { kind: 'stored', writer: 'admin' as 'low' } }),
    },
    code: 'causal_boundary_uncontrolled',
    reason: 'xss_stored_writer_undeclared',
  },
  {
    id: 'c: an anon writer whose write carried credentials',
    opts: { writer: 'anon', writeBy: writer },
    code: 'causal_boundary_uncontrolled',
    reason: 'anon_writer_credentialed',
  },
  // (d) clean twin
  {
    id: 'd: the clean twin fired',
    opts: {
      custody: c => ({
        ...c,
        twin: { ...c.twin, bindingInvoked: true, witnesses: c.probe.witnesses },
      }),
    },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_fired',
  },
  {
    id: 'd: the clean twin never installed the binding',
    opts: { custody: twinNav(n => ({ ...n, bindingInstalled: false })) },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_binding_absent',
  },
  {
    id: 'd: the clean twin is bound to another load than the cited twin',
    opts: { custody: twinNav(n => ({ ...n, frameLoad: 'write-load' })) },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_load_unbound',
  },
  {
    id: 'd: the clean twin loaded after the write (it would render the payload)',
    opts: { order: ['write', 'twin', 'view'] },
    code: 'causal_boundary_uncontrolled',
    reason: 'clean_twin_after_sink_write',
  },
  {
    id: 'd: the executing view loaded before the write',
    opts: { order: ['twin', 'view', 'write'] },
    code: 'causal_boundary_uncontrolled',
    reason: 'frame_precedes_sink_write',
  },
  // (e) executing frame
  {
    id: 'e: a sandboxed about:srcdoc frame runs opaque ("null")',
    opts: { custody: contexts('about:srcdoc', 'null') },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_origin_mismatch',
  },
  {
    id: 'e: an opaque runtime origin on the page frame',
    opts: { custody: contexts(`${ORIGIN}${PAGE}`, 'null') },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_origin_mismatch',
  },
  {
    id: 'e: an off-page same-origin frame executed',
    opts: { custody: contexts(`${ORIGIN}/widgets/embed`, ORIGIN) },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_frame_off_page',
  },
  {
    id: 'e: a cross-origin child frame executed',
    opts: { custody: contexts('https://cdn.example.test/notes/n-1', 'https://cdn.example.test') },
    code: 'causal_effect_unwitnessed',
    reason: 'executing_context_origin_mismatch',
  },
  // (f) sink nonce custody
  {
    id: 'f: the sealed write never carried the sink nonce',
    opts: { write: comment(writer, 'plain text comment') },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_lacks_sink_nonce',
  },
  {
    id: 'f: the witness fired a different nonce',
    opts: {
      custody: probeNav(n => ({
        ...n,
        witnesses: n.witnesses.map(w => ({ ...w, nonce: 'Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2' })),
      })),
    },
    code: 'causal_effect_unwitnessed',
    reason: 'witness_nonce_mismatch',
  },
  {
    id: 'f: a default-tier nonce the host never minted',
    opts: { custody: c => ({ ...c, mint: { ...c.mint, mintedByHost: false } }) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_nonce_not_host_minted',
  },
  {
    id: 'f: the executing view itself carried the nonce (reflection, not storage)',
    opts: { probeLoad: view(viewer, `${PAGE}?c=${SINK_NONCE}`) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_render_carries_payload',
  },
  {
    id: 'f: the host flags the view navigation as carrying the payload',
    opts: { custody: probeNav(n => ({ ...n, carriesNonce: true })) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_render_carries_payload',
  },
  // write custody
  {
    id: 'the write was denied (nothing stored)',
    opts: { write: comment(writer, SINK_NONCE, 403) },
    code: 'causal_effect_unwitnessed',
    reason: 'stored_write_unserved',
  },
  {
    id: 'a reflected custody cited with a stored write',
    opts: { custody: c => ({ ...c, execution: { kind: 'reflected' } }) },
    code: 'causal_spec_malformed',
    reason: 'execution_write_mismatch',
  },
]

describe('browser_exec authorized_stored_write: one-fact FP twins reject (strict 0.0% FP)', () => {
  for (const pin of FP_PINS)
    test(`FP ${pin.id}`, () => {
      const req = storedLowPriv(pin.opts)
      rejected(settleCausalProofRequest(req), pin.code, pin.reason)
      const facade = kernel.evaluateCausalProof(req)
      assert.equal(facade.ok, false, JSON.stringify(facade))
    })

  test('FP the write cites the executing view itself, or an exchange the ledger never sealed', () => {
    for (const writeId of ['view-load', 'twin-load', 'nope']) {
      const r = settleCausalProofRequest(storedLowPriv({ writeId }))
      assert.equal(r.ok, false, `${writeId}: ${JSON.stringify(r)}`)
      if (!r.ok) assert.equal(r.rejectCode, 'causal_spec_malformed')
    }
  })

  test('FP a stored custody on direct_navigation still names the missing write', () => {
    const req = storedLowPriv()
    if (req.family !== 'browser_exec' || req.delivery !== 'authorized_stored_write') throw 0
    const { write: _write, ...rest } = req
    const r = settleCausalProofRequest({ ...rest, delivery: 'direct_navigation' })
    rejected(r, 'causal_spec_malformed', 'execution_write_mismatch')
  })
})

describe('browser_exec authorized_stored_write: writer distinctness reads the sealed wire, never the label', () => {
  test('TP a declared low writer whose write the broker attests credential-free (viewer: a persona)', () => {
    const r = settleCausalProofRequest(storedLowPriv({ writer: 'low', writeBy: null }))
    assert.ok(r.ok, JSON.stringify(r))
  })

  test('FP a declared low credential-free writer viewed by a persona-unbound session', () => {
    const req = storedLowPriv({
      writer: 'low',
      writeBy: null,
      viewBy: { sid: 'ghost', persona: null },
    })
    rejected(
      settleCausalProofRequest(req),
      'causal_boundary_uncontrolled',
      'viewer_not_attested_persona',
    )
  })
})

/** `row` with one field of its projected broker custody changed. */
function withCustody(row: Raw, change: Partial<HostWireAuthCustody>): Raw {
  const plane = row.wireAuthCustody
  assert.ok(plane?.kind === 'projected')
  return {
    ...row,
    wireAuthCustody: { kind: 'projected', custody: { ...plane.custody, ...change } },
  }
}
const unattested = (row: Raw): Raw => ({
  ...row,
  wireAuthCustody: { kind: 'unprojected', reason: 'broker_unprojected' },
})
const ablated = (row: Raw): Raw =>
  withCustody(row, { livenessAblatedAtomHmac: hmac('withheld-session') })

describe("W1-K2: a broker-attested credential-free visitor executes a low persona writer's stored write", () => {
  /** The confirming round; every FP below changes one fact of it. */
  const VISITOR: Opts = { viewBy: null }

  test('TP attested low writer, credential-free twin and view in sealed order', () => {
    const req = storedLowPriv(VISITOR)
    const r = settleCausalProofRequest(req)
    assert.ok(r.ok, JSON.stringify(r))
    const facade = kernel.evaluateCausalProof(req)
    assert.ok(facade.ok, JSON.stringify(facade))
    assert.equal(facade.verdict.reason, 'causal_proof_confirmed')
  })

  const PINS: readonly (readonly [string, Opts, CausalRejectCode, string])[] = [
    [
      'an anonymous writer (the visitor may be the writer)',
      { writer: 'anon' },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a declared low writer whose write carried no credential',
      { writeBy: null },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a persona-unbound credentialed writer',
      { writeBy: { sid: 'ghost', persona: null } },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a writer hop the broker never attested',
      { write: unattested(comment(writer)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a writer hop with a withheld session credential',
      { write: ablated(comment(writer)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a privileged writer',
      { writer: 'privileged' },
      'causal_boundary_uncontrolled',
      'xss_stored_privileged_writer',
    ],
    [
      'an undeclared writer',
      { writer: 'undeclared' },
      'causal_boundary_uncontrolled',
      'xss_stored_writer_undeclared',
    ],
    [
      'a view the broker never attested',
      { probeLoad: unattested(view(null)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a view stripped of its session credential',
      { probeLoad: ablated(view(null)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a view riding a persona-unbound cookie',
      { probeLoad: view({ sid: 'ghost', persona: null }) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a credentialed clean twin beside a credential-free view',
      { twinBy: viewer },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a clean twin the broker never attested',
      { twinLoad: unattested(view(null)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a clean twin stripped of its session credential',
      { twinLoad: ablated(view(null)) },
      'causal_boundary_uncontrolled',
      'clean_twin_not_viewer',
    ],
    [
      'a fired clean twin',
      {
        custody: c => ({
          ...c,
          twin: { ...c.twin, bindingInvoked: true, witnesses: c.probe.witnesses },
        }),
      },
      'causal_boundary_uncontrolled',
      'clean_twin_fired',
    ],
    [
      'a clean twin loaded after the write',
      { order: ['write', 'twin', 'view'] },
      'causal_boundary_uncontrolled',
      'clean_twin_after_sink_write',
    ],
    [
      'a view loaded before the write',
      { order: ['twin', 'view', 'write'] },
      'causal_boundary_uncontrolled',
      'frame_precedes_sink_write',
    ],
    [
      'a view whose own request carried the nonce',
      { probeLoad: view(null, `${PAGE}?c=${SINK_NONCE}`) },
      'causal_effect_unwitnessed',
      'stored_render_carries_payload',
    ],
  ]
  const [UNCONTROLLED, UNPROVEN] = [
    'causal_boundary_uncontrolled',
    'clean_twin_not_viewer',
  ] as const
  /** `row` with extra recorded request headers its broker custody never projected. */
  const sent = (row: Raw, headers: Record<string, string>): Raw => ({
    ...row,
    requestHeaders: { ...row.requestHeaders, ...headers },
  })
  const atom = (carrier: WireCredentialAtom['carrier'], name: string, value: string) => ({
    carrier,
    name,
    valueHmac: hmac(value),
  })
  const SID = atom('cookie', 'sid', 'writer')
  const bound = (...values: string[]): Partial<HostWireAuthCustody> => ({
    hostPersonaBinding: {
      kind: 'persona',
      personaHandle: 'writer',
      atomHmacs: values.map(hmac),
    },
  })
  const write = comment(writer)
  const mixed = (...atoms: WireCredentialAtom[]) =>
    withCustody(write, { wireCredentialAtoms: [SID, ...atoms], ...bound('writer') })

  /** The write rode a credential beside its persona's own: who authored it is unproven. */
  const IMPURE_WRITES: readonly (readonly [string, Raw])[] = [
    ['a non-vault Authorization atom', mixed(atom('header', 'authorization', 'admin'))],
    ['a jar-only cookie atom', mixed(atom('cookie', 'remember', 'admin'))],
    ['a non-vault query atom', mixed(atom('query', 'token', 'admin'))],
    [
      'a repeated cookie slot, both vault values',
      withCustody(write, {
        wireCredentialAtoms: [SID, atom('cookie', 'sid', 'other')],
        ...bound('writer', 'other'),
      }),
    ],
    ['a recorded Authorization no atom names', sent(write, { authorization: 'Bearer admin' })],
    ['a recorded private-token no atom names', sent(write, { 'private-token': 'admin' })],
    ['a recorded cookie no atom names', sent(write, { cookie: 'sid=writer; remember=admin' })],
    ['a recorded nameless cookie pair', sent(write, { cookie: 'sid=writer; admin-session' })],
    ['a recorded repeated cookie', sent(write, { cookie: 'sid=writer; sid=other' })],
    ['an attested header no atom names', { ...write, attestedAuthHeaders: ['x-session'] }],
  ]
  for (const [name, row] of IMPURE_WRITES)
    test(`FP a persona write carrying ${name}`, () => {
      rejected(
        settleCausalProofRequest(storedLowPriv({ ...VISITOR, write: row })),
        UNCONTROLLED,
        UNPROVEN,
      )
      // The same write opposite an attested persona viewer is no proven writer either.
      assert.equal(kernel.evaluateCausalProof(storedLowPriv({ write: row })).ok, false)
    })

  test('TP a write whose recorded credentials are all its vault atoms, or a redaction stand-in', () => {
    const both = withCustody(write, {
      wireCredentialAtoms: [SID, atom('header', 'authorization', 'writer-jwt')],
      ...bound('writer', 'writer-jwt'),
    })
    for (const row of [
      { ...sent(both, { authorization: 'Bearer w' }), attestedAuthHeaders: ['authorization'] },
      sent(write, { cookie: '[redacted]' }),
      { ...write, attestedAuthHeaders: ['cookie'] },
    ]) {
      const r = settleCausalProofRequest(storedLowPriv({ ...VISITOR, write: row }))
      assert.ok(r.ok, JSON.stringify(r))
    }
  })

  /** Empty atoms, yet another plane of the hop names a credential or a principal. */
  const SIGNED_IN: readonly (readonly [string, (row: Raw) => Raw])[] = [
    ['a nameless cookie', r => sent(r, { cookie: 'opaque-session' })],
    ['a named cookie', r => sent(r, { cookie: 'sid=writer' })],
    ['a private-token header', r => sent(r, { 'private-token': 'secret' })],
    ['an x-api-key header', r => sent(r, { 'x-api-key': 'secret' })],
    ['an Authorization header', r => sent(r, { authorization: 'Bearer secret' })],
    ['a scrubbed attested header', r => ({ ...r, attestedAuthHeaders: ['x-session'] })],
    ['a persona actor label', r => ({ ...r, actorPersona: 'writer' })],
  ]
  for (const [name, change] of SIGNED_IN)
    test(`FP a view, a clean twin or both carrying ${name}`, () => {
      const row = change(view(null))
      for (const loads of [
        { probeLoad: row },
        { twinLoad: row },
        { probeLoad: row, twinLoad: row },
      ])
        assert.equal(
          kernel.evaluateCausalProof(storedLowPriv({ ...VISITOR, ...loads })).ok,
          false,
          JSON.stringify(Object.keys(loads)),
        )
      // An anonymous write showing the same is no credential-free write (the viewer may be its author).
      const anon = storedLowPriv({ writer: 'anon', write: change(comment(null)) })
      assert.equal(kernel.evaluateCausalProof(anon).ok, false)
    })

  test('TP hops the host labels anonymous', () => {
    const row: Raw = { ...view(null), actorPersona: 'anonymous' }
    const r = settleCausalProofRequest(storedLowPriv({ ...VISITOR, probeLoad: row, twinLoad: row }))
    assert.ok(r.ok, JSON.stringify(r))
  })

  for (const [name, opts, code, reason] of PINS)
    test(`FP ${name}`, () => {
      const req = storedLowPriv({ ...VISITOR, ...opts })
      rejected(settleCausalProofRequest(req), code, reason)
      assert.equal(kernel.evaluateCausalProof(req).ok, false)
    })
})

/** R3-05 P0 e8df76ae8b corpus pins: each sealer request replays through the kernel facade from its persisted JSON. */
for (const CASE of [
  'r305-pre3k3-persona-unbound-writer-cad0d1db9b39-fp',
  // Independent review near-misses: a persona contradiction riding a non-vault atom, one handle, an ablated hop.
  'r305-pre3k3-persona-nonvault-atom-writer-fp',
])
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
        else if (pin.expected.rejectCode !== undefined && !r.ok)
          assert.equal(r.rejectCode, pin.expected.rejectCode, JSON.stringify(r))
      })
  })
