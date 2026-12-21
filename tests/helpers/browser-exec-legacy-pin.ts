/**
 * P2-2B-3: the retired `oracles/browser-exec.ts` corpus pins (`c13Pins` / `k5BrowserPins` / `c56CompactPins`,
 * `oracle: 'browser_exec'`) judged by the causal microkernel. Each recorded legacy input (Playwright navigations, host
 * mint, planting write) is translated into the sealed `browser_exec` request the prove host's producer would arm
 * (`prove-causal-browser-exec-producer.ts`): a SYNTHETIC sealed ledger (labelled: test fill, never a recorded run) of
 * the clean twin's WireTap document load, the planting write and the probe's top-level load, each carrying its actor's
 * broker wire-auth custody (credential context -> session atom, persona -> persona binding), plus the navigations'
 * sink custody verbatim. Custody the host producer would never arm (no twin document, a run-foreign nonce, an
 * unsupported class, a probe whose top document is not its page, a stored round without a write) stays `unarmed`.
 * Two host facts the legacy input left implicit are applied exactly as the live host records them: the attestor keeps
 * at most `maxCallbackTuples` executing-context tuples (the rest count in `omitted`), and a clean twin rendered by the
 * probe's own persona rides the viewer's session (the legacy twin rule was persona equality).
 * The translation only ever credits the evidence: every FP pin must still reject and every TP pin still confirm.
 */
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../src/server/core/ports/kernel-host-ports.ts'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../src/server/kernel/causal/adapters/browser-exec-parity.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../../src/server/core/budgets/run-safety-budgets-witness.ts'
import { pageOfHttpUrl, pageRoute } from '../../src/server/kernel/support/browser-page-route.ts'
import type { RawFactExchangeInput } from '../../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../../src/server/kernel/index.ts'

/** One retired legacy corpus pin (its recorded input is untyped JSON: malformed custody stays malformed). */
export interface LegacyBrowserPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly input: Record<string, unknown>
  readonly expected: { readonly confirmed: boolean; readonly reasonCode?: string }
}

export type LegacyPinArming =
  | { readonly kind: 'unarmed'; readonly reason: string }
  | { readonly kind: 'armed'; readonly request: CausalProofRequest }

type Rec = Record<string, unknown>
const rec = (v: unknown): Rec => (typeof v === 'object' && v !== null ? (v as Rec) : {})
const str = (v: unknown): string | null => (typeof v === 'string' && v !== '' ? v : null)
const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
const unarmed = (reason: string): LegacyPinArming => ({ kind: 'unarmed', reason })

/** Broker custody of a legacy actor: its credential context is the session atom, its persona the vault binding. */
function custodyOf(
  context: string | null,
  persona: string | null,
): RawFactExchangeInput['wireAuthCustody'] {
  const atoms: WireCredentialAtom[] =
    context === null ? [] : [{ carrier: 'cookie', name: 'sid', valueHmac: hmac(context) }]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      persona === null || atoms.length === 0
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: persona, atomHmacs: atoms.map(a => a.valueHmac) },
  }
  return { kind: 'projected', custody }
}
const cookie = (context: string | null): Record<string, string> =>
  context === null ? {} : { cookie: `sid=${context}` }

type Row = Omit<RawFactExchangeInput, 'seq'>
function load(id: string, url: URL, status: number, nav: Rec): Row {
  const context = str(nav['browserContextId'])
  return {
    exchangeId: id,
    origin: url.origin,
    method: 'GET',
    pathAndQuery: `${url.pathname}${url.search}`,
    requestHeaders: { ...cookie(context), accept: 'text/html' },
    wireAuthCustody: custodyOf(context, str(nav['persona'])),
    status,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '<!doctype html><html><body><main>page</main></body></html>',
  }
}

/** The attestor's recording of a tuple list: past its ceiling a verified callback keeps counting, tuple-less. */
function attestorContexts(ctx: unknown): BrowserNavigation['executingContexts'] {
  const c = rec(ctx)
  const tuples = c['tuples']
  const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples
  if (!Array.isArray(tuples) || tuples.length <= ceiling || typeof c['omitted'] !== 'number')
    return ctx as BrowserNavigation['executingContexts']
  return { tuples: tuples.slice(0, ceiling), omitted: c['omitted'] + tuples.length - ceiling }
}

/** A legacy navigation's sink custody on its sealed load (a witness the recorder marked un-invoked never attests). */
function navigationOf(nav: Rec, frameLoad: string): BrowserNavigation {
  const witnesses = Array.isArray(nav['witnesses']) ? (nav['witnesses'] as unknown[]) : []
  return {
    ...(nav as unknown as BrowserNavigation),
    frameLoad,
    witnesses: witnesses.filter(w => rec(w)['bindingInvoked'] === true) as never,
    executingContexts: attestorContexts(nav['executingContexts']),
  }
}

const VULN_CLASSES = ['xss_stored', 'xss_reflected', 'xss_dom']

/** Translate one legacy `browser_exec` pin input into the sealed causal request the host producer would arm. */
export function legacyBrowserPinRequest(input: Rec): LegacyPinArming {
  const cls = input['vulnClass']
  if (typeof cls !== 'string' || !VULN_CLASSES.includes(cls)) return unarmed('unsupported_class')
  const mint = rec(input['sinkNonce'])
  const nonce = mint['nonce']
  if (typeof nonce !== 'string' || mint['runId'] !== input['runId'])
    return unarmed('nonce_not_run_mint')
  const target = pageOfHttpUrl(String(input['targetOrigin']))?.origin ?? null
  const probe = rec(input['probe'])
  const probePage = pageOfHttpUrl(`${String(probe['origin'])}${String(probe['pathTemplate'])}`)
  if (target === null || probePage === null || probePage.origin !== target)
    return unarmed('probe_off_target')
  // The probe's top-level load: its recorded WireTap document (an `about:srcdoc` frame inherits it), else its page.
  const top = rec(probe['documentLoad'])
  const tuples = rec(probe['executingContexts'])['tuples']
  const srcdoc = Array.isArray(tuples) && tuples.some(t => rec(t)['frameUrl'] === 'about:srcdoc')
  const topUrl = typeof top['finalUrl'] === 'string' ? top['finalUrl'] : null
  if (topUrl === null && srcdoc) return unarmed('probe_document_unattested')
  const topPage = topUrl === null ? probePage : pageOfHttpUrl(topUrl)
  if (topPage?.origin !== probePage.origin || topPage.pathTemplate !== probePage.pathTemplate)
    return unarmed('probe_document_off_page')
  const probeUrl = new URL(topUrl ?? `${probePage.origin}${String(probe['pathTemplate'])}`)
  if (probe['carriesNonce'] === true) probeUrl.searchParams.set('q', nonce)
  // The clean twin's recorded WireTap document load (none recorded: nothing seals it).
  const twin = input['cleanTwin']
  if (typeof twin !== 'object' || twin === null) return unarmed('clean_twin_missing')
  const t = rec(twin)
  const doc = rec(t['documentLoad'])
  const status = doc['status']
  const twinPage = typeof doc['finalUrl'] === 'string' ? pageOfHttpUrl(doc['finalUrl']) : null
  if (twinPage === null || typeof status !== 'number' || !Number.isInteger(status))
    return unarmed('twin_document_unattested')
  const navPage = pageOfHttpUrl(`${String(t['origin'])}${String(t['pathTemplate'])}`)
  if (
    navPage?.origin !== twinPage.origin ||
    pageRoute(navPage.pathTemplate) !== twinPage.pathTemplate
  )
    return unarmed('twin_navigation_off_document')
  // The legacy twin rule was persona equality: a twin of the probe's own persona rides the viewer's session.
  const viewer = str(probe['persona'])
  const twinActor = viewer !== null && str(t['persona']) === viewer ? probe : t
  const twinRow = load('twin-load', new URL(String(doc['finalUrl'])), status, twinActor)
  const probeRow = load('probe-load', probeUrl, 200, probe)
  const minted = mint['mintedByHost']
  const sinkMint = {
    nonce,
    // A default-tier nonce is the prove host's own mint (every production mint); a compact one only when attested.
    mintedByHost: minted === undefined ? nonce.length >= 22 : minted === true,
  }
  const custody = (execution: BrowserSinkCustody['execution']): BrowserSinkCustody => ({
    mint: sinkMint,
    execution,
    probe: navigationOf(probe, 'probe-load'),
    twin: navigationOf(t, 'twin-load'),
  })
  const sealed = (rows: readonly Row[]): RawFactExchangeInput[] =>
    rows.map((r, i) => ({ ...r, seq: i + 1, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }))
  const arms = { probe: 'probe-load', controlTwin: 'twin-load', premises: [] }
  if (cls !== 'xss_stored') {
    const sinkCustody = custody({ kind: cls === 'xss_dom' ? 'dom' : 'reflected' })
    const ledger = sealed([twinRow, probeRow])
    const request = {
      family: 'browser_exec',
      delivery: 'direct_navigation',
      ledger,
      ...arms,
      sinkCustody,
    } as const
    return { kind: 'armed', request }
  }
  const write = input['write']
  if (typeof write !== 'object' || write === null) return unarmed('stored_write_missing')
  const w = rec(write)
  const writer = (w['writerPrivilege'] ?? 'undeclared') as 'low'
  const anon = writer === ('anon' as string)
  const writeContext = anon ? null : str(w['browserContextId'])
  const writeRow: Row = {
    exchangeId: String(w['exchangeId']),
    origin: target,
    method: 'POST',
    pathAndQuery: `${probePage.pathTemplate}/comments`,
    requestHeaders: { ...cookie(writeContext), 'content-type': 'application/json' },
    wireAuthCustody: custodyOf(writeContext, anon ? null : str(w['persona'])),
    requestBody: JSON.stringify({ body: nonce }),
    status: 201,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"c-1"}',
  }
  // Host order: the twin first, then the write and the probe as recorded (a render before the write stays before it).
  const viewAfterWrite = Number(probe['startedAtMs']) >= Number(w['completedAtMs'])
  const ledger = sealed(
    viewAfterWrite ? [twinRow, writeRow, probeRow] : [twinRow, probeRow, writeRow],
  )
  const sinkCustody = custody({ kind: 'stored', writer })
  const delivery = 'authorized_stored_write'
  const request = {
    family: 'browser_exec',
    delivery,
    ledger,
    write: writeRow.exchangeId,
    ...arms,
    sinkCustody,
  } as const
  return { kind: 'armed', request }
}

const kernel = createKernel()

/** The causal verdict of a translated legacy pin (`unarmed`: the host producer never arms it, so it never confirms). */
export function judgeLegacyBrowserPin(input: Rec): {
  readonly confirmed: boolean
  readonly result: CausalProofFacadeResult | LegacyPinArming
} {
  const arming = legacyBrowserPinRequest(input)
  if (arming.kind === 'unarmed') return { confirmed: false, result: arming }
  const result = kernel.evaluateCausalProof(arming.request)
  return { confirmed: result.ok, result }
}

/**
 * A translated pin's verdict as `{ confirmed, reasonCode }`: the kernel's typed reason of a miss (an obligation's need
 * code, else the gate / leaf reason, exactly as the settlement relays it), or `unarmed:<reason>` for custody the host
 * producer never arms.
 */
export function judgeLegacyBrowserVerdict(input: Rec): {
  readonly confirmed: boolean
  readonly reasonCode?: string
} {
  const { confirmed, result } = judgeLegacyBrowserPin(input)
  if ('kind' in result)
    return {
      confirmed,
      reasonCode: result.kind === 'unarmed' ? `unarmed:${result.reason}` : 'armed',
    }
  if (result.ok) return { confirmed }
  const u = result.unsat
  return { confirmed, reasonCode: 'cause' in u ? u.code : u.reason }
}
