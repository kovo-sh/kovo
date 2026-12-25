/**
 * Live-page `browser_exec` witness (`layer: verify`): the C-8 execution facts a `user.newPage()` lease auto-armed
 * (`scoped-browser-live-attest.ts`) become a round's judged `probe` navigation when the script recorded no manual
 * `kovo.browser` probe, so a stored variant input a viewer's real Playwright page rendered settles without any `?plain=1`
 * twin URL or attestation option.
 *
 *   const page = await viewer.newPage()           // auto-armed with the round's browserExecNonce
 *   await page.goto('/fixture-a/comments')        // clean URL: the variant input comes from the writer's stored write
 *
 * Selection (host-only, never a verdict): among the round's armed leases whose host binding received a verified
 * callback, a lease whose persona is a DIFFERENT principal than the planting writer's (both sides host-attested, sharing
 * no credential fingerprint with the writer's host identity or its write's wire record) with zero script-surface taint
 * is chosen; else a tainted executing lease rejects before the kernel (`browser_exec_live_witness_self_tainted`:
 * a `page.route`, a nonce-carrying URL path / query / fragment, or a nonce-carrying typed value could have delivered
 * the nonce); else a same-principal executing lease reaches the untouched kernel, which rejects it
 * (`frame_is_writer_self_render`). The clean twin is the host's pre-write render of the same
 * document by the same viewer (`capturePrewriteTwins`), never a script-supplied URL.
 */
import type { LiveNavCustody } from '../../boundary/browser/scoped-browser-live-page-types.ts'
import {
  routedWithinDocument,
  type DocumentNavigationFact,
} from '../../boundary/browser/browser-session-hydration.ts'
import type {
  LiveExecWitnessSnapshot,
  LiveScriptTaint,
} from '../../boundary/browser/scoped-browser-live-attest.ts'
import { assertNever } from '../../run-status.ts'
import { armedVisitFactsOf } from './prove-browser.ts'
import { plantingWriteOf } from './prove-browser-exec-judged-class.ts'
import {
  browserPrincipalOf,
  distinctPrincipals,
  type BrowserCredentialOf,
  type BrowserPrincipal,
} from './prove-browser-principal.ts'
import {
  prewriteTwinForProbe,
  type RoundPrewriteTwins,
} from './prove-browser-exec-twin-controls.ts'
import type {
  BrowserAttestationRecord,
  BrowserExecNonceMintRecord,
  RoundState,
} from './prove-round-state.ts'

/** One root script page of the round, bound when its first `goto` started (host clock + ledger length). */
interface LiveWitnessPage {
  readonly persona: string
  readonly custody: LiveNavCustody
  readonly startedAtMs: number
  readonly priorExchangeCount: number
}

const PAGES_OF_ROUND = new WeakMap<RoundState, LiveWitnessPage[]>()

type LiveEntry = <T>(persona: string, custody: LiveNavCustody, op: () => Promise<T>) => Promise<T>

/**
 * Wrap the round's live-entry bracket (`roundLiveEntry`) so every root script page is bound to the round's witness
 * ledger the moment its FIRST `goto` starts: only exchanges recorded before then completed before the page rendered.
 */
export function withLiveWitnessEntry(state: RoundState, inner: LiveEntry): LiveEntry {
  return (persona, custody, op) => {
    let pages = PAGES_OF_ROUND.get(state)
    if (pages === undefined) PAGES_OF_ROUND.set(state, (pages = []))
    pages.push({
      persona,
      custody,
      startedAtMs: Date.now(),
      priorExchangeCount: state.exchanges.length,
    })
    return inner(persona, custody, op)
  }
}

/** What the round's live leases supplied: a judged probe (+ host pre-write twin), a self-tainted one, or none. */
export type LiveWitnessSelection =
  | { readonly kind: 'none' }
  | { readonly kind: 'tainted'; readonly hint: string }
  | {
      readonly kind: 'witnessed'
      readonly probe: BrowserAttestationRecord
      readonly twin: BrowserAttestationRecord | null
    }

export interface LiveWitnessHost {
  /** The round's pre-write clean twins, under the nonce they were armed with (`null` = none captured). */
  readonly prewrite: RoundPrewriteTwins | null
  /** A persona's host credential identity: writer / viewer distinctness is decided on it, never on labels alone. */
  readonly credentialOf: BrowserCredentialOf
  readonly emitCounter: (name: string) => void
}

const TAINT_HINT =
  "The executing live page's own script surface could have delivered the armed nonce, so test code (not the target) " +
  'may have executed it. Plant the payload with the writer (a request or form submit on the WRITER persona), then ' +
  "open the VIEWER's page with user.newPage() + page.goto(<clean url>): no page.route, no nonce in the URL path, " +
  'query or fragment, and no nonce in any value the viewer page types.'

const taintLabel = (t: LiveScriptTaint): string => {
  switch (t.kind) {
    case 'route':
      return 'page.route handler'
    case 'url':
      return `nonce in URL ${t.part}`
    case 'typed':
      return `nonce typed via ${t.what}`
    default:
      return assertNever(t, 'LiveScriptTaint')
  }
}

/**
 * The document the execution is judged on: the last one the server had answered when the attesting callback fired, so a
 * page that later moved on is never paired with the twin of its last document. Nothing attested = the last document.
 */
function judgedDocumentOf(
  { attestation, documents }: LiveExecWitnessSnapshot,
  emitCounter: (name: string) => void,
): DocumentNavigationFact | null {
  const callback = attestation.callbacks.find(c => c.runtimeOrigin !== null)
  if (callback === undefined) return documents.at(-1) ?? null
  const ran = documents.findLast(d => d.respondedAtMs <= callback.attestedAtMs) ?? null
  // Counted, never re-homed: the kernel rejects a frame routed off its wire document (`executing_frame_off_page`).
  if (ran !== null && routedWithinDocument(ran, callback.frameUrl))
    emitCounter('coding_prove.browser_live_witness.executed_on_same_document_route')
  return ran
}

/** The live lease as a host-attested navigation record of `slot` (its host C-8 facts, never script-supplied). */
function liveRecordOf(
  state: RoundState,
  page: LiveWitnessPage,
  index: number,
  snap: LiveExecWitnessSnapshot,
  emitCounter: (name: string) => void,
): BrowserAttestationRecord | null {
  const urls = snap.committedUrls.length > 0 ? snap.committedUrls : [snap.finalUrl ?? '']
  const [first, ...rest] = urls
  if (first === undefined || !URL.canParse(first)) return null
  const document = judgedDocumentOf(snap, emitCounter)
  const facts = armedVisitFactsOf(
    {
      c8Attested: snap.attestation.verified,
      c8Attestation: snap.attestation,
      domHtml: snap.domHtml ?? '',
      ...(document === null ? {} : { documentLoad: document.wire }),
      // A live page is driven by the script, never an isolated visit: it has no hydration outcome.
      hydration: null,
    },
    snap.nonce,
    emitCounter,
  )
  return Object.freeze({
    ...facts,
    navigationId: `${state.session}:live:${index + 1}`,
    navigatedUrls: [first, ...rest] as const,
    // One script navigation and no driven action is a single visit; anything else is a stepped session.
    entry:
      snap.scriptNavigations === 1 && page.custody.actions().length === 0 ? 'visit' : 'session',
    stepsCarryNonce: snap.taints.some(t => t.kind === 'typed'),
    persona: page.persona,
    roleTag: 'probe',
    attestationNonce: snap.nonce,
    startedAtMs: page.startedAtMs,
    endedAtMs: Date.now(),
    priorExchangeCount: page.priorExchangeCount,
  })
}

interface LiveCandidate {
  readonly probe: BrowserAttestationRecord
  readonly mint: BrowserExecNonceMintRecord
  readonly taints: readonly LiveScriptTaint[]
  /** The planting write's principal (actor + its wire credential); `null` = no attributable write (the kernel judges). */
  readonly writer: BrowserPrincipal | null
}

/** Seal every armed live lease of the round and select its judged probe (see the module doc for the order). */
export async function liveWitnessNavigationsOf(
  state: RoundState,
  host: LiveWitnessHost,
): Promise<LiveWitnessSelection> {
  const pages = PAGES_OF_ROUND.get(state) ?? []
  const executing: LiveCandidate[] = []
  for (const [index, page] of pages.entries()) {
    const witness = page.custody.execWitness()
    if (witness.kind === 'unarmed') {
      host.emitCounter(`coding_prove.browser_live_witness.unarmed.${witness.reason}`)
      continue
    }
    const snap = await witness.seal()
    const mint = state.browserExecNonces.find(m => m.nonce === snap.nonce)
    if (mint === undefined || snap.attestation.callbackCount === 0) continue
    const probe = liveRecordOf(state, page, index, snap, host.emitCounter)
    if (probe === null) continue
    const planting = plantingWriteOf(state, probe, mint)
    const write = planting.kind === 'resolved' ? planting.write : undefined
    const writer =
      write === undefined
        ? null
        : browserPrincipalOf(write.actorPersona, host.credentialOf, write.credentialFingerprint)
    executing.push({ probe, mint, taints: snap.taints, writer })
  }
  const clean = (c: LiveCandidate) => c.taints.length === 0
  const distinct = (c: LiveCandidate) =>
    c.writer !== null &&
    distinctPrincipals(c.writer, browserPrincipalOf(c.probe.persona, host.credentialOf, null))
  const chosen = executing.find(c => clean(c) && distinct(c))
  const tainted = executing.find(c => !clean(c))
  if (chosen === undefined && tainted !== undefined) {
    host.emitCounter('coding_prove.browser_live_witness.self_tainted')
    const labels = [...new Set(tainted.taints.map(taintLabel))].join(', ')
    return { kind: 'tainted', hint: `${TAINT_HINT} Taint observed: ${labels}.` }
  }
  // No distinct clean lease: a same-principal (or writer-less) executing lease still goes to the kernel to reject.
  const judged = chosen ?? executing[0]
  if (judged === undefined) return { kind: 'none' }
  host.emitCounter('coding_prove.browser_live_witness.probe_supplied')
  return {
    kind: 'witnessed',
    probe: judged.probe,
    twin: prewriteTwinForProbe(state, judged.probe, judged.mint, host.prewrite),
  }
}
