/**
 * The leaf evidence a causal request carries beside its ledger, sanitized. A leaf that repeats a wire plane (a race slot's
 * request, a readback's document, a subscription target, a blind-exec plane) is a copy the kernel compares with the sealed
 * exchange, so an exact copy becomes that exchange's own sanitized plane, and a text that was no exact copy never becomes
 * one: replay may neither break an equality the live kernel read nor mint one it refused.
 *
 * Every family and every nested arm is listed, so a new one compiles only once its leaves are classified. Pure, zero I/O.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  BrowserNavigation,
  BrowserSinkCustody,
} from '../../kernel/causal/adapters/browser-exec-parity.ts'
import type { MessageReceipt } from '../../kernel/causal/adapters/browser-message-parity.ts'
import type {
  EventPlaneEffectInput,
  MixedOpRaceEffectInput,
  PlaneUnit,
  PlaneWrite,
  RaceReadback,
  RaceRun,
  RaceSlot,
} from '../../kernel/causal/effects/event-plane-race-effect.ts'
import type { RecordedPlanes } from '../../kernel/causal/effects/oob-blind-exec-effect.ts'
import { boundedCanonicalEqual } from '../../kernel/support/bounded-json-walk.ts'
import type { KisCausalProofInput } from './kis-causal-capsule.ts'
import { fingerprintOf } from './kis-fingerprint.ts'
import { isJsonText } from './kis-wire-fidelity.ts'

type Family<F extends KisCausalProofInput['family']> = KisCausalProofInput & {
  readonly family: F
}
type Ledger = KisCausalProofInput['ledger']
type LedgerArm = Ledger[number]

/** The capsule's one seal, per grain a leaf is spelled in. */
interface CausalLeafSeal {
  readonly text: (v: string) => string
  readonly url: (v: string) => string
  /** A body with no recorded `Content-Type`. */
  readonly body: (v: string) => string
  readonly value: (v: unknown) => unknown
  /** One value known to be a credential. */
  readonly slot: (v: string) => string
}

/** One plane a leaf may copy, as recorded and as sanitized. */
type PlanePair = readonly [raw: string, sealed: string]

/** `text` as the sanitized plane it copies, else scrubbed; it never reads as the sanitized form of a plane it differs from. */
function sealedCopy(
  text: string,
  planes: readonly PlanePair[],
  scrub: (v: string) => string,
): string {
  const clean = planes.find(([raw]) => raw === text)?.[1] ?? scrub(text)
  return planes.some(([raw, sealed]) => raw !== text && sealed === clean)
    ? fingerprintOf(text)
    : clean
}

/** One ledger exchange, as recorded and as sanitized. */
interface ArmPair {
  readonly raw: LedgerArm
  readonly sealed: LedgerArm
}
type ArmsById = ReadonlyMap<string, ArmPair>

/** An exchange's request body and its request line (`METHOD target`, then the body when one was sent). */
function requestTextsOf(e: LedgerArm): readonly [body: string, line: string] | null {
  const body = e.requestBody ?? ''
  if (typeof body !== 'string') return null
  const line = `${e.method.toUpperCase()} ${e.pathAndQuery}`
  return [body, body === '' ? line : `${line}\n${body}`]
}

function requestPairsOf(arm: ArmPair | undefined): readonly PlanePair[] {
  const raw = arm && requestTextsOf(arm.raw)
  const sealed = arm && requestTextsOf(arm.sealed)
  if (!raw || !sealed) return []
  return [
    [raw[0], sealed[0]],
    [raw[1], sealed[1]],
  ]
}

function targetPairsOf(arm: ArmPair | undefined): readonly PlanePair[] {
  const [raw, sealed] = [arm?.raw.pathAndQuery, arm?.sealed.pathAndQuery]
  return typeof raw === 'string' && typeof sealed === 'string' ? [[raw, sealed]] : []
}

/** A leaf record's `requestText`, copied off the exchange its `id` names. */
const sealRequestText = <W extends { readonly id: string; readonly requestText: string }>(
  w: W,
  arms: ArmsById,
  seal: CausalLeafSeal,
): W => ({
  ...w,
  requestText: sealedCopy(w.requestText, requestPairsOf(arms.get(w.id)), seal.body),
})

// ---- mixed_op_race ----

type WholeReadback = Extract<RaceReadback, { readonly kind: 'whole' }>

const parsedBody = (e: LedgerArm): { readonly root: unknown } | null =>
  typeof e.responseBody === 'string' && isJsonText(e.responseBody)
    ? { root: JSON.parse(e.responseBody) as unknown }
    : null

/** A readback's document: the sanitized response it was read off, under the kernel's own document equality. */
function sealDocument(
  d: WholeReadback['document'],
  arm: ArmPair | undefined,
  seal: CausalLeafSeal,
): WholeReadback['document'] {
  if (d.kind !== 'json') return seal.value(d) as WholeReadback['document']
  const raw = arm && parsedBody(arm.raw)
  const sealed = arm && parsedBody(arm.sealed)
  if (raw && sealed && boundedCanonicalEqual(raw.root, d.root)) return { ...d, root: sealed.root }
  const root = seal.value(d.root)
  const isMintedCopy = sealed && boundedCanonicalEqual(sealed.root, root)
  return { ...d, root: isMintedCopy ? fingerprintOf(JSON.stringify(d.root)) : root }
}

function sealReadback(r: RaceReadback, arms: ArmsById, seal: CausalLeafSeal): RaceReadback {
  switch (r.kind) {
    case 'whole':
      return {
        ...sealRequestText(r, arms, seal),
        document: sealDocument(r.document, arms.get(r.id), seal),
      }
    case 'truncated':
    case 'unobserved':
      return r
    default:
      return assertNever(r, 'RaceReadback')
  }
}

/** The host's stamp on a state id a response served: the id itself may be the credential the run redeems. */
const SERVED_STAMP = 'served:'
const sealStateId = (id: string, seal: CausalLeafSeal): string =>
  id.startsWith(SERVED_STAMP)
    ? `${SERVED_STAMP}${seal.slot(id.slice(SERVED_STAMP.length))}`
    : seal.text(id)

const sealRun = <S extends RaceSlot>(
  run: RaceRun<S>,
  arms: ArmsById,
  seal: CausalLeafSeal,
): RaceRun<S> => ({
  ...run,
  freshStateId: sealStateId(run.freshStateId, seal),
  baseline: sealReadback(run.baseline, arms, seal),
  slots: run.slots.map(s => ({
    ...sealRequestText(s, arms, seal),
    operationKey: seal.text(s.operationKey),
  })),
  settled: sealReadback(run.settled, arms, seal),
})

function sealInvariant(
  inv: MixedOpRaceEffectInput['invariant'],
  arms: ArmsById,
  seal: CausalLeafSeal,
): MixedOpRaceEffectInput['invariant'] {
  switch (inv.kind) {
    case 'single_winner':
      return {
        ...inv,
        burst: sealRun(inv.burst, arms, seal),
        sequential: inv.sequential.map(run => sealRun(run, arms, seal)),
      }
    case 'conserved_quantity':
      return {
        ...inv,
        burst: sealRun(inv.burst, arms, seal),
        sequential: inv.sequential.map(run => sealRun(run, arms, seal)),
      }
    default:
      return assertNever(inv, 'RaceInvariant')
  }
}

// ---- stream_wire_event ----

function sealUnit(u: PlaneUnit, seal: CausalLeafSeal): PlaneUnit {
  switch (u.kind) {
    case 'ws_frame':
      return { ...u, data: seal.body(u.data) }
    case 'sse_event':
      return {
        ...u,
        data: seal.body(u.data),
        eventType: seal.text(u.eventType),
        eventId: u.eventId === null ? null : seal.text(u.eventId),
      }
    default:
      return assertNever(u, 'PlaneUnit')
  }
}

function sealStreamLeaves(
  c: Family<'stream_wire_event'>,
  arms: ArmsById,
  seal: CausalLeafSeal,
): Family<'stream_wire_event'> {
  switch (c.kind) {
    case 'async_poll':
      return c
    case 'event_plane': {
      // The two targets are compared with each other too, so each is read against both subscriptions.
      const targets = [c.controlCarrier, c.carrier].flatMap(id => targetPairsOf(arms.get(id)))
      const stream = (s: EventPlaneEffectInput['probe']): EventPlaneEffectInput['probe'] => ({
        ...s,
        target: sealedCopy(s.target, targets, seal.url),
        units: s.units.map(u => sealUnit(u, seal)),
      })
      const write = (w: PlaneWrite): PlaneWrite => sealRequestText(w, arms, seal)
      const event = {
        ...c.event,
        victimWrite: write(c.event.victimWrite),
        otherWrites: c.event.otherWrites.map(write),
        probe: stream(c.event.probe),
        control: stream(c.event.control),
      }
      return { ...c, event }
    }
    default:
      return assertNever(c, 'StreamWireEventCausalRequest')
  }
}

// ---- browser_exec ----

/**
 * `browser_exec` causal sink custody: each committed URL and each executing context's host-read frame URL runs through
 * canary-shielded `redact()` (the sink nonce stays verbatim). The gate reads a frame's origin and path, which redaction of
 * a query never changes, and looks for the nonce in every URL; `about:srcdoc` passes through.
 */
function sanitizeSinkCustody(
  c: BrowserSinkCustody,
  str: (v: string) => string,
): BrowserSinkCustody {
  // Recorded custody is untyped JSON: a malformed (absent / non-array) context set stays malformed for the kernel.
  const nav = (recorded: BrowserNavigation): BrowserNavigation => {
    const urls: unknown = recorded.committedUrls
    const n = Array.isArray(urls)
      ? { ...recorded, committedUrls: urls.map(u => (typeof u === 'string' ? str(u) : u)) }
      : recorded
    const ctx: unknown = n.executingContexts
    if (typeof ctx !== 'object' || ctx === null || !Array.isArray(n.executingContexts.tuples))
      return n
    const tuples = n.executingContexts.tuples.map(t => ({ ...t, frameUrl: str(t.frameUrl) }))
    return { ...n, executingContexts: { ...n.executingContexts, tuples } }
  }
  return {
    ...c,
    execution: sanitizeExecution(c.execution, str),
    probe: nav(c.probe),
    twin: nav(c.twin),
  }
}

/**
 * DJ-CBR-1a: a message delivery's receiver URL and `window.name` run through the same canary-shielded `redact()` (the
 * sink nonce stays verbatim, so the kernel's off-channel check reads the same verdict on replay); every other arm and
 * a malformed receipt pass through untouched, and an unknown arm refuses the capsule.
 */
function sanitizeExecution(
  x: BrowserSinkCustody['execution'],
  str: (v: string) => string,
): BrowserSinkCustody['execution'] {
  if (typeof x !== 'object' || x === null) return x
  switch (x.kind) {
    case 'stored':
    case 'reflected':
    case 'dom':
      return x
    case 'cross_origin_message': {
      const m: unknown = x.message
      if (typeof m !== 'object' || m === null) return x
      const receipt = (r: MessageReceipt): MessageReceipt =>
        typeof r === 'object' &&
        r !== null &&
        typeof r.receiverUrl === 'string' &&
        typeof r.windowName === 'string'
          ? { ...r, receiverUrl: str(r.receiverUrl), windowName: str(r.windowName) }
          : r
      const message = {
        ...x.message,
        probeReceipt: receipt(x.message.probeReceipt),
        twinReceipt: receipt(x.message.twinReceipt),
      }
      return { ...x, message }
    }
    default:
      return assertNever(x, 'BrowserExecution')
  }
}

// ---- blind_exec ----

/** A blind-exec leaf's recorded request planes, each through the sanitized plane of the exchange it was read off. */
function sealBlindExec(
  c: Family<'blind_exec'>,
  arms: readonly ArmPair[],
  str: (v: string) => string,
): Family<'blind_exec'> {
  const sealed = new Map<string, string>()
  for (const { raw: e, sealed: s } of arms) {
    const pairs: [string | undefined | null, string | undefined | null][] = [
      [e.pathAndQuery, s.pathAndQuery],
      [e.requestBody, s.requestBody],
      ...Object.entries(e.requestHeaders ?? {}).map(([k, v]): [string, string | undefined] => [
        v,
        s.requestHeaders?.[k],
      ]),
    ]
    for (const [from, to] of pairs)
      if (typeof from === 'string' && typeof to === 'string' && !sealed.has(from))
        sealed.set(from, to)
  }
  const planes = (r: RecordedPlanes): RecordedPlanes =>
    r.kind === 'whole' ? { kind: 'whole', planes: r.planes.map(x => sealed.get(x) ?? str(x)) } : r
  const ctl = c.exec.control
  const exec = {
    ...c.exec,
    probe: { ...c.exec.probe, request: planes(c.exec.probe.request) },
    control: ctl.kind === 'observed' ? { ...ctl, request: planes(ctl.request) } : ctl,
  }
  return { ...c, exec }
}

// ---- the request union ----

/**
 * The records of a request that hold only copies of wire planes, host mints and exchange ids: {@link sanitizeCausalLeaves}
 * rewrites the copies, so no value in them is one the capsule keeps as it is.
 */
export function wireCopyRecordsOf(c: KisCausalProofInput): readonly object[] {
  if (c.family === 'mixed_op_race') return [c.race]
  return c.family === 'stream_wire_event' && c.kind === 'event_plane' ? [c.event] : []
}

/** What the leaves of one request are sanitized against. */
interface LeafContext {
  readonly pairs: readonly ArmPair[]
  readonly arms: ArmsById
  readonly seal: CausalLeafSeal
}

/** Its arms are cited by exchange id: beside the ledger it holds codec paths, host mints and host custody. */
const citesOnly = (c: KisCausalProofInput): KisCausalProofInput => c

/** One row per causal family: a family added to the kernel union compiles only once its leaves are classified here. */
const LEAVES: {
  readonly [F in KisCausalProofInput['family']]: (
    c: Family<F>,
    ctx: LeafContext,
  ) => KisCausalProofInput
} = {
  mixed_op_race: (c, { arms, seal }) => ({
    ...c,
    race: {
      ...c.race,
      invariant: sealInvariant(c.race.invariant, arms, seal),
      otherWrites: c.race.otherWrites.map(w => sealRequestText(w, arms, seal)),
    },
  }),
  stream_wire_event: (c, { arms, seal }) => sealStreamLeaves(c, arms, seal),
  browser_exec: (c, { seal }) => ({
    ...c,
    sinkCustody: sanitizeSinkCustody(c.sinkCustody, seal.text),
  }),
  blind_exec: (c, { pairs, seal }) => sealBlindExec(c, pairs, seal.text),
  oob_custody: citesOnly,
  tenancy_canary: citesOnly,
  field_scope_rls: citesOnly,
  tenancy_numeric_delta: citesOnly,
  intra_tenant_rbac: citesOnly,
  repeated_transition: citesOnly,
  small_domain_transition: citesOnly,
  sensitive_disclosure: citesOnly,
  temporal_revocation: citesOnly,
  jwt_oauth_bypass: citesOnly,
  missing_authentication: citesOnly,
  exported_artifact_read: citesOnly,
}

const sealFamily = <F extends KisCausalProofInput['family']>(
  family: F,
  c: Family<F>,
  ctx: LeafContext,
): KisCausalProofInput => LEAVES[family](c, ctx)

/** The leaves of `c`, whose ledger is already sanitized (`rawLedger`: the same arms as recorded, in the same order). */
export function sanitizeCausalLeaves(
  rawLedger: Ledger,
  c: KisCausalProofInput,
  seal: CausalLeafSeal,
): KisCausalProofInput {
  // A recorded capsule is untyped JSON: a family without a row is refused, never stored unsanitized.
  if (!Object.hasOwn(LEAVES, c.family))
    throw new TypeError(`KIS sanitize: unknown causal family ${JSON.stringify(c.family)}`)
  const pairs = rawLedger.map((raw, i): ArmPair => ({ raw, sealed: c.ledger[i]! }))
  const arms: ArmsById = new Map(pairs.map(p => [p.raw.exchangeId, p]))
  return sealFamily(c.family, c, { pairs, arms, seal })
}
