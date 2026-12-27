/**
 * R3-05 (`c60-a7cb8ee43b`, `c60-b245ce600a`): how the `protocol-state` write judges read the round around a credited
 * readback, as one claim of the shared `protocolStateWriteHeld` predicate (pure, sync, zero-I/O).
 *
 * The cited arms carry host labels their transcript copies lack (a CSRF arm's `csrfToken`), so an id's first record, the
 * cited arm, stands for it; `windowMutation` has already refused a transcript copy whose seq differs.
 */
import {
  decodeReadArm,
  readArmBody,
  sealedWriteAccepted,
  UNOBSERVED,
  type ArmsView,
  type SealedResponse,
} from './protocol-state-arms-view.ts'
import { bindEvidence, type EvidenceBindingRequirement } from './evidence-binding.ts'
import { nonCredHeadersMatch, type HeaderPlane } from './request-credentials.ts'
import { hasOwnId } from './tenancy-record-id-keys.ts'
import { sameBasePath, sameQueryReading } from './tenancy-visibility-helpers.ts'
import { isBrowserAmbientHeader } from './viewer-planes.ts'
import type { ProtocolStateWriteHeldClaim } from './write-held.ts'
import type { ProtocolStateSealExchange } from '../evidence-view/types.ts'
import { canonicalJson } from './json-leaves.ts'

type Path = readonly string[]
type Target = { readonly origin: string; readonly method: string; readonly path: string }
/** The oracle family's readings this module needs (each single-sourced there; this module imports no `k3` oracle). */
export interface WriteWindowDeps<X extends ProtocolStateSealExchange> {
  readonly H: {
    readonly cleanStr: (v: unknown) => string
    readonly targetOf: (x: X | null | undefined) => Target | null
    readonly isMutating: (t: Target) => boolean
    readonly isGet: (t: Target) => boolean
    readonly principal: (x: X) => string
    readonly fingerprint: (x: X) => string
    readonly pathSegments: (t: string) => string[]
    readonly readPath: (root: unknown, p: Path) => { found: boolean; value: unknown }
    readonly leafSegmentPathsEqual: (root: unknown, needle: string) => readonly Path[]
  }
  readonly sealArms: (arms: readonly (X | null | undefined)[]) => ArmsView<X> | null
  /** The decoded data payload a readback exposes. */
  readonly readbackPayloadOf: (x: X) => unknown
  /** The `operation` requirement of two arms, each decoded from its sealed raw request. */
  readonly armOperation: (claim: X, citation: X) => EvidenceBindingRequirement
  /** The canary's paths in the after body, else a reject code. */
  readonly canaryReadbackDelta: (
    before: SealedResponse,
    after: SealedResponse,
    canary: string,
  ) => readonly string[] | string
}

/** Where the credited value sits, and the caller's own credit reading of a later read. */
interface CreditedValue<X> {
  /** Its paths in the after-readback payload (none: a page, whose rows no path names). */
  readonly shownAt: readonly Path[]
  /** Its paths in the probe's request body. */
  readonly sentAt: readonly Path[]
  readonly stillShown: (later: X) => boolean
}
export interface CreditedEffect<X extends ProtocolStateSealExchange> extends CreditedValue<X> {
  readonly arms: readonly [before: X, probe: X, after: X]
  /** Arms the claim credits as inert: they never explain a changed value. */
  readonly inert: readonly X[]
  /** Every cited arm, then the host transcript. */
  readonly round: readonly (X | null | undefined)[]
  readonly deps: WriteWindowDeps<X>
}

const sameAddress = (a: ProtocolStateSealExchange, b: ProtocolStateSealExchange): boolean =>
  sameBasePath(a.pathAndQuery, b.pathAndQuery) && sameQueryReading(a.pathAndQuery, b.pathAndQuery)

/** The headers that may select a resource (`null`: an unrecorded plane never matches). */
function selectorPlane(x: ProtocolStateSealExchange): HeaderPlane | null {
  if (!x.requestHeaders) return null
  const kept = Object.entries(x.requestHeaders).filter(([name]) => {
    const lower = name.trim().toLowerCase()
    return lower !== 'content-type' && !isBrowserAmbientHeader(lower)
  })
  return { requestHeaders: Object.fromEntries(kept), attestedAuthHeaders: [] }
}
const sameSelectors = (a: ProtocolStateSealExchange, b: ProtocolStateSealExchange): boolean => {
  const [x, y] = [selectorPlane(a), selectorPlane(b)]
  return x !== null && y !== null && nonCredHeadersMatch(x, y)
}

/** The innermost list row around the leaf `at` of `data` (`null`: no list on the way). */
function rowAround(data: unknown, at: Path): { readonly row: unknown } | null {
  let [cur, row]: [unknown, { readonly row: unknown } | null] = [data, null]
  for (const seg of at) {
    if (cur === null || typeof cur !== 'object') return row
    const next: unknown = Object.getOwnPropertyDescriptor(cur, seg)?.value
    if (Array.isArray(cur)) row = { row: next }
    cur = next
  }
  return row
}

/** `node` without its leaf at `at`; `null` when it holds none there. */
function withoutLeaf(node: unknown, at: Path): { readonly rest: unknown } | null {
  const [seg, ...below] = at
  if (seg === undefined) return { rest: null }
  if (node === null || typeof node !== 'object' || !Object.hasOwn(node, seg)) return null
  const entries: (readonly [string, unknown])[] = []
  for (const [k, v] of Object.entries(node)) {
    if (k !== seg) {
      entries.push([k, v])
      continue
    }
    const inner = withoutLeaf(v, below)
    if (inner === null) return null
    entries.push([k, inner.rest])
  }
  return { rest: Object.fromEntries(entries) }
}

/** Both request bodies set the credited field and agree on everything else, so they name one object. */
function sameBodyApartFrom(a: unknown, b: unknown, sentAt: readonly Path[]): boolean {
  if (a === UNOBSERVED || b === UNOBSERVED || sentAt.length === 0) return false
  const strip = (body: unknown): string | null => {
    let left: { readonly rest: unknown } | null = { rest: body }
    for (const at of sentAt) left = left && withoutLeaf(left.rest, at)
    return left && canonicalJson(left.rest)
  }
  const x = strip(a)
  return x !== null && x === strip(b)
}

/**
 * `x` is an accepted write that provably names the credited object (credit polarity; doubt never excuses a changed value),
 * under selector headers the readback or the probe sent:
 *   - at the probe's address, method and decoded operation, setting the credited field and otherwise repeating the
 *     probe's body;
 *   - at a REST readback's own address, when no list holds the value there (a list's address names every row);
 *   - at the item address directly below a REST list readback, naming the own id of the row that holds the value.
 * A `POST` may add a sibling instead, so it counts only where the credited leaf already existed, outside any list.
 */
function writesCreditedObject<X extends ProtocolStateSealExchange>(
  x: X,
  c: CreditedEffect<X>,
  av: ArmsView<X>,
): boolean {
  const { H, readbackPayloadOf, armOperation } = c.deps
  const [before, probe, after] = c.arms
  const [t, sent, read] = [x, probe, after].map(a => H.targetOf(a))
  if (!t || !sent || !read || !H.isMutating(t) || t.origin !== read.origin) return false
  if (![after, probe].some(a => sameSelectors(a, x)) || !sealedWriteAccepted(x, av)) return false
  const [was, now] = [readbackPayloadOf(before), readbackPayloadOf(after)]
  const rows = c.shownAt.map(at => rowAround(now, at))
  const single = rows.length > 0 && rows.every(r => r === null)
  const replaces = single && c.shownAt.every(at => H.readPath(was, at).found)
  if (t.method === 'POST' && !replaces) return false
  if (
    t.method === sent.method &&
    sameAddress(x, probe) &&
    bindEvidence([armOperation(probe, x)]).bound &&
    sameBodyApartFrom(av.requestPayload(x), av.requestPayload(probe), c.sentAt)
  )
    return true
  if (!H.isGet(read)) return false
  if (sameAddress(x, after)) return single
  const [at, base] = [H.pathSegments(x.pathAndQuery), H.pathSegments(after.pathAndQuery)]
  const id = at.at(-1)
  return (
    id !== undefined &&
    at.length === base.length + 1 &&
    base.every((s, i) => s === at[i]) &&
    [after, probe].some(a => sameQueryReading(a.pathAndQuery, x.pathAndQuery)) &&
    rows.length > 0 &&
    rows.every(r => {
      const row = r?.row
      return typeof row === 'object' && row !== null && hasOwnId({ ...row }, id)
    })
  )
}

/** The CSRF effect: `canary`, read over the `before` body as the delta that credits the after-readback reads it. */
export function canaryEffect<X extends ProtocolStateSealExchange>(
  { H, sealArms, readbackPayloadOf, canaryReadbackDelta }: WriteWindowDeps<X>,
  canary: string,
  sent: unknown,
  before: SealedResponse,
  after: X,
): CreditedValue<X> {
  return {
    shownAt: H.leafSegmentPathsEqual(readbackPayloadOf(after), canary),
    sentAt: H.leafSegmentPathsEqual(sent, canary),
    stillShown: later => {
      const [t, res] = [H.targetOf(later), sealArms([later])?.response(later)]
      if (!t || res?.kind !== 'observed') return false
      const body = readArmBody(decodeReadArm(later, H.isGet(t), readbackPayloadOf), res.value)
      return typeof canaryReadbackDelta(before, body, canary) !== 'string'
    },
  }
}

/** The `protocolStateWriteHeld` claim of one credited effect over the whole round. */
export function creditedWriteClaim<X extends ProtocolStateSealExchange>(
  c: CreditedEffect<X>,
): ProtocolStateWriteHeldClaim<X> {
  const { H, sealArms } = c.deps
  const byId = new Map<string, X>()
  for (const x of c.round) {
    const id = H.cleanStr(x?.exchangeId)
    if (x && !byId.has(id)) byId.set(id, x)
  }
  const [before, probe, readback] = c.arms
  const transcript = [...byId.values()]
  const av = sealArms(transcript)
  return {
    probe,
    before,
    readback,
    controls: c.inert,
    transcript,
    // Another host persona, or no persona and no credential beside one: provably another reader.
    neverOwnerRead: x =>
      H.principal(x) !== H.principal(readback) &&
      (H.principal(x) !== '' || H.fingerprint(x) === ''),
    stillShown: c.stillShown,
    writesTarget: x => av !== null && writesCreditedObject(x, c, av),
  }
}
