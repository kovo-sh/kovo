/**
 * DJ-3 S2: the entity anchor of a causal write claim (`layer: verify`, host-only, pure over recorded facts). A
 * cross-tenant claim whose create is the owner's READ of an adopted entity (a prior-run host seed, no in-round create)
 * cites the host seed's own server-minted create instead (`createAnchorOf`), on BOTH the 128-bit typed-delta arm and
 * K6's small-domain arm: the kernel refuses a read as the create (`entity_not_server_minted`), so the seed create is the
 * only anchor that can ever discharge, and the kernel re-judges every bar (server-minted, strict run order, quiet
 * window, slot, entity tenant). This module only picks exchange ids; it never judges a status or a value.
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import {
  readCodecPath,
  type CodecDocument,
  type CodecPath,
  type EntityHandle,
} from '../../kernel/causal/entity-binding.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  deriveEntityPath,
  isPositional,
  prgCreateLocationRead,
  toCodecDocument,
  type SealedCodecResponse,
} from './prove-causal-codec-paths.ts'
import {
  addressedHandlesOf,
  handleReadings,
  type HostAddressCarrier,
} from './prove-addressed-handles.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { priorRunPersonasOf } from './prove-prior-run-personas.ts'
import { roundFactExchanges } from './prove-fact-exchange-views.ts'
import { proveCausalRunLedger } from './prove-prior-run-grants.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import type { RoundState } from './prove-round-state.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

/** A recorded response as host-sealed codec input (a broker-cut body is `truncated`, never decoded). */
export const sealedOf = (ex: RecordedProveExchange): SealedCodecResponse => ({
  status: ex.status,
  headers: ex.responseHeaders,
  body: carriesBodyTruncatedMark(ex.responseHeaders)
    ? { kind: 'truncated' }
    : { kind: 'complete', text: ex.responseBody },
})

export const docOf = (ex: RecordedProveExchange): CodecDocument => toCodecDocument(sealedOf(ex))

/** A raw run fact's response as host-sealed codec input (unobserved / truncated bodies never decode). */
function sealedRawOf(x: RawFactExchangeInput): SealedCodecResponse | null {
  if (x.status === null || x.status === undefined) return null
  const headers = x.responseHeaders ?? {}
  const body =
    x.responseBody === null || x.responseBody === undefined
      ? ({ kind: 'unobserved' } as const)
      : carriesBodyTruncatedMark(headers)
        ? ({ kind: 'truncated' } as const)
        : ({ kind: 'complete', text: x.responseBody } as const)
  return { status: x.status, headers, body }
}

/** A raw run fact's sealed response document (`null`: no observed status). */
export function rawDocOf(x: RawFactExchangeInput): CodecDocument | null {
  const sealed = sealedRawOf(x)
  return sealed === null ? null : toCodecDocument(sealed)
}

/** The typed reading of `segment` the document holds at `path` (`null`: no reading matches the leaf there). */
export function readingAt(
  doc: CodecDocument,
  path: CodecPath,
  segment: string,
): EntityHandle | null {
  const read = readCodecPath(doc, path)
  if (!read.ok) return null
  const { leaf } = read
  return handleReadings(segment).find(h => h.kind === leaf.kind && h.value === leaf.value) ?? null
}

/** DJ-3 S4: the reads that may disambiguate a small-ID handle: `target` is the owner's read of the entity. */
export interface SiblingScope {
  readonly target: RecordedProveExchange
  readonly exchanges: readonly RecordedProveExchange[]
}

/** A sibling entity read: the request-path segment it holds in place of the handle, and its sealed document. */
export interface SiblingEntityRead {
  readonly segment: string
  readonly doc: CodecDocument
}

const queryOf = (ex: RecordedProveExchange): string => {
  const at = ex.pathAndQuery.indexOf('?')
  return at < 0 ? '' : ex.pathAndQuery.slice(at)
}

/**
 * DJ-3 S4: every 2xx bodiless read of the same origin, method and query as `target` whose request path differs from
 * the target's at exactly the ONE position holding `segment`, and there by a distinct segment, with a positional sealed
 * document. A segment the target path holds at zero or several positions names no handle position: no siblings.
 */
export function siblingEntityReadsOf(
  target: RecordedProveExchange,
  segment: string,
  exchanges: readonly RecordedProveExchange[],
): readonly SiblingEntityRead[] {
  const method = target.method.toUpperCase()
  if (!isBodilessReadMethod(method)) return []
  const segments = target.path.split('/')
  const at = segments.flatMap((s, i) => (s === segment ? [i] : []))
  const [index] = at
  if (index === undefined || at.length > 1) return []
  return exchanges.flatMap((ex): SiblingEntityRead[] => {
    if (ex.origin !== target.origin || ex.method.toUpperCase() !== method) return []
    if (queryOf(ex) !== queryOf(target) || !isHttp2xx(ex.status) || ex.evidenceInvalid) return []
    const other = ex.path.split('/')
    const differsAtHandleOnly =
      other.length === segments.length &&
      other.every((s, i) => (i === index ? s !== segment : s === segments[i]))
    if (!differsAtHandleOnly) return []
    const doc = docOf(ex)
    return isPositional(doc) ? [{ segment: other[index]!, doc }] : []
  })
}

/** The probe's ONE bound owner entity: its create position, the probe's typed handle and where the probe carries it. */
export interface BoundProbeEntity {
  readonly entityPath: CodecPath
  readonly handle: EntityHandle
  readonly carrier: HostAddressCarrier
}

/** Why the probe's owner entity binds at no unique create position. */
export type BoundEntityMiss =
  | 'entity_path_request_undecodable'
  | 'entity_path_unbound'
  | 'entity_path_ambiguous'

/**
 * The UNIQUE (probe handle, create position) the owner entity binds at, held by every owner read. The probe's handles
 * are its decoded path segments and isolated map keys (`addressedHandlesOf`). DJ-3 S4: the round's sibling reads of the
 * scope target (`siblingEntityReadsOf`) narrow each handle's typed readings. DJ-BHW F2b: an entity the probe names only
 * at a body map KEY binds with its `KeyAddressCarrier`; the caller cites its differential key control
 * (`prove-body-key-control.ts`), or the kernel refuses the key (CE-01).
 */
export function boundProbeEntityOf(
  probe: RecordedProveExchange,
  createDoc: CodecDocument,
  reads: readonly CodecDocument[],
  scope: SiblingScope,
): BoundProbeEntity | BoundEntityMiss {
  const handles = addressedHandlesOf(probe)
  if (handles === 'request_undecodable') return 'entity_path_request_undecodable'
  const bound = handles.flatMap(({ handle, carrier }) => {
    const segment = String(handle.value)
    const siblings = siblingEntityReadsOf(scope.target, segment, scope.exchanges).flatMap(s =>
      handleReadings(s.segment).map(sibling => ({ handle: sibling, doc: s.doc })),
    )
    const r = deriveEntityPath(createDoc, handle, reads, siblings)
    return r.ok ? [{ entityPath: r.entityPath, handle, carrier }] : []
  })
  const [only] = bound
  if (only === undefined) return 'entity_path_unbound'
  return bound.length > 1 ? 'entity_path_ambiguous' : only
}

/**
 * {@link boundProbeEntityOf} for a consumer that cites no key control (a seed create's first sight, the temporal
 * round): an entity named only at a body map key is `body_address_control_missing` (never a CE-01 path slot).
 */
export function entityPathOf(
  probe: RecordedProveExchange,
  createDoc: CodecDocument,
  reads: readonly CodecDocument[],
  scope: SiblingScope,
): CodecPath | string {
  const bound = boundProbeEntityOf(probe, createDoc, reads, scope)
  if (typeof bound === 'string') return bound
  return bound.carrier.plane === 'path' ? bound.entityPath : 'body_address_control_missing'
}

/** The create a request cites: its host exchange id and its sealed response document. */
export interface CreateAnchor {
  readonly exchangeId: string
  readonly doc: CodecDocument
}

/** PGT5-K6: the host seed's create of a pre-seeded entity (`unattested`: no bound run log or no such create). */
export type SeededCreate =
  | { readonly kind: 'seeded'; readonly anchor: CreateAnchor }
  | { readonly kind: 'unattested' }
  | { readonly kind: 'ambiguous' }

/**
 * PGT5-K6: a pre-seeded entity has no in-round create; its server-minted create is the host seed's own: the UNIQUE
 * prior-run (bound run log) 2xx non-read exchange of the `owner` persona whose sealed response binds exactly one probe
 * path handle that every owner read in `reads` also holds, and whose own request path never carried it. The kernel
 * re-checks every bar (server-minted, strict run order, quiet window, slot, entity tenant); this only picks the id.
 */
export function seededCreateOf(
  core: ProveHostCore,
  state: RoundState,
  claim: {
    readonly probe: RecordedProveExchange
    readonly owner: string
    /** The owner's reads of the entity; the first is the sibling-read target (`siblingEntityReadsOf`). */
    readonly reads: readonly [RecordedProveExchange, ...RecordedProveExchange[]]
  },
): SeededCreate {
  const run = proveCausalRunLedger(
    core.evidence,
    state.exchanges,
    roundFactExchanges(core, state),
    priorRunPersonasOf(core),
  )
  if (run.kind !== 'run_window') return { kind: 'unattested' }
  const reads = claim.reads.map(docOf)
  const scope = { target: claim.reads[0], exchanges: state.exchanges }
  const hits = run.priorRunExchanges.flatMap((x): CreateAnchor[] => {
    if (x.actorPersona !== claim.owner || isBodilessReadMethod(x.method.toUpperCase())) return []
    const sealed = sealedRawOf(x)
    if (sealed === null || !isHttp2xx(sealed.status)) return []
    const doc = toCodecDocument(sealed)
    const entityPath = entityPathOf(claim.probe, doc, reads, scope)
    if (typeof entityPath === 'string') return []
    const leaf = readCodecPath(doc, entityPath)
    if (!leaf.ok || leaf.leaf.kind === 'null') return []
    // First sight: the seed create's own request never named the handle (an undecodable one may have: fail closed).
    const sent = addressedHandlesOf({
      method: x.method,
      pathAndQuery: x.pathAndQuery ?? '',
      requestHeaders: x.requestHeaders ?? {},
      requestBody: x.requestBody ?? undefined,
    })
    const handle = String(leaf.leaf.value)
    if (sent === 'request_undecodable' || sent.some(h => String(h.handle.value) === handle))
      return []
    return [{ exchangeId: x.exchangeId, doc }]
  })
  const [only] = hits
  if (only === undefined) return { kind: 'unattested' }
  return hits.length === 1 ? { kind: 'seeded', anchor: only } : { kind: 'ambiguous' }
}

/** The claim slice an anchor needs: the probe, the owner's create (or adopted read), baseline and readback. */
export interface AnchoredClaim {
  readonly probe: RecordedProveExchange
  readonly create: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly readback: RecordedProveExchange
}

/**
 * The create a causal request cites: the claim's own (a `302` / `303` PRG create read through the owner baseline's read
 * of exactly its `Location`: `prgCreateLocationRead`), or (cross-tenant, the claim's create is the owner's read of an
 * adopted entity) the host seed's create (`seededCreateOf`). No unique seed: the claim's create stands and the kernel
 * judges it (a read is never server-minted).
 */
export function createAnchorOf(
  core: ProveHostCore,
  state: RoundState,
  claim: AnchoredClaim,
  crossTenant: boolean,
): CreateAnchor {
  // Gap 2A W2 (M5b): a PRG create's entity document is the owner baseline's read of exactly its `Location`.
  const prg = prgCreateLocationRead(claim.create, claim.baseline)
  const own = {
    exchangeId: claim.create.exchangeId,
    doc: docOf(prg ? claim.baseline : claim.create),
  }
  if (!crossTenant || !isBodilessReadMethod(claim.create.method.toUpperCase())) return own
  const seeded = seededCreateOf(core, state, {
    probe: claim.probe,
    owner: claim.create.actorPersona,
    reads: [claim.baseline, claim.readback],
  })
  return seeded.kind === 'seeded' ? seeded.anchor : own
}

/**
 * PGT-E1: a `planted_row` needs no in-round create. When the claim's create is a read of the seeded row, the kernel's
 * server-minted create is the host seed's own: the UNIQUE prior-run non-read exchange of the owner persona whose
 * sealed response holds the planted pk at the entity path (else the claim's create stands; the kernel judges it).
 */
export function seedCreateOf(
  prior: readonly RawFactExchangeInput[],
  owner: string,
  entityPath: CodecPath,
  pk: EntityHandle,
): string | null {
  const hits = prior.filter(x => {
    if (x.actorPersona !== owner || isBodilessReadMethod(x.method.toUpperCase())) return false
    const sealed = sealedRawOf(x)
    const read = sealed === null ? null : readCodecPath(toCodecDocument(sealed), entityPath)
    return read?.ok === true && read.leaf.kind === pk.kind && read.leaf.value === pk.value
  })
  const [only] = hits
  return only !== undefined && hits.length === 1 ? only.exchangeId : null
}
