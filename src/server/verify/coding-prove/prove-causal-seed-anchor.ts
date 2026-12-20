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
  prgCreateLocationRead,
  toCodecDocument,
  type SealedCodecResponse,
} from './prove-causal-codec-paths.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { roundFactExchanges } from './prove-identity-binding-settlement.ts'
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

/** Typed handle readings of one request-path segment (a canonical safe-integer segment also reads as a number). */
export function handleReadings(segment: string): readonly EntityHandle[] {
  if (segment.length === 0) return []
  const n = Number(segment)
  const numeric = Number.isSafeInteger(n) && String(n) === segment
  return numeric
    ? [
        { kind: 'string', value: segment },
        { kind: 'number', value: n },
      ]
    : [{ kind: 'string', value: segment }]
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

/** The UNIQUE (probe path segment, create position) the owner entity binds at, held by every owner read. */
export function entityPathOf(
  probe: RecordedProveExchange,
  createDoc: CodecDocument,
  reads: readonly CodecDocument[],
): CodecPath | string {
  const bound = probe.path
    .split('/')
    .flatMap(handleReadings)
    .map(handle => deriveEntityPath(createDoc, handle, reads))
    .filter(r => r.ok)
  const [only] = bound
  if (only === undefined) return 'entity_path_unbound'
  return bound.length === 1 ? only.entityPath : 'entity_path_ambiguous'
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
    readonly reads: readonly RecordedProveExchange[]
  },
): SeededCreate {
  const run = proveCausalRunLedger(core.evidence, state.exchanges, roundFactExchanges(core, state))
  if (run.kind !== 'run_window') return { kind: 'unattested' }
  const reads = claim.reads.map(docOf)
  const hits = run.priorRunExchanges.flatMap((x): CreateAnchor[] => {
    if (x.actorPersona !== claim.owner || isBodilessReadMethod(x.method.toUpperCase())) return []
    const sealed = sealedRawOf(x)
    if (sealed === null || !isHttp2xx(sealed.status)) return []
    const doc = toCodecDocument(sealed)
    const entityPath = entityPathOf(claim.probe, doc, reads)
    if (typeof entityPath === 'string') return []
    const leaf = readCodecPath(doc, entityPath)
    const segments = (x.pathAndQuery ?? '').split('?')[0]!.split('/')
    if (!leaf.ok || leaf.leaf.kind === 'null' || segments.includes(String(leaf.leaf.value)))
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
