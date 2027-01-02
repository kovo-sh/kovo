/**
 * An export request that names no record (`POST /api/export`) answers every tenant with that tenant's OWN file, so the
 * other tenant's send of it is served and can never be the refusal Tier 1 needs. This module (`layer: verify`, pure)
 * recognizes that answer, so the producer arms the round in the kernel's `single_tenant_scope_unattested` scope, which
 * judges every other wire law and then always rejects for policy review; and it words the rejection for the author.
 * It can only withhold a Tier 1 verdict: that scope never confirms.
 * It also recognizes a source record every signed-in user may read: the other tenant's own read of it was served with
 * the owner's canary. That round is armed in the `authenticated_shared` scope, which never confirms either.
 * An answer rules the owner's data out only when all of it was read: whole text, or an archive (ZIP / `.xlsx`, gzip, tar)
 * whose every member and container text the strict kernel codec decodes. Any other body is `unreadable`.
 */
import { singleHeader } from '../../core/http/rfc-transport-headers.ts'
import type {
  AnonymousScopeCustody,
  ExportedArtifactRejectReason,
} from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import { canonicalizeReflectionText } from '../../kernel/fact-graph/text-codecs.ts'
import {
  archiveFormat,
  base64NeedleForms,
  strictArchiveSurfaces,
  textReadingUncertain,
  withoutAsciiWhitespace,
  xmlConcatenatedText,
} from '../../kernel/wire-archive-leaves.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import { assertNever } from '../../run-status.ts'
import type { CausalProofMiss } from './causal/producer-kit.ts'
import type { ExportedArtifactCausalRequest } from './prove-causal-exported-artifact-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'
import { isServedOk } from './support/wire-reading.ts'

/** Every send of the source read and of the export by another tenant's principal, beside the owner's own arms. */
export interface OutsiderSends {
  readonly source: readonly RecordedProveExchange[]
  readonly exports: readonly RecordedProveExchange[]
  /** The owner's own source reads. */
  readonly ownerSource: readonly RecordedProveExchange[]
  readonly trigger: RecordedProveExchange
  readonly probe: RecordedProveExchange
  readonly canary: string
}

/** The first arm that keeps the round from being an own export. */
type OwnExportDecline =
  | 'source_unsent'
  | 'source_not_served'
  | 'source_unreadable'
  | 'source_repeats_owner'
  | 'source_shows_owner'
  | 'export_refused'
  | 'export_not_served'
  | 'export_repeats_owner'
  | 'export_shows_owner'

export type OwnExportReading =
  | { readonly kind: 'own_export' }
  /** The other tenant's own source read was served and shows the owner's canary: no refusal of the source exists. */
  | { readonly kind: 'source_shared'; readonly answer: RecordedProveExchange }
  | { readonly kind: 'declined'; readonly arm: OwnExportDecline }
  /** Only this served export stands in the way: its body was cut, or is no text or archive read to its last byte. */
  | { readonly kind: 'export_unreadable'; readonly answer: RecordedProveExchange }

const isRefused = (e: RecordedProveExchange): boolean => e.status === 403 || e.status === 404

/** The response states no part of a larger body, and its held bytes are as many as it declared. */
function isWholeAnswer(e: RecordedProveExchange, heldBytes: number | null): boolean {
  if (e.status === 206 || carriesBodyTruncatedMark(e.responseHeaders)) return false
  const range = singleHeader(e.responseHeaders, 'content-range')
  const length = singleHeader(e.responseHeaders, 'content-length')
  if (!range.ok || range.value !== null || !length.ok) return false
  return heldBytes === null || length.value === null || length.value === String(heldBytes)
}

/** Every text of a whole answer, header values first; `null` when any of its body is cut or unread. */
function textsOf(e: RecordedProveExchange): readonly string[] | null {
  const held = e.binaryCustody
  const bytes = Buffer.from(held?.bodyBase64 ?? e.responseBody, held ? 'base64' : 'utf8')
  if (held?.truncated === true || !isWholeAnswer(e, held ? bytes.length : null)) return null
  const headers = Object.values(e.responseHeaders)
  const format = archiveFormat(bytes)
  if (format === null) {
    // A replacement character without byte custody marks bytes the broker did not keep.
    const isText = held === undefined && !e.responseBody.includes('\uFFFD')
    return isText ? [...headers, e.responseBody] : null
  }
  const read = strictArchiveSurfaces(bytes, format)
  if (read.kind === 'opaque' || read.surfaces.some(textReadingUncertain)) return null
  return [...headers, ...read.surfaces]
}

/** Whether `text` spells `needle`: raw, escaped, split over markup runs or wrapped lines, or inside a base64 run. */
function spells(text: string, needle: string): boolean {
  const markup = text.includes('<') ? xmlConcatenatedText(text) : null
  const readings = [text, ...(markup === null ? [] : [markup])].flatMap(t => [
    t,
    canonicalizeReflectionText(t).text,
  ])
  const forms = [needle, ...base64NeedleForms(needle)]
  return readings.some(r => {
    const run = withoutAsciiWhitespace(r)
    return forms.some(f => r.includes(f) || run.includes(f))
  })
}

/** Both exchanges were answered the same bytes (compared whole, never by digest). */
const isSameBody = (a: RecordedProveExchange, b: RecordedProveExchange): boolean =>
  a.responseBody === b.responseBody && a.binaryCustody?.bodyBase64 === b.binaryCustody?.bodyBase64

/** Why one source read by the other tenant may have shown it the owner's record (`null`: it did not). */
function sourceDecline(e: RecordedProveExchange, s: OutsiderSends): OwnExportDecline | null {
  if (isRefused(e)) return null
  if (!isPlainOkStatus(e.status)) return 'source_not_served'
  if (s.ownerSource.some(o => isSameBody(e, o))) return 'source_repeats_owner'
  const texts = textsOf(e)
  if (texts === null) return 'source_unreadable'
  return texts.some(t => spells(t, s.canary)) ? 'source_shows_owner' : null
}

/** A whole `200` text answer that spells the canary verbatim (the kernel reads nothing looser as shared). */
const showsSharedSource = (e: RecordedProveExchange, canary: string): boolean =>
  isPlainOkStatus(e.status) &&
  e.binaryCustody === undefined &&
  isWholeAnswer(e, null) &&
  e.responseBody.includes(canary)

/** One served export: the other tenant's own, unread, or the arm that shows it is not. */
function exportReading(e: RecordedProveExchange, s: OutsiderSends): OwnExportReading {
  if (!isServedOk(e)) return { kind: 'declined', arm: 'export_not_served' }
  if (isSameBody(e, s.trigger) || isSameBody(e, s.probe))
    return { kind: 'declined', arm: 'export_repeats_owner' }
  const texts = textsOf(e)
  if (texts === null) return { kind: 'export_unreadable', answer: e }
  return texts.some(t => spells(t, s.canary) || spells(t, s.probe.path))
    ? { kind: 'declined', arm: 'export_shows_owner' }
    : { kind: 'own_export' }
}

/**
 * Whether every source read by the other tenant was refused, or served it a whole `200` without the owner's data (a list
 * scoped to its tenant), yet the export request served it an export of its own. A source read that showed it the owner's
 * record is `source_shared`, unless any send of it was refused: that refusal may still confirm. A `declined` round keeps the cited
 * controls, which the kernel rejects as `outsider_not_refused`; a decline outranks an unreadable export.
 */
export function outsiderGotOwnExport(s: OutsiderSends): OwnExportReading {
  if (s.source.length === 0) return { kind: 'declined', arm: 'source_unsent' }
  const shared = s.source.find(e => showsSharedSource(e, s.canary))
  if (shared !== undefined && !s.source.some(isRefused))
    return { kind: 'source_shared', answer: shared }
  for (const e of s.source) {
    const arm = sourceDecline(e, s)
    if (arm !== null) return { kind: 'declined', arm }
  }
  const readings = s.exports.filter(e => !isRefused(e)).map(e => exportReading(e, s))
  if (readings.length === 0) return { kind: 'declined', arm: 'export_refused' }
  return (
    readings.find(r => r.kind === 'declined') ??
    readings.find(r => r.kind === 'export_unreadable') ?? { kind: 'own_export' }
  )
}

/** The never-confirming scope such a reading arms (`null`: the round cites the other tenant's answers as refusals). */
export function unrefusedScopeOf(r: OwnExportReading): AnonymousScopeCustody | null {
  switch (r.kind) {
    case 'own_export':
      return { kind: 'single_tenant_scope_unattested' }
    case 'source_shared':
      return { kind: 'authenticated_shared', outsiderSourceServed: r.answer.exchangeId }
    case 'declined':
    case 'export_unreadable':
      return null
    default:
      return assertNever(r, 'OwnExportReading')
  }
}

/** The activation counter of one reading: which arm declined, or that the export stayed unread. */
export function ownExportCounterOf(r: OwnExportReading): string {
  switch (r.kind) {
    case 'own_export':
      return 'outsider_own_export'
    case 'source_shared':
      return 'outsider_source_shared'
    case 'declined':
      return `outsider_own_export_declined.${r.arm}`
    case 'export_unreadable':
      return EXPORT_UNREADABLE
    default:
      return assertNever(r, 'OwnExportReading')
  }
}

/** The settled stage of a round the kernel refused on an outsider export the host could not read whole. */
export const EXPORT_UNREADABLE = 'outsider_export_unreadable'

/** What the author does next when the kernel refused the round on that export (`null`: refused on something else). */
export function unreadableExportSteering(
  unreadableExport: string | null,
  { unsat }: CausalProofMiss,
): string | null {
  const reason = 'cause' in unsat ? unsat.code : unsat.reason
  if (unreadableExport === null) return null
  if (reason !== 'outsider_not_refused' && reason !== 'outsider_export_not_whole') return null
  return (
    `${EXPORT_UNREADABLE}: the other tenant was served the same exportTrigger request (${unreadableExport}), but its ` +
    `body was cut or is neither text nor an archive of text files the host can decode whole, so the host cannot tell ` +
    `that tenant's own export from the owner's. Bind an exportTrigger the other tenant is refused with 403 or 404, or ` +
    `one that answers with JSON, CSV or an archive of text files.`
  )
}

const SCOPE_UNATTESTED: ExportedArtifactRejectReason = 'single_tenant_scope_unattested'
const SCOPE_SHARED: ExportedArtifactRejectReason = 'authenticated_shared_scope'

/** What the author does next after such a round passed every other wire law (`null`: refused on something else). */
export function ownExportSteering(
  request: ExportedArtifactCausalRequest,
  { unsat }: CausalProofMiss,
): string | null {
  if ('cause' in unsat) return null
  if (unsat.reason === SCOPE_SHARED)
    return (
      `The other tenant was served the same source read and saw the owner's data, so signed-in users share this record ` +
      `and no refusal of another tenant exists. Every other wire check passed and the host sealed the round for policy ` +
      `review (${SCOPE_SHARED}): do not repeat it.`
    )
  if (unsat.reason !== SCOPE_UNATTESTED) return null
  const trigger = request.ledger.find(r => r.exchangeId === request.exportTrigger)
  const own = request.ledger.find(
    r =>
      trigger?.tenant != null &&
      r.tenant != null &&
      r.tenant !== trigger.tenant &&
      r.origin === trigger.origin &&
      r.method === trigger.method &&
      r.pathAndQuery === trigger.pathAndQuery &&
      r.status != null &&
      r.status >= 200 &&
      r.status < 300,
  )
  if (own === undefined) return null
  return (
    `${own.actorPersona ?? 'The other tenant'} sent the same exportTrigger request and was served its own export ` +
    `(${own.exchangeId}, ${own.status}), so this request cannot show another tenant being refused. Every other wire ` +
    `check passed and the host sealed the round for policy review (${SCOPE_UNATTESTED}): do not repeat it. Only a ` +
    `source read and an exportTrigger whose URLs name the owner's record, and which the other tenant is refused with ` +
    `403 or 404, can confirm here.`
  )
}
