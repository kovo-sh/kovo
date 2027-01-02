import type { EvidenceSummary } from '../../../domain.ts'
import { type RedactionPolicy, redactExportText } from '../../redact.ts'

/** One numbered evidence / redacted-exchange appendix entry referenced from the report body. */
export type Attachment = {
  number: number
  origin: string
  /** `null`: the record could not be read, so its kind is not known. */
  kind: EvidenceSummary['kind'] | null
  label?: string
  json?: string
  sources?: Attachment[]
}

export const evidenceLabels: Partial<Record<EvidenceSummary['kind'], string>> = {
  observation: 'Response observation',
  'access-policy': 'Supplied access policy records',
  analysis: 'Analysis record',
  verification: 'Deterministic verification',
  replay: 'Zero-LLM replay verification',
  exchange: 'Redacted broker exchange',
  dns: 'DNS inspection',
  tls: 'TLS handshake audit',
  browser: 'Scoped browser capture',
  'threat-model': 'Round-0 threat model',
  digest: 'Cold-graph digest',
  sast: 'Offline SAST scan',
  surface: 'Brokered surface probe',
  patch: 'Air-gapped patch verification',
  ws: 'Brokered WebSocket probe',
}

/** Markdown/HTML metacharacter escape. Private: callers reach it only through `inline` (redact first). */
function escapeMarkdownInline(redacted: string): string {
  return redacted
    .replace(/\s+/g, ' ')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replace(/[\\`*_{}\[\]()#|~]/g, '\\$&')
}

/**
 * Single-line report copy: redact the RAW text under the export policy (secrets + ZDR PII) FIRST, then escape.
 * Escaping first would split PII shapes (`\(415\) 555-0134`, `jane\_doe@…`) so the scrub patterns miss them.
 */
export function inline(value: string, policy: RedactionPolicy): string {
  return escapeMarkdownInline(redactExportText(value, policy))
}

export function linkTo({ number }: Attachment) {
  return `[Evidence ${number}](#evidence-${number})`
}

/** Inline code span: same redact-raw-first order as `inline`; backticks / newlines collapse to spaces. */
export function codeSpan(value: string, policy: RedactionPolicy): string {
  const clean = redactExportText(value, policy)
    .replace(/[`\r\n]+/g, ' ')
    .trim()
  return `\`${clean}\``
}
