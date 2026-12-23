/**
 * Audit-delivery records of the sign-off ledger (scripts/pending-signoffs.mts owns the file, lock and CLI). A clean
 * read-only Opus 5.6 research job is recorded `AUDIT_DELIVERED`; its claims stay unverified until a cross-family
 * check, so `overdue` surfaces the record until `verify-audit` turns it `AUDIT_VERIFIED`. Pure: no I/O, no clock.
 */
import { fail, iso, nullable, rejectUnknownKeys, signoffSlug } from './signoff-ledger-fields.mts'

export const AUDIT_STATUSES = ['AUDIT_DELIVERED', 'AUDIT_VERIFIED'] as const

export interface AuditDeliveryInput {
  readonly stream: string
  readonly model: string
  /** The delivered report: the job's `--out` file, else its job log; null when neither exists. */
  readonly report: string | null
  readonly now: string
}
interface AuditCore {
  readonly stream: string
  readonly model: string
  readonly report: string | null
  readonly deliveredAt: string
}
export type AuditDelivery =
  | (AuditCore & {
      readonly status: 'AUDIT_DELIVERED'
      readonly verifiedAt: null
      readonly verifier: null
      readonly note: null
    })
  | (AuditCore & {
      readonly status: 'AUDIT_VERIFIED'
      readonly verifiedAt: string
      /** Who checked it (model / run / report reference). */
      readonly verifier: string
      readonly note: string | null
    })

const KEYS = [
  'status',
  'stream',
  'model',
  'report',
  'deliveredAt',
  'verifiedAt',
  'verifier',
  'note',
] as const

/** Does this ledger line hold an audit delivery (as opposed to a milestone sign-off)? */
export const isAuditStatus = (status: unknown): boolean =>
  (AUDIT_STATUSES as readonly unknown[]).includes(status)

export function parseAuditDelivery(raw: Record<string, unknown>): AuditDelivery {
  rejectUnknownKeys(raw, KEYS)
  const core: AuditCore = {
    stream: signoffSlug(raw.stream, 'stream'),
    model: signoffSlug(raw.model, 'model'),
    report: nullable(raw.report, v => signoffSlug(v, 'report')),
    deliveredAt: iso(raw.deliveredAt, 'deliveredAt'),
  }
  if (raw.status === 'AUDIT_VERIFIED')
    return {
      ...core,
      status: 'AUDIT_VERIFIED',
      verifiedAt: iso(raw.verifiedAt, 'verifiedAt'),
      verifier: signoffSlug(raw.verifier, 'verifier'),
      note: nullable(raw.note, v => signoffSlug(v, 'note')),
    }
  if (raw.verifiedAt !== null || raw.verifier !== null || raw.note !== null)
    fail('AUDIT_DELIVERED records carry null verifiedAt/verifier/note')
  return { ...core, status: 'AUDIT_DELIVERED', verifiedAt: null, verifier: null, note: null }
}

/** One record per `[stream, report]`. */
export const auditKey = (a: Pick<AuditDelivery, 'stream' | 'report'>): string =>
  JSON.stringify([a.stream, a.report])

/** Add a delivery. A re-run that rewrote the same report replaces its record: the new text is unverified again. */
export function deliverAudit(
  audits: readonly AuditDelivery[],
  input: AuditDeliveryInput,
): { audits: AuditDelivery[]; record: AuditDelivery } {
  const { now, ...fields } = input
  const unverified = { status: 'AUDIT_DELIVERED', verifiedAt: null, verifier: null, note: null }
  const record = parseAuditDelivery({ ...fields, deliveredAt: now, ...unverified })
  const key = auditKey(record)
  return { audits: [...audits.filter(a => auditKey(a) !== key), record], record }
}

export interface VerifyAuditInput {
  readonly stream: string
  /** null: the stream's only unverified delivery (several are a usage error, never a bulk close). */
  readonly report: string | null
  readonly verifier: string
  readonly note: string | null
  readonly now: string
}

export function verifyAudit(
  audits: readonly AuditDelivery[],
  input: VerifyAuditInput,
): { audits: AuditDelivery[]; record: AuditDelivery } {
  const { stream, report } = input
  const open = audits.filter(
    a =>
      a.status === 'AUDIT_DELIVERED' &&
      a.stream === stream &&
      (report === null || a.report === report),
  )
  const [hit] = open
  const where = `stream=${stream}${report === null ? '' : ` report=${report}`}`
  if (!hit) return fail(`no unverified audit delivery for ${where}`)
  if (open.length > 1)
    fail(`${where} has ${open.length} unverified audits; pass --report: ${open.map(a => a.report)}`)
  const record = parseAuditDelivery({
    ...hit,
    status: 'AUDIT_VERIFIED',
    verifiedAt: input.now,
    verifier: input.verifier,
    note: input.note,
  })
  return { audits: audits.map(a => (a === hit ? record : a)), record }
}

export const auditLine = (a: AuditDelivery): string =>
  [
    a.status,
    `stream=${a.stream}`,
    `model=${a.model}`,
    `report=${a.report ?? ''}`,
    `delivered=${a.deliveredAt}`,
    ...(a.verifiedAt ? [`verified=${a.verifiedAt}`] : []),
    ...(a.verifier ? [`verifier=${JSON.stringify(a.verifier)}`] : []),
    ...(a.note ? [`note=${JSON.stringify(a.note)}`] : []),
  ].join('  ')
