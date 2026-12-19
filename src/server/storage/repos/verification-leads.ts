/**
 * C19 unverified verification leads: the dedicated, finding-free store for candidates the confirmation kernel did not
 * (yet) confirm. Leads never carry severity, a replay spec, or a verification tier, and never inflate
 * `findingCount` / `confirmedCount`. Exposed on the `Store` facade (`upsertVerificationLead`, ...).
 *
 * Identity: one row per `(runId, origin, operationKey, vulnClass, oracle)`; a repeat upsert merges exchange ids and
 * evidence, bumps `attemptCount`, and keeps the operator disposition. Upserts are atomic (one IMMEDIATE transaction) and
 * idempotent: replaying an attempt whose exchange ids are all already recorded is a no-op (no duplicate row, no
 * `attemptCount` bump), so the run escrow's write-through and its post-settlement replay converge on one row. A confirmed finding on the same
 * `(runId, origin, operationKey)` supersedes every open lead there (`FindingSink.confirm`).
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, asc, eq, inArray, isNull, sql } from 'drizzle-orm'
import { OPERATOR_NOTE_MAX_CHARS } from '../../core/budgets/run-safety-budgets-storage.ts'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import { canonicalizeLeadOperationKey } from '../../core/url/lead-operation-key.ts'
import { redact } from '../../redact.ts'
import { verificationLeads } from '../schema.ts'
import { InvariantError } from '../store-session.ts'
import type { StoreDb } from '../store-session-types.ts'

export const verificationLeadDispositions = ['open', 'dismissed', 'reverify_requested'] as const
export type VerificationLeadDisposition = (typeof verificationLeadDispositions)[number]

/** Local structural lead shape (unified with `src/lead.ts` in Wave 1). */
export interface StoredVerificationLead {
  readonly id: string
  readonly runId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly vulnClass: string
  readonly oracle: string
  readonly rejectCode: string | null
  readonly admitClass: string | null
  readonly missingFact: string | null
  readonly witnessKind: string | null
  readonly kisSnapshotId: string | null
  readonly exchangeIds: readonly string[]
  readonly evidence: Readonly<Record<string, unknown>>
  readonly attemptCount: number
  readonly supersededByFindingId: string | null
  readonly operatorDisposition: VerificationLeadDisposition
  readonly operatorNote: string | null
  readonly createdAt: number
  readonly updatedAt: number
}

export interface VerificationLeadInput {
  readonly runId: string
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly operationKey: string
  readonly vulnClass: string
  readonly oracle: string
  readonly rejectCode?: string | null
  readonly admitClass?: string | null
  readonly missingFact?: string | null
  readonly witnessKind?: string | null
  readonly kisSnapshotId?: string | null
  readonly exchangeIds?: readonly string[]
  readonly evidence?: Readonly<Record<string, unknown>>
}

export interface VerificationLeadListOptions {
  /** Include leads superseded by a confirmed finding (default: false). */
  readonly includeSuperseded?: boolean
  readonly disposition?: VerificationLeadDisposition
}

/** Lead identity (the `verification_leads_identity` unique index), used by retraction. */
export type VerificationLeadIdentity = Pick<
  VerificationLeadInput,
  'runId' | 'origin' | 'operationKey' | 'vulnClass' | 'oracle'
>

interface VerificationLeadsSource {
  readonly db: StoreDb
  readonly client: DatabaseSync
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

type LeadRow = typeof verificationLeads.$inferSelect

/** A replay re-delivers an attempt already recorded: every exchange id it carries is on the row. */
const isReplayedAttempt = (
  prior: readonly string[],
  incoming: readonly string[] | undefined,
): boolean => (incoming?.length ?? 0) > 0 && incoming!.every(id => prior.includes(id))

const isDisposition = (value: string): value is VerificationLeadDisposition =>
  (verificationLeadDispositions as readonly string[]).includes(value)

function assertDisposition(value: string, leadId: string): VerificationLeadDisposition {
  if (isDisposition(value)) return value
  throw new InvariantError(
    'invariant.verification_lead_disposition',
    `Lead ${leadId} has unknown operator disposition "${value}".`,
  )
}

/** Operator free text is redacted before it is stored; an over-ceiling note fails closed (never truncated). */
function storedOperatorNote(note: string | null | undefined, leadId: string): string | null {
  const cleaned = redact(note ?? '').trim()
  if (cleaned.length > OPERATOR_NOTE_MAX_CHARS) {
    throw new InvariantError(
      'invariant.verification_lead_note_too_long',
      `Lead ${leadId} operator note is ${cleaned.length} chars; the ceiling is ${OPERATOR_NOTE_MAX_CHARS}.`,
    )
  }
  return cleaned || null
}

const parseJson = <T>(text: string, column: string, id: string): T => {
  try {
    return JSON.parse(text) as T
  } catch (error) {
    throw new InvariantError(
      'invariant.verification_lead_json',
      `verification_leads.${column} of lead ${id} is not valid JSON: ${(error as Error).message}`,
    )
  }
}

function fromRow(row: LeadRow): StoredVerificationLead {
  const { exchangeIdsJson, evidenceJson, ...rest } = row
  return {
    ...rest,
    exchangeIds: parseJson<string[]>(exchangeIdsJson, 'exchange_ids_json', row.id),
    evidence: parseJson<Record<string, unknown>>(evidenceJson, 'evidence_json', row.id),
    operatorDisposition: assertDisposition(row.operatorDisposition, row.id),
  }
}

function assertLeadIdentity(identity: VerificationLeadIdentity): void {
  for (const key of ['runId', 'origin', 'operationKey', 'vulnClass', 'oracle'] as const) {
    if (!identity[key]?.trim()) {
      throw new InvariantError('invariant.verification_lead_identity', `Lead ${key} is required.`)
    }
  }
}

export class VerificationLeadsRepository {
  /** The owning facade; `db` / `client` are read per query so a replaced handle is always honoured. */
  private readonly source: VerificationLeadsSource

  constructor(source: VerificationLeadsSource) {
    this.source = source
  }

  private get db(): StoreDb {
    return this.source.db
  }

  private byIdentity(input: VerificationLeadIdentity): LeadRow | undefined {
    const t = verificationLeads
    return this.db
      .select()
      .from(t)
      .where(
        and(
          eq(t.runId, input.runId),
          eq(t.origin, normalizeOrigin(input.origin)),
          eq(t.operationKey, input.operationKey),
          eq(t.vulnClass, input.vulnClass),
          eq(t.oracle, input.oracle),
        ),
      )
      .get()
  }

  /**
   * Atomically insert a lead, or merge a NEW attempt into the existing `(run, origin, operation, class, oracle)` row; a
   * replayed attempt (all exchange ids already recorded) returns the row unchanged.
   */
  upsertVerificationLead(input: VerificationLeadInput): StoredVerificationLead {
    assertLeadIdentity(input)
    return this.source.transaction(() => this.upsertInTransaction(input), { behavior: 'immediate' })
  }

  private upsertInTransaction(input: VerificationLeadInput): StoredVerificationLead {
    const now = Date.now()
    const existing = this.byIdentity(input)
    if (existing && isReplayedAttempt(fromRow(existing).exchangeIds, input.exchangeIds)) {
      return fromRow(existing)
    }
    const facts = {
      method: input.method.toUpperCase(),
      pathTemplate: input.pathTemplate,
      ...(input.rejectCode !== undefined ? { rejectCode: input.rejectCode } : {}),
      ...(input.admitClass !== undefined ? { admitClass: input.admitClass } : {}),
      ...(input.missingFact !== undefined ? { missingFact: input.missingFact } : {}),
      ...(input.witnessKind !== undefined ? { witnessKind: input.witnessKind } : {}),
      ...(input.kisSnapshotId !== undefined ? { kisSnapshotId: input.kisSnapshotId } : {}),
    }
    if (!existing) {
      this.db
        .insert(verificationLeads)
        .values({
          id: randomUUID(),
          runId: input.runId,
          origin: normalizeOrigin(input.origin),
          operationKey: input.operationKey,
          vulnClass: input.vulnClass,
          oracle: input.oracle,
          ...facts,
          exchangeIdsJson: JSON.stringify([...new Set(input.exchangeIds ?? [])]),
          evidenceJson: JSON.stringify(input.evidence ?? {}),
          attemptCount: 1,
          operatorDisposition: 'open',
          createdAt: now,
          updatedAt: now,
        })
        .run()
    } else {
      // A repeat attempt merges exchanges/evidence and keeps the operator disposition (never reopens a triaged lead).
      const prior = fromRow(existing)
      this.db
        .update(verificationLeads)
        .set({
          ...facts,
          exchangeIdsJson: JSON.stringify([
            ...new Set([...prior.exchangeIds, ...(input.exchangeIds ?? [])]),
          ]),
          evidenceJson: JSON.stringify({ ...prior.evidence, ...input.evidence }),
          attemptCount: sql`${verificationLeads.attemptCount} + 1`,
          updatedAt: now,
        })
        .where(eq(verificationLeads.id, existing.id))
        .run()
    }
    return fromRow(this.byIdentity(input)!)
  }

  /**
   * Retract a write-through lead the run later exculpated (refuted) or suppressed: deletes the row only while it is
   * still open and unsuperseded (operator triage and finding supersession are never erased). Returns the count.
   */
  retractVerificationLead(identity: VerificationLeadIdentity): number {
    assertLeadIdentity(identity)
    const t = verificationLeads
    return this.db
      .delete(t)
      .where(
        and(
          eq(t.runId, identity.runId),
          eq(t.origin, normalizeOrigin(identity.origin)),
          eq(t.operationKey, identity.operationKey),
          eq(t.vulnClass, identity.vulnClass),
          eq(t.oracle, identity.oracle),
          eq(t.operatorDisposition, 'open'),
          isNull(t.supersededByFindingId),
        ),
      )
      .returning({ id: t.id })
      .all().length
  }

  /** Leads of one run, oldest first; superseded leads only when `includeSuperseded`. */
  listVerificationLeadsForRun(
    runId: string,
    options: VerificationLeadListOptions = {},
  ): StoredVerificationLead[] {
    const t = verificationLeads
    return this.db
      .select()
      .from(t)
      .where(
        and(
          eq(t.runId, runId),
          options.includeSuperseded ? undefined : isNull(t.supersededByFindingId),
          options.disposition ? eq(t.operatorDisposition, options.disposition) : undefined,
        ),
      )
      .orderBy(asc(t.createdAt), asc(t.id))
      .all()
      .map(fromRow)
  }

  /** Count of live (non-superseded, non-dismissed) leads for one run (the same SQL the run rollups use). */
  countVerificationLeadsForRun(runId: string): number {
    return FindingCodec.countLiveLeadsByRunIds(this.source.client, [runId]).get(runId) ?? 0
  }

  /**
   * Mark every not-yet-superseded lead on `(runId, origin, operationKey)` superseded by `findingId`; returns the count.
   * BH16-04: matches the key as given AND its canonical lead form (`{orgId}` / `:orgId` -> `:id`, protocol `#<opId>`
   * kept), so a minted finding key supersedes leads saved by the rejection tap. A multiplexed key never matches an
   * opId-less or different-opId row on the same transport.
   */
  supersedeVerificationLeadByOperation(
    runId: string,
    origin: string,
    operationKey: string,
    findingId: string,
  ): number {
    if (!findingId.trim()) {
      throw new InvariantError(
        'invariant.verification_lead_supersede',
        'Superseding finding id is required.',
      )
    }
    const t = verificationLeads
    return this.db
      .update(t)
      .set({ supersededByFindingId: findingId, updatedAt: Date.now() })
      .where(
        and(
          eq(t.runId, runId),
          eq(t.origin, normalizeOrigin(origin)),
          inArray(t.operationKey, [
            ...new Set([operationKey, canonicalizeLeadOperationKey(operationKey)]),
          ]),
          isNull(t.supersededByFindingId),
        ),
      )
      .returning({ id: t.id })
      .all().length
  }

  /** Operator triage of one lead (`open` / `dismissed` / `reverify_requested`). */
  setVerificationLeadDisposition(
    runId: string,
    leadId: string,
    disposition: VerificationLeadDisposition,
    note?: string | null,
  ): StoredVerificationLead {
    const t = verificationLeads
    const row = this.db
      .update(t)
      .set({
        operatorDisposition: assertDisposition(disposition, leadId),
        operatorNote: storedOperatorNote(note, leadId),
        updatedAt: Date.now(),
      })
      .where(and(eq(t.runId, runId), eq(t.id, leadId)))
      .returning()
      .get()
    if (!row) throw new Error('Verification lead not found.')
    return fromRow(row)
  }
}
