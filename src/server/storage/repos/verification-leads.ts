/**
 * C19 unverified verification leads: the dedicated, finding-free store for candidates the confirmation kernel did not
 * (yet) confirm. Leads never carry severity, a replay spec, or a verification tier, and never inflate
 * `findingCount` / `confirmedCount`. Exposed on the `Store` facade (`upsertVerificationLead`, ...).
 *
 * Identity: one row per `(runId, origin, operationKey, vulnClass, oracle)`; a repeat write brings the row to the lead's
 * current facts and witnesses, bumps `attemptCount` when it carries a new exchange or witness, and keeps the id and
 * operator disposition; one that states another sealed effect leaves an event (`LEAD_EFFECT_REPLACED_EVENT`); an
 * unchanged lead writes nothing. The run close reconciles all its leads in one IMMEDIATE transaction
 * (`reconcileRunLeads`). A confirmed finding supersedes every open lead of its run and origin that it settles and whose
 * operation it covers (`confirmedOperationKeyCovers`, asked by `FindingSink.confirm`).
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, asc, eq, isNull, sql } from 'drizzle-orm'
import { z } from 'zod'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import type { StoredFindingId } from '../../core/ids/finding-id.ts'
import {
  confirmedOperationKeyCovers,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { storedWitnessSnapshotIds } from '../../../lead.ts'
import { unwrapOrThrow } from '../../core/fx/result.ts'
import { own } from '../../interlock/owner.ts'
import {
  type Decision,
  loadReview,
  OnReview,
  Review,
  review,
  type Said,
  saveReview,
} from '../lead-review-machine.ts'
import { storedOperatorNote } from '../operator-note.ts'
import { verificationLeads } from '../schema.ts'
import { InvariantError } from '../store-session.ts'
import type { DbSession, StoreDb } from '../store-session-types.ts'

/** What a finding on a lead's operation is asked about the lead. One unreadable lead never fails a confirm. */
export type LeadToSettle = Pick<StoredVerificationLead, 'vulnClass' | 'kisSnapshotId'> & {
  readonly evidence: StoredVerificationLead['evidence'] | 'malformed'
}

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
  readonly operatorDisposition: Said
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
  readonly disposition?: Said
}

/** A stored lead whose JSON column did not hold its declared shape; the write replaced it with the admitted facts. */
export interface MalformedLeadColumn {
  readonly leadId: string
  readonly column: LeadJsonColumn
}

/**
 * What `reconcileRunLeads` left: the reviewable admitted rows, the ids of the replaced rows it opened again (a dismissed
 * one too), how many stale open rows it deleted, and the admitted rows it found corrupt and rewrote.
 */
export interface ReconciledRunLeads {
  readonly leads: readonly StoredVerificationLead[]
  readonly reopened: readonly string[]
  readonly retracted: number
  readonly malformedExisting: readonly MalformedLeadColumn[]
}

interface WrittenLead {
  readonly lead: StoredVerificationLead
  /** The corrupt prior row this write replaced (`null`: none, or it was readable). */
  readonly replacedMalformed: MalformedLeadColumn | null
}

/** Lead identity (the `verification_leads_identity` unique index). */
type VerificationLeadIdentity = Pick<
  VerificationLeadInput,
  'runId' | 'origin' | 'operationKey' | 'vulnClass' | 'oracle'
>

interface VerificationLeadsSource {
  readonly db: StoreDb
  readonly client: DatabaseSync
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
  readonly event: DbSession['event']
}

/** A lead write put another sealed effect in the slot of an earlier one. */
export const LEAD_EFFECT_REPLACED_EVENT = 'verification_lead.effect_replaced'

type LeadRow = typeof verificationLeads.$inferSelect

/** Whether `input` carries an exchange or sealed witness the row does not hold yet. */
function carriesNewAttempt(prior: StoredVerificationLead, input: VerificationLeadInput): boolean {
  const known = new Set([
    ...prior.exchangeIds,
    ...(storedWitnessSnapshotIds(prior.evidence) ?? []),
    ...(prior.kisSnapshotId === null ? [] : [prior.kisSnapshotId]),
  ])
  const carried = [
    ...(input.exchangeIds ?? []),
    ...(storedWitnessSnapshotIds(input.evidence ?? {}) ?? []),
  ]
  return carried.some(id => !known.has(id))
}

/** The probe exchange whose effect a lead states: every sealed lead lists it first (`run-session-leads.ts`). */
const probeExchangeOf = (exchangeIds: readonly string[] | undefined): string | null =>
  exchangeIds?.[0] ?? null

type LeadJsonColumn = 'exchange_ids_json' | 'evidence_json'

/** A stored lead row read against its declared JSON shapes: the lead, or the column that does not hold one. */
type LeadRowDecode =
  | { readonly kind: 'decoded'; readonly lead: StoredVerificationLead }
  | { readonly kind: 'malformed'; readonly leadId: string; readonly column: LeadJsonColumn }

const exchangeIdsShape = z.array(z.string())
const evidenceShape = z.record(z.string(), z.unknown())

/** The parsed text, or `undefined` (no JSON text parses to it, so every shape above rejects it). */
function jsonOf(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

function decodeRow(row: LeadRow): LeadRowDecode {
  const { exchangeIdsJson, evidenceJson, ...rest } = row
  const malformed = (column: LeadJsonColumn): LeadRowDecode => ({
    kind: 'malformed',
    leadId: row.id,
    column,
  })
  const exchangeIds = exchangeIdsShape.safeParse(jsonOf(exchangeIdsJson))
  if (!exchangeIds.success) return malformed('exchange_ids_json')
  const evidence = evidenceShape.safeParse(jsonOf(evidenceJson))
  if (!evidence.success) return malformed('evidence_json')
  return {
    kind: 'decoded',
    lead: {
      ...rest,
      exchangeIds: exchangeIds.data,
      evidence: evidence.data,
    },
  }
}

function leadToSettleOf({
  vulnClass,
  kisSnapshotId,
  evidenceJson,
}: Pick<LeadRow, 'vulnClass' | 'kisSnapshotId' | 'evidenceJson'>): LeadToSettle {
  const evidence = evidenceShape.safeParse(jsonOf(evidenceJson))
  return { vulnClass, kisSnapshotId, evidence: evidence.success ? evidence.data : 'malformed' }
}

function fromRow(row: LeadRow): StoredVerificationLead {
  const read = decodeRow(row)
  if (read.kind === 'decoded') return read.lead
  throw new InvariantError(
    'invariant.verification_lead_json',
    `verification_leads.${read.column} of lead ${read.leadId} is not valid JSON of its declared shape.`,
  )
}

function assertLeadIdentity(identity: VerificationLeadIdentity): void {
  for (const key of ['runId', 'origin', 'operationKey', 'vulnClass', 'oracle'] as const) {
    if (!identity[key]?.trim()) {
      throw new InvariantError('invariant.verification_lead_identity', `Lead ${key} is required.`)
    }
  }
}

/** The one writer of a lead's review. */
const ownReviews = (store: VerificationLeadsSource) =>
  own(review, {
    store,
    table: 'verification_leads',
    columns: ['operator_disposition', 'superseded_by_finding_id'],
    save: saveReview,
    load: loadReview,
    born: [Review.Open()],
    deletable: ['Open', 'Decided', 'Replaced'],
    together: () => {},
  })

/** Leads of one run, oldest first; superseded leads only when `includeSuperseded`. */
export function verificationLeadsOfRun(
  db: StoreDb,
  runId: string,
  options: VerificationLeadListOptions = {},
): StoredVerificationLead[] {
  const t = verificationLeads
  return db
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

export class VerificationLeadsRepository {
  /** The owning facade; `db` / `client` are read per query so a replaced handle is always honoured. */
  private readonly source: VerificationLeadsSource

  private readonly reviews: ReturnType<typeof ownReviews>

  constructor(source: VerificationLeadsSource) {
    this.source = source
    this.reviews = ownReviews(source)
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
   * Atomically write one lead: insert it, or bring its `(run, origin, operation, class, oracle)` row to these facts. A
   * replayed attempt writes nothing; the row id and the operator disposition always survive.
   */
  upsertVerificationLead(input: VerificationLeadInput): StoredVerificationLead {
    assertLeadIdentity(input)
    return this.source.transaction(() => this.writeLead(input).lead, { behavior: 'immediate' })
  }

  /**
   * Make the run's stored leads exactly what this close admitted, in one transaction: write every admitted lead and
   * delete each open, unsuperseded row it no longer admits (newer wire evidence refuted it). Operator triage is never
   * erased. An admitted lead whose row a finding replaced opens again, with what the operator had said, if `mayReopen`
   * says so of that lead; any other stays replaced. `leads` are the reviewable admitted rows, in admission order: a
   * dismissed or superseded one is left out, and a `reverify_requested` one keeps its id and disposition. A stale row is
   * deleted without being decoded, so its corruption never rolls back the healthy leads.
   */
  reconcileRunLeads(
    runId: string,
    admitted: readonly VerificationLeadInput[],
    mayReopen: (lead: VerificationLeadInput) => boolean,
  ): ReconciledRunLeads {
    for (const input of admitted) {
      assertLeadIdentity(input)
      if (input.runId !== runId)
        throw new InvariantError(
          'invariant.verification_lead_run',
          `Lead of run ${input.runId} cannot reconcile run ${runId}.`,
        )
    }
    return this.source.transaction(
      () => {
        const reopened: string[] = []
        const written = admitted.map(input => {
          const row = this.writeLead(input)
          if (row.lead.supersededByFindingId === null || !mayReopen(input)) return row
          reopened.push(row.lead.id)
          return { ...row, lead: this.reopen(row.lead.id) }
        })
        const kept = new Set(written.map(w => w.lead.id))
        const t = verificationLeads
        const stale = this.db
          .select({ id: t.id })
          .from(t)
          .where(
            and(
              eq(t.runId, runId),
              isNull(t.supersededByFindingId),
              eq(t.operatorDisposition, 'open'),
            ),
          )
          .all()
          .filter(l => !kept.has(l.id))
        for (const { id } of stale) this.db.delete(t).where(eq(t.id, id)).run()
        const leads = written
          .map(w => w.lead)
          .filter(l => l.operatorDisposition !== 'dismissed' && l.supersededByFindingId === null)
        const malformedExisting = written.flatMap(w => w.replacedMalformed ?? [])
        return { leads, reopened, retracted: stale.length, malformedExisting }
      },
      { behavior: 'immediate' },
    )
  }

  /**
   * Bring the leads an older Kovo stored under another name of their claim to the name `claimOf` gives, with their id,
   * operator decision and note; returns the count. Where the claim already has a row of its own, both stay as they are.
   */
  renameLeadClaims(runId: string, claimOf: (stored: string) => string): number {
    const t = verificationLeads
    return this.source.transaction(
      () => {
        const rows = this.db.select().from(t).where(eq(t.runId, runId)).all()
        const renamed = rows.flatMap(({ id, origin, operationKey, ...stored }) => {
          const vulnClass = claimOf(stored.vulnClass)
          const oracle = claimOf(stored.oracle)
          if (vulnClass === stored.vulnClass && oracle === stored.oracle) return []
          const held = this.byIdentity({ runId, origin, operationKey, vulnClass, oracle })
          return held === undefined ? [{ id, vulnClass, oracle }] : []
        })
        for (const { id, vulnClass, oracle } of renamed)
          this.db.update(t).set({ vulnClass, oracle }).where(eq(t.id, id)).run()
        return renamed.length
      },
      { behavior: 'immediate' },
    )
  }

  private reopen(id: string): StoredVerificationLead {
    unwrapOrThrow(this.reviews.send(id, OnReview.Reopen()), no => new Error(no))
    const t = verificationLeads
    const touched = this.db.update(t).set({ updatedAt: Date.now() }).where(eq(t.id, id)).returning()
    return fromRow(touched.all()[0]!)
  }

  private writeLead(input: VerificationLeadInput): WrittenLead {
    const now = Date.now()
    let replacedMalformed: MalformedLeadColumn | null = null
    const existing = this.byIdentity(input)
    const facts = {
      method: input.method.toUpperCase(),
      pathTemplate: input.pathTemplate,
      ...(input.rejectCode !== undefined ? { rejectCode: input.rejectCode } : {}),
      ...(input.admitClass !== undefined ? { admitClass: input.admitClass } : {}),
      ...(input.missingFact !== undefined ? { missingFact: input.missingFact } : {}),
      ...(input.witnessKind !== undefined ? { witnessKind: input.witnessKind } : {}),
      ...(input.kisSnapshotId !== undefined ? { kisSnapshotId: input.kisSnapshotId } : {}),
      exchangeIdsJson: JSON.stringify([...new Set(input.exchangeIds ?? [])]),
      evidenceJson: JSON.stringify(input.evidence ?? {}),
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
          attemptCount: 1,
          createdAt: now,
          updatedAt: now,
        })
        .run()
    } else {
      const changed = (Object.keys(facts) as (keyof typeof facts)[]).some(
        key => existing[key] !== facts[key],
      )
      if (!changed) return { lead: fromRow(existing), replacedMalformed }
      const prior = decodeRow(existing)
      if (prior.kind === 'malformed')
        replacedMalformed = { leadId: prior.leadId, column: prior.column }
      // An unreadable row cannot show what it already held, so its repair never counts as a new attempt.
      if (prior.kind === 'decoded') this.reportReplacedEffect(prior.lead, input)
      const attempts = prior.kind === 'decoded' && carriesNewAttempt(prior.lead, input) ? 1 : 0
      this.db
        .update(verificationLeads)
        .set({
          ...facts,
          attemptCount: sql`${verificationLeads.attemptCount} + ${attempts}`,
          updatedAt: now,
        })
        .where(eq(verificationLeads.id, existing.id))
        .run()
    }
    return { lead: fromRow(this.byIdentity(input)!), replacedMalformed }
  }

  /** Never a silent overwrite: names both effects, and whether the lead still cites the earlier one as a witness. */
  private reportReplacedEffect(prior: StoredVerificationLead, input: VerificationLeadInput): void {
    const replaced = probeExchangeOf(prior.exchangeIds)
    const by = probeExchangeOf(input.exchangeIds)
    if (replaced === null || replaced === by) return
    const cited = storedWitnessSnapshotIds(input.evidence ?? {}) ?? []
    this.source.event(
      input.runId,
      LEAD_EFFECT_REPLACED_EVENT,
      'A review lead now states another sealed effect.',
      {
        leadId: prior.id,
        operationKey: prior.operationKey,
        vulnClass: prior.vulnClass,
        oracle: prior.oracle,
        replacedProbeExchangeId: replaced,
        replacedKisSnapshotId: prior.kisSnapshotId,
        probeExchangeId: by,
        kisSnapshotId: input.kisSnapshotId ?? null,
        isStillWitness: prior.kisSnapshotId !== null && cited.includes(prior.kisSnapshotId),
      },
    )
  }

  listVerificationLeadsForRun(
    runId: string,
    options: VerificationLeadListOptions = {},
  ): StoredVerificationLead[] {
    return verificationLeadsOfRun(this.db, runId, options)
  }

  /** Count of live (non-superseded, non-dismissed) leads for one run (the same SQL the run rollups use). */
  countVerificationLeadsForRun(runId: string): number {
    return FindingCodec.countLiveLeadsByRunIds(this.source.client, [runId]).get(runId) ?? 0
  }

  /**
   * Mark every not-yet-superseded lead of `(runId, origin)` that the finding covers and settles superseded by
   * `findingId`; returns the count. `operationKey` is the operation the finding proved (`provedOperationOf`), never an
   * inventory template, and `confirmedOperationKeyCovers` compares it with the lead's, as the lead selection does.
   * `settles` decides per lead: one that claims anything else stays open.
   */
  supersedeVerificationLeadByOperation(
    runId: string,
    origin: string,
    operationKey: LeadOperationKey,
    findingId: StoredFindingId,
    settles: (lead: LeadToSettle) => boolean,
  ): number {
    if (!findingId.trim()) {
      throw new InvariantError(
        'invariant.verification_lead_supersede',
        'Superseding finding id is required.',
      )
    }
    const t = verificationLeads
    return this.source.transaction(
      () => {
        const settled = this.db
          .select({
            ...{ id: t.id, vulnClass: t.vulnClass, operationKey: t.operationKey },
            ...{ kisSnapshotId: t.kisSnapshotId, evidenceJson: t.evidenceJson },
          })
          .from(t)
          .where(
            and(
              eq(t.runId, runId),
              eq(t.origin, normalizeOrigin(origin)),
              isNull(t.supersededByFindingId),
            ),
          )
          .all()
          .filter(
            l =>
              confirmedOperationKeyCovers(operationKey, l.operationKey) &&
              settles(leadToSettleOf(l)),
          )
        for (const { id } of settled) {
          unwrapOrThrow(this.reviews.send(id, OnReview.Replace({ findingId })), no => new Error(no))
          this.db.update(t).set({ updatedAt: Date.now() }).where(eq(t.id, id)).run()
        }
        return settled.length
      },
      { behavior: 'immediate' },
    )
  }

  /** What the operator decided about one lead, with the note that says why. */
  setVerificationLeadDisposition(
    runId: string,
    leadId: string,
    decision: Decision,
    note?: string | null,
  ): StoredVerificationLead {
    const t = verificationLeads
    return this.source.transaction(
      () => {
        const lead = and(eq(t.runId, runId), eq(t.id, leadId))
        if (!this.db.select({ id: t.id }).from(t).where(lead).get())
          throw new Error('Verification lead not found.')
        unwrapOrThrow(this.reviews.send(leadId, OnReview.Decide({ decision })), no => new Error(no))
        const notes = {
          operatorNote: storedOperatorNote(note, `Lead ${leadId}`),
          updatedAt: Date.now(),
        }
        return fromRow(this.db.update(t).set(notes).where(lead).returning().all()[0]!)
      },
      { behavior: 'immediate' },
    )
  }
}
