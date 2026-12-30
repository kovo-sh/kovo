/**
 * C19 unverified verification leads: the dedicated, finding-free store for candidates the confirmation kernel did not
 * (yet) confirm. Leads never carry severity, a replay spec, or a verification tier, and never inflate
 * `findingCount` / `confirmedCount`. Exposed on the `Store` facade (`upsertVerificationLead`, ...).
 *
 * Identity: one row per `(runId, origin, operationKey, vulnClass, oracle)`; a repeat write brings the row to the lead's
 * current facts and witnesses, bumps `attemptCount` when it carries a new exchange or witness, and keeps the id and
 * operator disposition; one that states another sealed effect leaves an event (`LEAD_EFFECT_REPLACED_EVENT`); an
 * unchanged lead writes nothing. The run close reconciles all its leads in one IMMEDIATE transaction
 * (`reconcileRunLeads`). A confirmed finding on the same `(runId, origin, operationKey)` supersedes every open lead
 * there (`FindingSink.confirm`).
 */
import { randomUUID } from 'node:crypto'
import type { DatabaseSync } from 'node:sqlite'
import { and, asc, eq, isNull, sql } from 'drizzle-orm'
import { z } from 'zod'
import { FindingCodec } from '../../core/dedup/finding-codec.ts'
import { normalizeOrigin } from '../../core/dedup/finding-fingerprint.ts'
import {
  canonicalizeLeadOperationKey,
  withoutObjectSelector,
} from '../../core/url/lead-operation-key.ts'
import { storedWitnessSnapshotIds } from '../../../lead.ts'
import { storedOperatorNote } from '../operator-note.ts'
import { verificationLeads } from '../schema.ts'
import { InvariantError } from '../store-session.ts'
import type { DbSession, StoreDb } from '../store-session-types.ts'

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

/** A stored lead whose JSON column did not hold its declared shape; the write replaced it with the admitted facts. */
export interface MalformedLeadColumn {
  readonly leadId: string
  readonly column: LeadJsonColumn
}

/**
 * What `reconcileRunLeads` left: the reviewable admitted rows, how many stale open rows it deleted, and the admitted
 * rows it found corrupt and rewrote.
 */
export interface ReconciledRunLeads {
  readonly leads: readonly StoredVerificationLead[]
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

const isDisposition = (value: string): value is VerificationLeadDisposition =>
  (verificationLeadDispositions as readonly string[]).includes(value)

function assertDisposition(value: string, leadId: string): VerificationLeadDisposition {
  if (isDisposition(value)) return value
  throw new InvariantError(
    'invariant.verification_lead_disposition',
    `Lead ${leadId} has unknown operator disposition "${value}".`,
  )
}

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
      operatorDisposition: assertDisposition(row.operatorDisposition, row.id),
    },
  }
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
   * Atomically write one lead: insert it, or bring its `(run, origin, operation, class, oracle)` row to these facts. A
   * replayed attempt writes nothing; the row id and the operator disposition always survive.
   */
  upsertVerificationLead(input: VerificationLeadInput): StoredVerificationLead {
    assertLeadIdentity(input)
    return this.source.transaction(() => this.writeLead(input).lead, { behavior: 'immediate' })
  }

  /**
   * Make the run's stored leads exactly what this close admitted, in one transaction: write every admitted lead and
   * delete each open, unsuperseded row it no longer admits (newer wire evidence refuted it). Operator triage and
   * finding supersession are never erased. `leads` are the reviewable admitted rows, in admission order: a dismissed or
   * superseded one is left out, and a `reverify_requested` one keeps its id and disposition. A stale row is deleted
   * without being decoded, so its corruption never rolls back the healthy leads.
   */
  reconcileRunLeads(runId: string, admitted: readonly VerificationLeadInput[]): ReconciledRunLeads {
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
        const written = admitted.map(input => this.writeLead(input))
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
        return { leads, retracted: stale.length, malformedExisting }
      },
      { behavior: 'immediate' },
    )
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
          operatorDisposition: 'open',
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
   * Mark every not-yet-superseded lead on `(runId, origin, operationKey)` whose class the finding settles superseded by
   * `findingId`; returns the count. `settles` decides per lead class: a lead of any other class stays open.
   * BH16-04: matches the key as given AND its canonical lead form (`{orgId}` / `:orgId` -> `:id`, protocol `#<opId>`
   * kept), so a minted finding key supersedes leads saved by the rejection tap. A multiplexed key never matches an
   * opId-less or different-opId row on the same transport. A finding's key names no object selector, so it settles the
   * leads of every selector on its operation.
   */
  supersedeVerificationLeadByOperation(
    runId: string,
    origin: string,
    operationKey: string,
    findingId: string,
    settles: (leadVulnClass: string) => boolean,
  ): number {
    if (!findingId.trim()) {
      throw new InvariantError(
        'invariant.verification_lead_supersede',
        'Superseding finding id is required.',
      )
    }
    const t = verificationLeads
    const named = new Set([operationKey, canonicalizeLeadOperationKey(operationKey)])
    const settled = this.db
      .select({ id: t.id, vulnClass: t.vulnClass, operationKey: t.operationKey })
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
          (named.has(l.operationKey) || named.has(withoutObjectSelector(l.operationKey))) &&
          settles(l.vulnClass),
      )
    for (const { id } of settled)
      this.db
        .update(t)
        .set({ supersededByFindingId: findingId, updatedAt: Date.now() })
        .where(eq(t.id, id))
        .run()
    return settled.length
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
        operatorNote: storedOperatorNote(note, `Lead ${leadId}`),
        updatedAt: Date.now(),
      })
      .where(and(eq(t.runId, runId), eq(t.id, leadId)))
      .returning()
      .get()
    if (!row) throw new Error('Verification lead not found.')
    return fromRow(row)
  }
}
