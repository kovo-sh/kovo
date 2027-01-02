/**
 * Read-only queries for the steps of one finding: which exchanges are a control, who opened a page after a request, and what a
 * reviewer argued.
 */
import type { DatabaseSync } from 'node:sqlite'
import { and, eq, isNull, sql } from 'drizzle-orm'
import { z } from 'zod'
import * as tables from '../schema.ts'
import type { StoreDb } from '../store-session.ts'

/** The exchanges a confirmed proof of the run used as its control. A proof that names none adds none. */
export function confirmedControlIds(client: DatabaseSync, runId: string): ReadonlySet<string> {
  const rows = client
    .prepare(
      `SELECT DISTINCT control.value AS id
       FROM kernel_input_snapshots AS s, json_each(s.snapshot_json, '$.claims.controls') AS control
       WHERE s.run_id = ? AND s.outcome = 'confirmed'`,
    )
    .all(runId)
  return new Set(rows.flatMap(({ id }) => (typeof id === 'string' ? [id] : [])))
}

/** The sealed attempts of the run that `ids` name, as stored; one that is not on record is left out. */
export function sealedAttemptsOf(
  client: DatabaseSync,
  runId: string,
  ids: readonly string[],
): readonly string[] {
  const rows = client
    .prepare(
      `SELECT snapshot_json AS json FROM kernel_input_snapshots
       WHERE run_id = ? AND id IN (SELECT value FROM json_each(?)) ORDER BY attempt_index`,
    )
    .all(runId, JSON.stringify(ids))
  return rows.flatMap(({ json }) => (typeof json === 'string' ? [json] : []))
}

/** The accounts (`null`: nobody signed in) that opened a page after exchange `afterId`, in the same copy of the app. */
export function accountsThatOpened(
  db: StoreDb,
  page: {
    readonly runId: string
    readonly afterId: string
    readonly forkId: string | null
    readonly origin: string
    readonly pathAndQuery: string
  },
): readonly (string | null)[] {
  const x = tables.brokerExchanges
  const after = sql`(SELECT rowid FROM ${x} WHERE id = ${page.afterId})`
  return db
    .selectDistinct({ account: x.personaHandle })
    .from(x)
    .where(
      and(
        eq(x.runId, page.runId),
        // The host's own identity reads open no page for the scan.
        isNull(x.exchangeKind),
        eq(x.origin, page.origin),
        eq(x.pathAndQuery, page.pathAndQuery),
        eq(x.method, 'GET'),
        page.forkId === null ? isNull(x.forkId) : eq(x.forkId, page.forkId),
        sql`${x.status} BETWEEN 200 AND 299`,
        sql`${x}.rowid > ${after}`,
      ),
    )
    .all()
    .map(({ account }) => account)
}

/** How sure the reviewer was of a judged row; `unstated`: its run recorded no level. */
export const UNSTATED_CONFIDENCE = 'unstated' as const
export type JudgedConfidence = JudgedCase['confidence']

const judgedCaseSchema = z
  .object({
    leadId: z.string(),
    packetSha256: z.string(),
    confidence: z.enum(['high', 'medium']).optional(),
    reasoning: z.string().optional(),
    /** What a run recorded before confidence levels holds instead. */
    violationCase: z.string().optional(),
    effect: z.object({
      kind: z.string(),
      /** The request that showed the effect: a lead may be judged on another attempt than its first. */
      probeExchangeId: z.string(),
      changed: z.array(z.string()).default([]),
    }),
  })
  .transform(({ confidence, reasoning, violationCase, ...known }, ctx) => {
    const argued = reasoning ?? violationCase
    if (argued === undefined) {
      ctx.addIssue({ code: 'custom', message: 'the event argues no case' })
      return z.NEVER
    }
    return { ...known, confidence: confidence ?? UNSTATED_CONFIDENCE, reasoning: argued }
  })
export type JudgedCase = z.infer<typeof judgedCaseSchema>

/** The case a stored assessment was recorded from, the last one when its row was replaced (`undefined`: not on record). */
export const judgedCaseOf = (
  cases: readonly JudgedCase[],
  row: Pick<JudgedCase, 'leadId' | 'packetSha256'>,
): JudgedCase | undefined =>
  cases.findLast(c => c.leadId === row.leadId && c.packetSha256 === row.packetSha256)

/** What the reviewer argued for each lead it judged a fault, from the run's events of `kind`. A malformed one is left out. */
export function judgedCasesOf(db: StoreDb, runId: string, kind: string): readonly JudgedCase[] {
  const { events } = tables
  return db
    .select({ detail: events.detail })
    .from(events)
    .where(and(eq(events.runId, runId), eq(events.kind, kind)))
    .orderBy(events.id)
    .all()
    .flatMap(({ detail }) => {
      const read = judgedCaseSchema.safeParse(detail)
      return read.success ? [read.data] : []
    })
}
