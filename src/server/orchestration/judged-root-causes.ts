/**
 * What earlier closes of a run recorded about shared root causes (`disclosure-root-cause.ts`). A conviction counts only while
 * its row is exported: once its lead is retracted, or a Tier 1 finding supersedes it, what was folded into it is argued again.
 */
import type { StandingRootCause } from '../verify/policy-corroboration/disclosure-root-cause.ts'
import type { Tier2JudgedSession } from './run-session-judged.ts'

type RunStore = Pick<Tier2JudgedSession, 'run' | 'graph'>

/** The standing row of the lead an event names at `path`. */
const standingRowAt = (path: '$.leadId' | '$.reviewedAs'): string =>
  `JOIN policy_corroborated_assessments a
     ON a.run_id = e.run_id AND a.lead_id = json_extract(e.detail, '${path}')
   JOIN verification_leads l
     ON l.run_id = a.run_id AND l.id = a.lead_id AND l.superseded_by_finding_id IS NULL`

/** The root cause of every standing conviction, from the `judgedKind` events. */
export const standingRootCausesOf = (
  { run, graph }: RunStore,
  judgedKind: string,
): readonly StandingRootCause[] =>
  graph.storage.client
    .prepare(
      `SELECT json_extract(e.detail, '$.rootCause') AS rootCause, a.lead_id AS leadId, a.method AS method
       FROM events e ${standingRowAt('$.leadId')}
       WHERE e.run_id = ? AND e.kind = ? AND json_extract(e.detail, '$.rootCause') <> 'none'`,
    )
    .all(run.id, judgedKind)
    .map(row => ({
      rootCause: String(row['rootCause']),
      leadId: String(row['leadId']),
      method: String(row['method']),
    }))

/** The conviction keys of the leads folded into a standing conviction, from the `foldedKind` events. */
export const foldedConvictionKeysOf = (
  { run, graph }: RunStore,
  foldedKind: string,
): readonly { readonly key: string; readonly leadId: string }[] =>
  graph.storage.client
    .prepare(
      `SELECT json_extract(e.detail, '$.convictionKey') AS key, json_extract(e.detail, '$.leadId') AS leadId
       FROM events e ${standingRowAt('$.reviewedAs')}
       WHERE e.run_id = ? AND e.kind = ? AND json_extract(e.detail, '$.convictionKey') IS NOT NULL`,
    )
    .all(run.id, foldedKind)
    .map(({ key, leadId }) => ({ key: String(key), leadId: String(leadId) }))
