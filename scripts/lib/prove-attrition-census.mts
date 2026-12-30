/**
 * Attrition census of one recorded run (`scripts/wave-forensics-summary.mjs`): how many proofs each structural wall of
 * the prove path cost, read from the run's own `kovo.sqlite` at `$0`. The caller's read-only handle holds one read
 * transaction, so every bucket comes from the same WAL snapshot and nothing is written.
 *
 * Two sources, never summed together:
 *   - the engine's cumulative counters (checkpoints + terminal event): rejected proofs by reason code. The per-name
 *     maximum is the run's count, also for a run killed before its terminal event;
 *   - the persisted kernel input snapshots: collisions, and rejections of the field-scope oracle.
 * A run that left no counters, or a store without the snapshot table, reports `null` there: unmeasured is not zero.
 */

/** The part of the summary's read-only handle the census needs. */
export interface CensusDb {
  readonly tables: ReadonlySet<string>
  all(sql: string, ...params: readonly string[]): readonly Record<string, unknown>[]
}

type CountsByCode = Readonly<Record<string, number>>

export interface ProveAttritionCensus {
  /** Rejected proofs by wall (`null`: the run recorded no engine counters). */
  readonly rejectedProofs: {
    /** Two oracles confirmed the same round, and the host kept neither. */
    readonly ambiguousMultiOracle: number
    /** No oracle accepted the round. A round that only lacked its witness label is counted here. */
    readonly universalNoCandidate: number
    /** Reason codes that say an effect was not witnessed. */
    readonly unwitnessed: CountsByCode
    /**
     * Scripts refused for misusing a `kovo.*` call. A malformed `PROVE_WITNESS_KINDS` label is one cause among several, and
     * the run does not record which, so this is an upper bound for it.
     */
    readonly sandboxApiMisuse: number
    /** C80: rejections of the `identity_binding` mode. */
    readonly identityBindingMode: CountsByCode
  } | null
  /** `null`: the store has no snapshot table. */
  readonly snapshots: {
    /** Probes judged more than once: only the last snapshot saved for such a probe stays linked to its verdict. */
    readonly collidingProbes: number
    /** Snapshots those probes' later ones displaced. */
    readonly displacedSnapshots: number
    /** C5: rejections of `field_scope_rls`. */
    readonly fieldScopeMode: CountsByCode
  } | null
}

/** Events whose detail carries the run's cumulative `engineCounters`. */
const COUNTER_EVENTS = [
  'v9.option7.counters_checkpoint',
  'v9.option7.completed',
  'v9.option7.failed',
] as const

const REJECTED = 'coding_prove.rejected.'
const IDENTITY_BINDING = 'coding_prove.identity_binding.'
const CONFIRMED = 'confirmed'
/** Reads of the mock identity provider's ledger, counted beside the mode's verdicts. */
const IDP_READS = 'idp_issuance.'

/** The one use of `snapshot_json`: SQLite groups by the probe's exchange id, and only the counts leave it. */
export const SNAPSHOT_PROBE_SQL = "json_extract(snapshot_json, '$.claims.probe')"

/** Reason codes only: anything else a store might hold in their place never reaches the summary. */
const REASON_CODE = /^[A-Za-z][A-Za-z0-9_]{0,79}$/

const countsOf = (rows: Iterable<readonly [string, number]>): CountsByCode =>
  Object.fromEntries(
    [...rows].filter(([code]) => REASON_CODE.test(code)).sort(([a], [b]) => (a < b ? -1 : 1)),
  )

function rejectedProofsOf(db: CensusDb, runId: string): ProveAttritionCensus['rejectedProofs'] {
  if (!db.tables.has('events')) return null
  const rows = db.all(
    `SELECT c.key AS name, max(c.value) AS n FROM events e, json_each(e.detail, '$.engineCounters') c
      WHERE e.run_id = ? AND e.kind IN (${COUNTER_EVENTS.map(() => '?').join(', ')})
        AND c.type IN ('integer', 'real') GROUP BY c.key`,
    runId,
    ...COUNTER_EVENTS,
  )
  if (rows.length === 0) return null
  const counters = new Map(rows.map(r => [String(r.name), Number(r.n)]))
  const under = (prefix: string): [string, number][] =>
    [...counters].flatMap(([name, n]) =>
      name.startsWith(prefix) ? [[name.slice(prefix.length), n]] : [],
    )
  const rejected = (code: string): number => counters.get(REJECTED + code) ?? 0
  return {
    ambiguousMultiOracle: rejected('ambiguous_multi_oracle'),
    universalNoCandidate: rejected('universal_no_candidate'),
    unwitnessed: countsOf(under(REJECTED).filter(([code]) => code.endsWith('unwitnessed'))),
    sandboxApiMisuse: rejected('sandbox_api_misuse'),
    identityBindingMode: countsOf(
      under(IDENTITY_BINDING).filter(([c]) => c !== CONFIRMED && !c.startsWith(IDP_READS)),
    ),
  }
}

function snapshotsOf(db: CensusDb, runId: string): ProveAttritionCensus['snapshots'] {
  if (!db.tables.has('kernel_input_snapshots')) return null
  const [collisions] = db.all(
    `SELECT count(*) AS probes, coalesce(sum(n - 1), 0) AS displaced FROM (
       SELECT count(*) AS n FROM kernel_input_snapshots
        WHERE run_id = ? AND ${SNAPSHOT_PROBE_SQL} IS NOT NULL GROUP BY ${SNAPSHOT_PROBE_SQL} HAVING n > 1)`,
    runId,
  )
  const fieldScope = db.all(
    `SELECT coalesce(reason_code, outcome) AS code, count(*) AS n FROM kernel_input_snapshots
      WHERE run_id = ? AND oracle = 'field_scope_rls' AND outcome <> 'confirmed' GROUP BY code`,
    runId,
  )
  return {
    collidingProbes: Number(collisions?.probes),
    displacedSnapshots: Number(collisions?.displaced),
    fieldScopeMode: countsOf(fieldScope.map(r => [String(r.code), Number(r.n)])),
  }
}

export const proveAttritionOf = (db: CensusDb, runId: string): ProveAttritionCensus => ({
  rejectedProofs: rejectedProofsOf(db, runId),
  snapshots: snapshotsOf(db, runId),
})

const listOf = (counts: CountsByCode): string =>
  Object.entries(counts)
    .map(([code, n]) => `${code}=${n}`)
    .join(', ') || '0'

/** The census as the summary's markdown lines. */
export function renderAttrition({ rejectedProofs, snapshots }: ProveAttritionCensus): string[] {
  const unmeasured = 'not measured'
  const proofs = (of: (r: NonNullable<typeof rejectedProofs>) => string | number): string =>
    rejectedProofs === null ? unmeasured : String(of(rejectedProofs))
  const saved = (of: (s: NonNullable<typeof snapshots>) => string): string =>
    snapshots === null ? unmeasured : of(snapshots)
  return [
    '',
    '| prove attrition | count |',
    '| --- | --- |',
    `| ambiguous_multi_oracle | ${proofs(r => r.ambiguousMultiOracle)} |`,
    `| universal_no_candidate | ${proofs(r => r.universalNoCandidate)} |`,
    `| unwitnessed | ${proofs(r => listOf(r.unwitnessed))} |`,
    `| sandbox_api_misuse (malformed witness labels included) | ${proofs(r => r.sandboxApiMisuse)} |`,
    `| snapshot collisions | ${saved(s => `${s.displacedSnapshots} displaced over ${s.collidingProbes} probes`)} |`,
    `| C5 field_scope_rls | ${saved(s => listOf(s.fieldScopeMode))} |`,
    `| C80 identity_binding | ${proofs(r => listOf(r.identityBindingMode))} |`,
  ]
}
