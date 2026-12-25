import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
} from '../core/dedup/finding-fingerprint.ts'
import type { StoreMigrationHooks } from './store-facade-migrations.ts'
import type { MigrationStep } from './store-session.ts'

/** Snake_case route words that finding fingerprints folded to `:id` up to schema v15 (`user_settings`). */
const FORMERLY_FOLDED_WORD_RE = /^[a-z]{2,10}_[a-z]{8,15}$/

interface FingerprintedRow {
  readonly id: string
  readonly runId: string
  readonly hash: string
  readonly origin: string | null
  readonly cwe: string | null
  readonly category: string | null
  readonly endpoint: string | null
  readonly method: string | null
  readonly exchangeIds: string | null
}

/**
 * Migration v16: re-key findings whose stored fingerprint folded a snake_case route word to `:id`, so a resumed run
 * that confirms the same operation again merges into its stored row. The concrete route is read from the row's endpoint,
 * else from its recorded exchanges, and only counts when its former template reproduces the stored hash. A row whose
 * exchanges name no such route, or several, keeps its key. Status and evidence never change, so the confirmation guard is
 * lifted for the rewrite (a row whose evidence was since retired must not block the open) and reinstalled in the same
 * transaction.
 */
export const findingFingerprintWordsMigration = ({
  installConfirmationGuards,
}: StoreMigrationHooks): MigrationStep => ({
  version: 16,
  name: 'v16_finding_fingerprint_static_words',
  up(ctx) {
    if (!ctx.tableExists('findings') || !ctx.tableExists('broker_exchanges')) return
    const rows = ctx.client
      .prepare(`
        SELECT id, run_id AS runId, fingerprint_hash AS hash,
          json_extract(finding, '$.origin') AS origin, json_extract(finding, '$.cwe') AS cwe,
          json_extract(finding, '$.category') AS category, json_extract(finding, '$.endpoint') AS endpoint,
          json_extract(finding, '$.method') AS method, json_extract(finding, '$.exchangeIds') AS exchangeIds
        FROM findings WHERE fingerprint_hash IS NOT NULL AND json_valid(finding)
      `)
      .all() as unknown as FingerprintedRow[]
    const exchangesOf = ctx.client.prepare(`
      SELECT method, path_and_query AS path FROM broker_exchanges
      WHERE run_id = ? AND id IN (SELECT value FROM json_each(?))
    `)
    const update = ctx.client.prepare(`
      UPDATE findings SET fingerprint_hash = ?, finding = CASE WHEN json_extract(finding, '$.endpoint') IS NULL
        THEN json_set(finding, '$.fingerprintHash', ?)
        ELSE json_set(finding, '$.fingerprintHash', ?, '$.endpoint', ?) END
      WHERE id = ?
    `)
    ctx.client.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_update')
    for (const row of rows) {
      const rekeyed = (path: string, method: string | null) => {
        const template = normalizeEndpointTemplate(path, { preserveCase: true })
        const former = template
          .split('/')
          .map(segment => (FORMERLY_FOLDED_WORD_RE.test(segment) ? ':id' : segment))
          .join('/')
        if (former === template) return []
        const hashOf = (endpoint: string) =>
          computeFindingFingerprint({
            origin: row.origin ?? '',
            cwe: row.cwe,
            category: row.category,
            endpoint,
            method,
          }).hash
        return hashOf(former) === row.hash ? [{ template, hash: hashOf(template) }] : []
      }
      const own = row.endpoint === null ? [] : rekeyed(row.endpoint, row.method)
      const found =
        own.length > 0
          ? own
          : (
              exchangesOf.all(row.runId, row.exchangeIds ?? '[]') as { method: string; path: string }[]
            ).flatMap(exchange => rekeyed(exchange.path, exchange.method))
      const [first] = found
      if (first === undefined || new Set(found.map(f => f.hash)).size !== 1) continue
      update.run(first.hash, first.hash, first.hash, first.template, row.id)
    }
    installConfirmationGuards(ctx)
  },
})
