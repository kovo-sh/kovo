import { join } from 'node:path'
import {
  computeFindingFingerprint,
  normalizeEndpointTemplate,
} from '../core/dedup/finding-fingerprint.ts'
import { parseBlobRef } from '../core/ids/custody-ids.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import {
  protocolOpIdOf,
  splitOperationSuffix,
  withOperationSuffix,
} from '../protocol/operation-key.ts'
import { decodeRows, sqlNullable, sqlText, type RowCodec } from './repos/decode-row.ts'
import { artifactShardFile, readBlobFile, tenantBlobFile } from './store-session-files.ts'
import type { MigrationContext, MigrationStep } from './store-session.ts'

const isLowercaseWord = (v: string): boolean => [...v].every(ch => ch >= 'a' && ch <= 'z')

/** A 2-10 and an 8-15 letter word: the snake_case pair fingerprints folded to `:id` up to schema v15 (`user_settings`). */
function isFormerlyFoldedWord(segment: string): boolean {
  const [head = '', tail = '', ...rest] = segment.split('_')
  if (rest.length > 0 || !isLowercaseWord(head) || !isLowercaseWord(tail)) return false
  return head.length >= 2 && head.length <= 10 && tail.length >= 8 && tail.length <= 15
}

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

const fingerprintedRowCodec: RowCodec<FingerprintedRow> = {
  source: 'findings',
  columns: {
    id: sqlText,
    runId: sqlText,
    hash: sqlText,
    origin: sqlNullable(sqlText),
    cwe: sqlNullable(sqlText),
    category: sqlNullable(sqlText),
    endpoint: sqlNullable(sqlText),
    method: sqlNullable(sqlText),
    exchangeIds: sqlNullable(sqlText),
  },
}

interface CitedExchangeRow {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: string
  readonly bodyId: string | null
  readonly tenantId: string
}

const citedExchangeCodec: RowCodec<CitedExchangeRow> = {
  source: 'broker_exchanges',
  columns: {
    origin: sqlText,
    method: sqlText,
    path: sqlText,
    headers: sqlText,
    bodyId: sqlNullable(sqlText),
    tenantId: sqlText,
  },
}

/** `template` as fingerprints spelled it up to schema v15 (a protocol `#<opId>` suffix is never folded). */
function formerTemplateOf(template: string): string {
  const { path, opId } = splitOperationSuffix(template)
  const folded = path
    .split('/')
    .map(segment => (isFormerlyFoldedWord(segment) ? ':id' : segment))
    .join('/')
  return withOperationSuffix(folded, opId)
}

/**
 * Stored request body of one exchange, or `undefined` when it had none or its blob is gone or damaged. One that cannot be
 * read is named and must not block the store open: without it the finding keeps its key, and the next open tries again.
 */
function requestBodyOf(
  directory: string,
  runId: string,
  row: CitedExchangeRow,
): string | undefined {
  const blobId = parseBlobRef(row.bodyId)
  if (blobId === null) return undefined
  const places = [
    tenantBlobFile(directory, row.tenantId, blobId),
    artifactShardFile(directory, runId, blobId, 'blobs'),
    join(directory, 'artifacts', `${blobId}.txt`),
  ]
  try {
    for (const place of places) {
      const bytes = readBlobFile(place, blobId)
      if (bytes !== null) return bytes.toString('utf8')
    }
    return undefined
  } catch (error) {
    if (error instanceof TypeError) throw error
    const { code } = error as NodeJS.ErrnoException
    console.warn(
      JSON.stringify({ type: 'storage.fingerprint.body_unreadable', runId, blobId, code }),
    )
    return undefined
  }
}

/** Protocol opId a recorded exchange decodes to (the shared decoder confirmations use); `''` for REST. */
function exchangeOpId(directory: string, runId: string, row: CitedExchangeRow): string {
  const decoded = decodeProtocolRequest({
    origin: row.origin,
    method: row.method,
    path: row.path,
    headers: JSON.parse(row.headers) as Record<string, string>,
    body: requestBodyOf(directory, runId, row),
  })
  return protocolOpIdOf(decoded.opId)
}

/** Stamps v16. The rewrite itself is {@link rekeyFoldedFindingFingerprints}, which every store open runs. */
export const FINDING_FINGERPRINT_WORDS_MIGRATION: MigrationStep = {
  version: 16,
  name: 'v16_finding_fingerprint_static_words',
  up() {},
}

/**
 * Re-key findings whose stored fingerprint folded a snake_case route word to `:id`, so a resumed run that confirms the
 * same operation again merges into its stored row. The hash covers the inputs of `confirmedFindingFingerprint`,
 * protocol opId included (decoded from the row's recorded exchanges). The concrete route is read from the row's endpoint,
 * else from those exchanges, and only counts when its former template reproduces the stored hash. A row whose exchanges
 * name no such route, or several, keeps its key; so does one whose hash an exchange explains without the folding (a real
 * id), which also makes a second pass change nothing.
 *
 * Runs on every store open inside the startup repair transaction, so stores already stamped v16 gain it. Status and
 * evidence never change, so the confirmation UPDATE guard is lifted for the rewrite (a row whose evidence was since
 * retired must not block the open); the caller reinstalls it in the same transaction.
 */
export function rekeyFoldedFindingFingerprints(ctx: MigrationContext, directory: string): void {
  if (!ctx.tableExists('findings') || !ctx.tableExists('broker_exchanges')) return
  const findings = ctx.client.prepare(`
      SELECT id, run_id AS runId, fingerprint_hash AS hash,
        json_extract(finding, '$.origin') AS origin, json_extract(finding, '$.cwe') AS cwe,
        json_extract(finding, '$.category') AS category, json_extract(finding, '$.endpoint') AS endpoint,
        json_extract(finding, '$.method') AS method, json_extract(finding, '$.exchangeIds') AS exchangeIds
      FROM findings WHERE fingerprint_hash IS NOT NULL AND json_valid(finding)
    `)
  const exchangesOf = ctx.client.prepare(`
    SELECT e.origin, e.method, e.path_and_query AS path, e.req_body_artifact_id AS bodyId,
      CASE WHEN json_valid(e.req_headers) THEN e.req_headers ELSE '{}' END AS headers,
      COALESCE(NULLIF(r.tenant_id, 'default'), p.tenant_id, 'default') AS tenantId
    FROM broker_exchanges e JOIN runs r ON r.id = e.run_id LEFT JOIN projects p ON p.id = r.project_id
    WHERE e.run_id = ? AND e.id IN (SELECT value FROM json_each(?))
  `)
  const update = ctx.client.prepare(`
    UPDATE findings SET fingerprint_hash = ?, finding = CASE WHEN json_extract(finding, '$.endpoint') IS NULL
      THEN json_set(finding, '$.fingerprintHash', ?)
      ELSE json_set(finding, '$.fingerprintHash', ?, '$.endpoint', ?) END
    WHERE id = ?
  `)
  const templateOf = (path: string): string =>
    normalizeEndpointTemplate(path, { preserveCase: true })
  const mayBeFolded = (template: string): boolean => formerTemplateOf(template).includes(':id')

  const rekeys: { readonly id: string; readonly hash: string; readonly template: string }[] = []
  for (const row of decodeRows(fingerprintedRowCodec, findings.all())) {
    const ownTemplate = row.endpoint === null ? null : templateOf(row.endpoint)
    if (ownTemplate !== null && !mayBeFolded(ownTemplate)) continue
    const hashOf = (endpoint: string, method: string | null, opId: string): string =>
      computeFindingFingerprint({
        origin: row.origin ?? '',
        cwe: row.cwe,
        category: row.category,
        endpoint,
        method,
        opId,
      }).hash
    const rekeyed = (template: string, method: string | null, opIds: readonly string[]) => {
      const former = formerTemplateOf(template)
      if (former === template) return []
      return opIds
        .filter(opId => hashOf(former, method, opId) === row.hash)
        .map(opId => ({ template, hash: hashOf(template, method, opId) }))
    }
    // An exchange whose body was clipped or pruned decodes to REST, so the opId-less key always stays a candidate.
    const cited = decodeRows(
      citedExchangeCodec,
      exchangesOf.all(row.runId, row.exchangeIds ?? '[]'),
    ).map(exchange => ({
      template: templateOf(exchange.path),
      method: exchange.method,
      opIds: ['', exchangeOpId(directory, row.runId, exchange)],
    }))
    const own =
      ownTemplate === null
        ? []
        : rekeyed(ownTemplate, row.method, ['', ...cited.flatMap(c => c.opIds)])
    const explained = cited.some(c =>
      c.opIds.some(opId => hashOf(c.template, c.method, opId) === row.hash),
    )
    if (own.length === 0 && explained) continue
    const found = own.length > 0 ? own : cited.flatMap(c => rekeyed(c.template, c.method, c.opIds))
    const [first] = found
    if (first === undefined || new Set(found.map(f => f.hash)).size !== 1) continue
    rekeys.push({ id: row.id, ...first })
  }
  if (rekeys.length === 0) return
  ctx.client.exec('DROP TRIGGER IF EXISTS findings_confirmation_evidence_update')
  for (const { id, hash, template } of rekeys) update.run(hash, hash, hash, template, id)
}
