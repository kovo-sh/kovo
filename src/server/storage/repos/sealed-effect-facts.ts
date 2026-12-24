/**
 * Sensor-attested DB / OS effect facts, one row per `(runId, probeExchangeId, attestationSha256)`. The lab sensors
 * write them through `record`; `port` serves them to the effect settlement (`core/ports/sealed-effect-witness.ts`).
 *
 * Additive sidecar table (`CREATE TABLE IF NOT EXISTS` on the first write, like `finding_prove_artifacts`): a store no
 * sensor wrote to has no table, reads as "no fact", and stays readable when opened read-only. Rows cascade with their
 * run. Facts are immutable: replaying one is a no-op, and the same attestation over different content throws.
 */
import type { DatabaseSync } from 'node:sqlite'
import {
  settleDbEffect,
  standingDbEffect,
  type DbEffectSettlement,
  type SealedDbEffectFact,
  type SealedDbEffectPort,
  type SealedEffectWitness,
} from '../../core/ports/sealed-effect-witness.ts'
import { InvariantError } from '../store-session.ts'
import { decodeRows, sqlNullable, sqlOneOf, sqlText, type RowCodec } from './decode-row.ts'

const SEALED_EFFECT_FACTS_DDL = `
  CREATE TABLE IF NOT EXISTS sealed_effect_facts (
    run_id TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    probe_exchange_id TEXT NOT NULL,
    attestation_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('db_row_mutation', 'db_row_noop')),
    plane TEXT NOT NULL CHECK (plane IN ('db_row', 'os_runtime')),
    custody TEXT NOT NULL CHECK (custody IN ('bracketed_clean', 'window_intruded')),
    capture_integrity TEXT NOT NULL CHECK (capture_integrity IN ('complete', 'truncated')),
    table_name TEXT,
    row_key_digest TEXT,
    changed_columns_json TEXT,
    PRIMARY KEY (run_id, probe_exchange_id, attestation_sha256)
  );`

interface FactRow {
  probe_exchange_id: string
  attestation_sha256: string
  kind: SealedDbEffectFact['kind']
  plane: SealedDbEffectFact['plane']
  custody: SealedDbEffectFact['custody']
  capture_integrity: SealedDbEffectFact['captureIntegrity']
  table_name: string | null
  row_key_digest: string | null
  changed_columns_json: string | null
}

const factCodec: RowCodec<FactRow> = {
  source: 'sealed_effect_facts',
  columns: {
    probe_exchange_id: sqlText,
    attestation_sha256: sqlText,
    kind: sqlOneOf(['db_row_mutation', 'db_row_noop']),
    plane: sqlOneOf(['db_row', 'os_runtime']),
    custody: sqlOneOf(['bracketed_clean', 'window_intruded']),
    capture_integrity: sqlOneOf(['complete', 'truncated']),
    table_name: sqlNullable(sqlText),
    row_key_digest: sqlNullable(sqlText),
    changed_columns_json: sqlNullable(sqlText),
  },
}

const isColumnList = (value: unknown): value is readonly [string, ...string[]] =>
  Array.isArray(value) && value.length > 0 && value.every(c => typeof c === 'string' && c !== '')

function toRow(fact: SealedDbEffectFact): FactRow {
  const mutation = fact.kind === 'db_row_mutation' ? fact : null
  return {
    probe_exchange_id: fact.probeExchangeId,
    attestation_sha256: fact.attestationSha256,
    kind: fact.kind,
    plane: fact.plane,
    custody: fact.custody,
    capture_integrity: fact.captureIntegrity,
    table_name: mutation?.table ?? null,
    row_key_digest: mutation?.rowKeyDigest ?? null,
    changed_columns_json: mutation ? JSON.stringify(mutation.changedColumns) : null,
  }
}

/** Rebuild the fact, or throw: a malformed row is never read as "no fact" nor as a no-op. */
function fromRow(row: FactRow): SealedDbEffectFact {
  const custody = {
    probeExchangeId: row.probe_exchange_id,
    plane: row.plane,
    custody: row.custody,
    captureIntegrity: row.capture_integrity,
    attestationSha256: row.attestation_sha256,
  }
  const { table_name: table, row_key_digest: rowKeyDigest, changed_columns_json: columns } = row
  const identified = row.probe_exchange_id !== '' && row.attestation_sha256 !== ''
  if (identified && row.kind === 'db_row_noop') {
    if (table === null && rowKeyDigest === null && columns === null)
      return { kind: 'db_row_noop', ...custody }
  } else if (identified && table && rowKeyDigest && columns !== null) {
    const changedColumns: unknown = JSON.parse(columns)
    if (isColumnList(changedColumns))
      return { kind: 'db_row_mutation', ...custody, table, rowKeyDigest, changedColumns }
  }
  throw new InvariantError(
    'invariant.sealed_effect_fact',
    `Sealed effect fact of probe "${row.probe_exchange_id}" is malformed.`,
  )
}

interface SealedEffectFactsSource {
  readonly client: DatabaseSync
  transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
}

export class SealedEffectFactsRepository {
  private readonly source: SealedEffectFactsSource

  constructor(source: SealedEffectFactsSource) {
    this.source = source
  }

  /** Persist one attested fact (idempotent on replay; a conflicting or malformed fact throws). */
  record(runId: string, fact: SealedDbEffectFact): void {
    const row = toRow(fact)
    const sealed = JSON.stringify(fromRow(row))
    this.source.transaction(
      () => {
        this.source.client.exec(SEALED_EFFECT_FACTS_DDL)
        this.source.client
          .prepare(
            `INSERT INTO sealed_effect_facts (run_id, probe_exchange_id, attestation_sha256, kind, plane, custody,
               capture_integrity, table_name, row_key_digest, changed_columns_json)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT (run_id, probe_exchange_id, attestation_sha256) DO NOTHING`,
          )
          .run(
            runId,
            row.probe_exchange_id,
            row.attestation_sha256,
            row.kind,
            row.plane,
            row.custody,
            row.capture_integrity,
            row.table_name,
            row.row_key_digest,
            row.changed_columns_json,
          )
        const stored = this.listForProbe(runId, fact.probeExchangeId).find(
          f => f.attestationSha256 === fact.attestationSha256,
        )
        if (JSON.stringify(stored) !== sealed)
          throw new InvariantError(
            'invariant.sealed_effect_conflict',
            `Attestation ${fact.attestationSha256} already seals a different effect of probe "${fact.probeExchangeId}".`,
          )
      },
      { behavior: 'immediate' },
    )
  }

  /** Every fact attested for the probe, in record order. */
  listForProbe(runId: string, probeExchangeId: string): SealedDbEffectFact[] {
    const { client } = this.source
    const table = client
      .prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sealed_effect_facts'")
      .get()
    if (table === undefined) return []
    const rows = client
      .prepare(
        `SELECT probe_exchange_id, attestation_sha256, kind, plane, custody, capture_integrity, table_name,
           row_key_digest, changed_columns_json
         FROM sealed_effect_facts WHERE run_id = ? AND probe_exchange_id = ? ORDER BY rowid`,
      )
      .all(runId, probeExchangeId)
    return decodeRows(factCodec, rows).map(fromRow)
  }

  /** The store-backed sensor port. */
  port(): SealedDbEffectPort {
    return {
      kind: 'bound',
      effectForProbe: (runId, probeExchangeId) =>
        standingDbEffect(this.listForProbe(runId, probeExchangeId)),
    }
  }

  /** Settle a wire witness against the run's recorded facts. */
  settle(runId: string, witness: SealedEffectWitness): DbEffectSettlement {
    return settleDbEffect(this.port(), runId, witness)
  }
}
