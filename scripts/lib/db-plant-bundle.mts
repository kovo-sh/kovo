/** `kovo-db-plant --auto` persona bundle output: planted and adopted row handles merged in, written atomically. */
import { chmodSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import type { PersonaPlantedRow } from '../../src/domain/persona.ts'

/**
 * The raw bundle with planted markers appended (deduplicated) to each owner's `canaryMarkers`, and each planted row's
 * host-attested `{ plaintext, table, pk }` handle to its `plantedRows` (one handle per marker; a re-plant replaces it).
 */
export function mergeBundleMarkers(
  raw: unknown,
  rowsByPersona: ReadonlyMap<string, readonly PersonaPlantedRow[]>,
): unknown {
  const merge = (row: unknown): unknown => {
    if (typeof row !== 'object' || row === null || Array.isArray(row)) return row
    const entry = row as Record<string, unknown>
    const planted =
      typeof entry['handle'] === 'string' ? rowsByPersona.get(entry['handle']) : undefined
    if (planted === undefined) return row
    const prior = Array.isArray(entry['canaryMarkers']) ? (entry['canaryMarkers'] as unknown[]) : []
    const markers = planted.map(r => r.plaintext)
    const priorRows = Array.isArray(entry['plantedRows']) ? (entry['plantedRows'] as unknown[]) : []
    const kept = priorRows.filter(
      r => !markers.includes(String((r as { plaintext?: unknown } | null)?.plaintext)),
    )
    return {
      ...entry,
      canaryMarkers: [...new Set([...prior, ...markers])],
      plantedRows: [...kept, ...planted],
    }
  }
  if (Array.isArray(raw)) return raw.map(merge)
  const envelope = raw as { personas: unknown[] }
  return { ...envelope, personas: envelope.personas.map(merge) }
}

/** Writes the bundle `0600` through a staged sibling file, so a reader never sees a partial one. */
export function writeBundle(path: string, value: unknown): void {
  const staged = `${path}.kovo-db-plant-${process.pid}`
  try {
    writeFileSync(staged, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
    chmodSync(staged, 0o600)
    renameSync(staged, path)
  } finally {
    rmSync(staged, { force: true })
  }
}
