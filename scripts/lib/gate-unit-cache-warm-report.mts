/**
 * Shadow telemetry of the warm-pool gate units (`gate-unit-cache.mts` `beginWarm`): one `GATE_UNIT_SHADOW_WARM {json}`
 * line per session, the measurement a reuse decision reads.
 *
 *   lookups / would_hits / would_hit_cpu_ms: warm units looked up, those whose stored PASS matched, and the CPU this very
 *     run spent on them (what skipping them would have saved it).
 *   refused:        every other lookup by reason class (`no_entry`, `read_changed`, `bedrock:kernel_test`, a taint kind).
 *   record_refused: clean PASSes not stored because earlier files had already run in the process (a later run stores
 *     them once the unit is a process's first file), so the CPU still out of the cache's reach is visible.
 *   disagreements:  every would-hit whose real run contradicted the stored PASS (`failed`, or a read the entry lacks).
 */
import type { Lookup } from './gate-unit-cache.mts'

export interface WarmSample {
  readonly unit: string
  readonly lookup: Lookup
  readonly cpuMs: number
  /** A clean PASS that was not stored because its process already carried earlier files' state. */
  readonly recordRefused: boolean
  /** How the real run contradicted a would-hit (empty: it agreed, or the lookup was no hit). */
  readonly disagreements: readonly string[]
}

interface Bucket {
  units: number
  cpu_ms: number
}

/** `bedrock:kernel_test:<file>` -> `bedrock:kernel_test`, `read_changed:<path>` -> `read_changed`. */
function reasonClass(reason: string): string {
  const parts = reason.split(':')
  return parts.slice(0, parts[0] === 'bedrock' || parts[0] === 'toolchain' ? 2 : 1).join(':')
}

const add = (b: Bucket, cpuMs: number): void => {
  b.units += 1
  b.cpu_ms += cpuMs
}

/** The session's warm line, or null when it ran no warm unit. */
export function warmReportLine(samples: readonly WarmSample[]): string | null {
  if (samples.length === 0) return null
  const hits: Bucket = { units: 0, cpu_ms: 0 }
  const recordRefused: Bucket = { units: 0, cpu_ms: 0 }
  const refused: Record<string, Bucket> = {}
  for (const s of samples) {
    if (s.lookup.would === 'hit') add(hits, s.cpuMs)
    else add((refused[reasonClass(s.lookup.reason)] ??= { units: 0, cpu_ms: 0 }), s.cpuMs)
    if (s.recordRefused) add(recordRefused, s.cpuMs)
  }
  const report = {
    lookups: samples.length,
    would_hits: hits.units,
    would_hit_cpu_ms: hits.cpu_ms,
    refused,
    record_refused: { process_state_inherited: recordRefused },
    disagreements: samples.flatMap(s => s.disagreements.map(why => ({ unit: s.unit, why }))),
  }
  return `GATE_UNIT_SHADOW_WARM ${JSON.stringify(report)}`
}
