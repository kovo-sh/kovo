/**
 * Merge-queue train / retry logs (`<state>/merge-queue-logs/*.log`): the raw gate output is quoted verbatim, and the
 * path is handed to workers as the rework brief's `trainLog`, so the file goes through the one redacting writer
 * (`writeGeneratedBrief`, scripts/lib/log-redact.mts): no devbox home path, no secret, mode 0o600. Only the newest
 * `keep` logs are retained.
 */
import { mkdirSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeGeneratedBrief } from './log-redact.mts'

export function saveTrainLog(
  dir: string,
  output: string,
  label: string,
  keep: number,
  now = new Date(),
): string {
  mkdirSync(dir, { recursive: true })
  const file = join(dir, `${now.toISOString().replace(/[:.]/g, '-')}-${label}.log`)
  writeGeneratedBrief(file, output)
  const logs = readdirSync(dir)
    .filter(f => f.endsWith('.log'))
    .sort()
  for (const old of logs.slice(0, Math.max(0, logs.length - keep)))
    rmSync(join(dir, old), { force: true })
  return file
}
