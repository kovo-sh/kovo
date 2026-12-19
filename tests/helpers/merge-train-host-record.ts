/**
 * Names THIS host as the merge-train host in a test's queue state dir (`<state>/merge-train-host.json`, read by
 * scripts/lib/merge-train-host.mts), so the real queue CLI and createDagMergeTrain run locally instead of refusing.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'

/** Writes the `this_host` record into `stateDir` (created if absent) and returns `stateDir`. */
export function seedThisHostTrainRecord(stateDir: string): string {
  mkdirSync(stateDir, { recursive: true })
  const record = { host: hostname(), ssh: 'localhost', repo: '/nonexistent-train-repo' }
  writeFileSync(join(stateDir, 'merge-train-host.json'), `${JSON.stringify(record)}\n`)
  return stateDir
}
