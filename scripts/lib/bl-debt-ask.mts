/**
 * The Bitter-Lesson debt counts of a checkout, for the scripts that rank or print them (the council gate, the fleet
 * backfill, the North Star board). A host without a parser asks a pool node once per HEAD and keeps the answer
 * (`~/.cache/kovo/bl-debt.json`): the counts are a pure function of that commit, and those scripts run many times on it.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { homedir } from 'node:os'
import { join, relative } from 'node:path'
import { atomicWriteJsonSync } from './atomic-json.mts'
import { hostParked } from './host-parked.mts'
import { type PoolOpAnswer, type PoolOpPorts, poolOpPorts, runPoolOp } from './pool-op.mts'

const require = createRequire(import.meta.url)

/** One scanned file: its path below the scan root, and its counts (bl-audit-debt.mts `BlHeuristicCounts`). */
export interface BlDebtRow {
  readonly file: string
  readonly loc: number
  readonly regexHits: number
  readonly wordlistSets: number
}
export type BlDebtAnswer = PoolOpAnswer<readonly BlDebtRow[]>

const isRow = (v: unknown): v is BlDebtRow => {
  const r = (v ?? {}) as Partial<Record<keyof BlDebtRow, unknown>>
  return (
    typeof r.file === 'string' &&
    [r.loc, r.regexHits, r.wordlistSets].every(n => Number.isSafeInteger(n))
  )
}
const decodeRows = (v: unknown): readonly BlDebtRow[] | null =>
  Array.isArray(v) && v.every(isRow) ? v : null

/** The kept answer for `key`, or null. A torn or foreign file is asked again. */
function kept(path: string, key: string): readonly BlDebtRow[] | null {
  if (!existsSync(path)) return null
  try {
    const doc = JSON.parse(readFileSync(path, 'utf8')) as { key?: unknown; rows?: unknown }
    return doc.key === key ? decodeRows(doc.rows) : null
  } catch {
    return null
  }
}

/** The counts of every non-test `.ts` file below `scanRoot` (absolute) of the checkout `repo`. */
export function askBlDebt(
  repo: string,
  scanRoot: string,
  ports: PoolOpPorts = poolOpPorts(),
): BlDebtAnswer {
  const input = relative(repo, scanRoot)
  const head = spawnSync('git', ['-C', repo, 'rev-parse', '--verify', 'HEAD'], { encoding: 'utf8' })
  const key = `${head.stdout?.trim()} ${input}`
  const { env } = ports
  const path = join(env.KOVO_CACHE_DIR?.trim() || join(homedir(), '.cache', 'kovo'), 'bl-debt.json')
  const remote = head.status === 0 && hostParked(env).kind === 'parked'
  const hit = remote ? kept(path, key) : null
  if (hit) return { kind: 'answered', value: hit }
  const answer = runPoolOp<readonly BlDebtRow[]>(
    {
      label: 'bl-debt',
      script: 'scripts/lib/bl-debt-op.mts',
      input,
      repo,
      tree: { commit: 'HEAD' },
      refs: [],
      waitForCapacity: false,
      here: () =>
        (require('./bl-debt-op.mts') as typeof import('./bl-debt-op.mts')).blDebtRows(repo, input),
      decode: decodeRows,
    },
    ports,
  )
  if (remote && answer.kind === 'answered') atomicWriteJsonSync(path, { key, rows: answer.value })
  return answer
}
