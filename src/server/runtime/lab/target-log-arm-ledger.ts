/**
 * The on-disk ledger of armed DB statement logs (`layer: runtime`, `target-log-sql-arm.ts` sibling): one owner-only file
 * per DB container under the lab state dir, written before its server is touched and removed once its settings are back.
 * A process that dies in between leaves the file, and the next one restores the server from it.
 *
 * A file names its container by full engine id, the storage its data directory lives on (which a recreated container
 * serves again), the prior settings, how far the arm got, and the owning process; never a login (recovery resolves it
 * from the container again). Creating it is the claim: one process arms one server at a
 * time, else the second would record the first one's armed state as the operator's own.
 */
import { createHash, randomUUID } from 'node:crypto'
import { linkSync, mkdirSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { DEFAULT_LAB_FOREIGN_OWNER_TTL_MS } from '../sandbox/container-supervisor.ts'
import { scanTrustedLabRunRecords } from '../sandbox/container-supervisor-records.ts'
import {
  classifyOwnerLiveness,
  currentPidNamespace,
  readProcStartTicks,
} from '../sandbox/worker-backend-owner.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { dataStorageSchema } from './target-log-data-storage.ts'

const priorPg = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('no_system_setting') }),
  z.strictObject({
    kind: z.literal('system_setting'),
    value: z.enum(['none', 'ddl', 'mod', 'all']),
  }),
])
const priorMysql = z.strictObject({
  generalLog: z.enum(['0', '1']),
  logOutput: z.array(z.enum(['FILE', 'TABLE', 'NONE'])).readonly(),
})
/** `arming`: the arm statement may or may not have run; `armed`: it succeeded. */
const phase = z.enum(['arming', 'armed'])
/** A record written before this field existed names no storage: it is kept, never read as gone. */
const storage = dataStorageSchema.default({ kind: 'unattested' })
// @syntactic-regex: wire-grammar (the engine's full container `Id`)
export const fullContainerId = z.string().regex(/^[0-9a-f]{64}$/)

const sqlLogArmSchema = z.discriminatedUnion('engine', [
  z.strictObject({
    engine: z.literal('postgres'),
    containerId: fullContainerId,
    storage,
    phase,
    prior: priorPg,
  }),
  z.strictObject({
    engine: z.literal('mysql'),
    containerId: fullContainerId,
    storage,
    phase,
    prior: priorMysql,
  }),
  z.strictObject({
    engine: z.literal('mariadb'),
    containerId: fullContainerId,
    storage,
    phase,
    prior: priorMysql,
  }),
])
/** One server's owed restore. */
export type SqlLogArm = z.infer<typeof sqlLogArmSchema>

const recordSchema = z.strictObject({
  version: z.literal(1),
  arm: sqlLogArmSchema,
  /** `null`: given up by a recovery that failed, so any process may take it over. */
  owner: z
    .strictObject({
      pid: z.number().int().positive(),
      pidNs: z.string().nullable(),
      startTime: z.string().nullable(),
    })
    .nullable(),
  armedAtMs: z.number(),
})
type SqlLogArmRecord = z.infer<typeof recordSchema>

/** A claimed arm: this process owns its restore until {@link releaseSqlLogArm}. */
export interface SqlLogArmClaim {
  readonly path: string
  readonly arm: SqlLogArm
}

const ledgerDir = (stateDir: string): string => join(stateDir, 'sql-log-arms')
const keyOf = (id: string): string => createHash('sha256').update(id).digest('hex')
const pathOf = (stateDir: string, id: string): string =>
  join(ledgerDir(stateDir), `${keyOf(id)}.json`)

const ownProcess = (): SqlLogArmRecord['owner'] => ({
  pid: process.pid,
  pidNs: currentPidNamespace(),
  startTime: readProcStartTicks(process.pid),
})

/** Write `arm` as `owner`'s to a fresh file beside the ledger's (flushed), for one atomic link / rename. */
function stage(stateDir: string, arm: SqlLogArm, owner: SqlLogArmRecord['owner']): string {
  const dir = ledgerDir(stateDir)
  mkdirSync(dir, { recursive: true, mode: 0o700 })
  const record: SqlLogArmRecord = {
    version: 1,
    arm,
    owner,
    armedAtMs: Date.now(),
  }
  const staged = join(dir, `.${keyOf(arm.containerId)}.${randomUUID()}.tmp`)
  writeFileSync(staged, `${JSON.stringify(record)}\n`, { mode: 0o600, flag: 'wx', flush: true })
  return staged
}

const codeOf = (err: unknown): string | undefined => (err as NodeJS.ErrnoException | null)?.code

/** Claim `arm`'s server for this process, or `null` when any process already holds it. */
export function claimSqlLogArm(stateDir: string, arm: SqlLogArm): SqlLogArmClaim | null {
  const staged = stage(stateDir, arm, ownProcess())
  const path = pathOf(stateDir, arm.containerId)
  try {
    linkSync(staged, path)
    return { path, arm }
  } catch (err) {
    if (codeOf(err) === 'EEXIST') return null
    throw err
  } finally {
    rmSync(staged, { force: true })
  }
}

/** Record that the claimed arm statement succeeded. */
export function markSqlLogArmed(stateDir: string, claim: SqlLogArmClaim): SqlLogArmClaim {
  const arm: SqlLogArm = { ...claim.arm, phase: 'armed' }
  renameSync(stage(stateDir, arm, ownProcess()), claim.path)
  return { path: claim.path, arm }
}

/** The server's own settings are back: nothing is owed. */
export function releaseSqlLogArm(claim: SqlLogArmClaim): void {
  rmSync(claim.path, { force: true })
}

/** Give a claimed arm up with its restore still owed: the next recovery pass, of any process, takes it over. */
export function yieldSqlLogArm(stateDir: string, claim: SqlLogArmClaim): void {
  renameSync(stage(stateDir, claim.arm, null), claim.path)
}

export interface OrphanedSqlLogArm {
  readonly path: string
  readonly arm: SqlLogArm
}

export interface SqlLogArmScan {
  /** Arms whose owner is gone or gave them up: a restore nobody else will run. */
  readonly orphaned: readonly OrphanedSqlLogArm[]
  /** Arms a live process owns. */
  readonly live: readonly SqlLogArm[]
  /** Files this process will not act on (untrusted path or malformed record), by file name. */
  readonly refused: readonly string[]
}

function isOrphaned({ owner, armedAtMs }: SqlLogArmRecord): boolean {
  if (owner === null) return true
  const liveness = classifyOwnerLiveness(owner)
  switch (liveness) {
    case 'dead':
      return true
    case 'alive':
      return false
    case 'foreign_ns':
      // Its pid proves nothing here: orphaned once older than any foreign lab owner is trusted to be.
      return Date.now() - armedAtMs > DEFAULT_LAB_FOREIGN_OWNER_TTL_MS
    default:
      return assertNever(liveness)
  }
}

/** Every ledgered arm, by whether its owner still lives. */
export function scanSqlLogArms(stateDir: string): SqlLogArmScan {
  const dir = ledgerDir(stateDir)
  const scan = scanTrustedLabRunRecords(dir)
  const refused = scan.refused.map(r => `${r.entry} (${r.reason})`)
  const orphaned: OrphanedSqlLogArm[] = []
  const live: SqlLogArm[] = []
  for (const { entry, text } of scan.records) {
    let raw: unknown
    try {
      raw = JSON.parse(text)
    } catch {
      raw = null // refused below, by name
    }
    const record = recordSchema.safeParse(raw)
    if (!record.success) refused.push(`${entry} (malformed)`)
    else if (isOrphaned(record.data))
      orphaned.push({ path: join(dir, entry), arm: record.data.arm })
    else live.push(record.data.arm)
  }
  return { orphaned, live, refused }
}

/**
 * Take over an orphaned arm, or `null` when another process did first: exactly one rename of its file succeeds. The
 * moved file still names the dead owner and is still scanned, so a crash right here loses nothing.
 */
export function adoptSqlLogArm(stateDir: string, orphan: OrphanedSqlLogArm): SqlLogArmClaim | null {
  const moved = join(ledgerDir(stateDir), `${keyOf(orphan.arm.containerId)}.${randomUUID()}.json`)
  try {
    renameSync(orphan.path, moved)
  } catch (err) {
    if (codeOf(err) === 'ENOENT') return null
    throw err
  }
  const claim = claimSqlLogArm(stateDir, orphan.arm)
  if (claim !== null) rmSync(moved, { force: true })
  return claim
}
