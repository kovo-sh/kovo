/**
 * MySQL-family client binary ladder (`layer: runtime`, `db-plant.ts` sibling): which in-container binary speaks for a
 * MySQL / MariaDB lab server. Stock MariaDB 11.x images ship only the `mariadb*` binaries (even when configured through
 * the `MYSQL_*` env alias), MySQL images only `mysql*`, and older MariaDB both; so the host never assumes the binary
 * from the engine token. Each rung is probed by ONE no-shell `exec <ctr> <bin> --version` argv admitted by the lab
 * SANDBOX-RULE (the engine's own exit status is the attestation), the engine's own spelling first. A resolution is
 * cached per `(executor, container, kind, preferred engine)` (a `WeakMap` on the executor, so it lives exactly as long
 * as the executor); a failed or aborted resolution is never cached, and no rung answering throws naming every rung.
 * Concurrent callers share one in-flight probe under its own signal: each caller's abort ends only its own wait, and
 * the probe itself is aborted once no caller waits on it.
 */
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'
import { untilAborted } from './until-aborted.ts'

/** The MySQL-family tool a caller needs: the SQL `client`, the logical `dump`er, or the `admin` utility. */
export type MysqlFamilyBinKind = 'client' | 'dump' | 'admin'

/** Each kind's binaries, MySQL spelling first (reversed for a `mariadb` engine). */
const RUNGS: Readonly<Record<MysqlFamilyBinKind, readonly [string, string]>> = {
  client: ['mysql', 'mariadb'],
  dump: ['mysqldump', 'mariadb-dump'],
  admin: ['mysqladmin', 'mariadb-admin'],
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

/** One shared resolution: its binary, the callers still waiting on it, and the abort of its own probe. */
interface SharedProbe {
  readonly bin: Promise<string>
  readonly abort: AbortController
  waiters: number
}

const resolved = new WeakMap<DbPlantExecutor, Map<string, SharedProbe>>()

async function probe(
  exec: DbPlantExecutor,
  container: string,
  rungs: readonly string[],
  kind: MysqlFamilyBinKind,
  signal: AbortSignal,
): Promise<string> {
  const absent: string[] = []
  for (const bin of rungs) {
    const argv = ['exec', container, bin, '--version']
    assertSandboxRuleArgv(argv, 'lab')
    try {
      await exec.run(argv, signal)
      return bin
    } catch (err) {
      signal.throwIfAborted()
      absent.push(`${bin}: ${errText(err)}`)
    }
  }
  throw new Error(`no MySQL-family ${kind} binary in ${container} (${absent.join('; ')})`)
}

/** The first `kind` binary of the MySQL family `container` runs, `preferredEngine`'s own spelling first (module doc). */
export async function resolveMysqlFamilyBin(
  exec: DbPlantExecutor,
  container: string,
  preferredEngine: 'mysql' | 'mariadb',
  kind: MysqlFamilyBinKind,
  signal: AbortSignal,
): Promise<string> {
  signal.throwIfAborted()
  const byKey = resolved.get(exec) ?? new Map<string, SharedProbe>()
  resolved.set(exec, byKey)
  const key = `${container}\u0000${kind}\u0000${preferredEngine}`
  const forget = (probed: SharedProbe): void => {
    if (byKey.get(key) === probed) byKey.delete(key)
  }
  let shared = byKey.get(key)
  if (shared === undefined) {
    const [mysqlBin, mariadbBin] = RUNGS[kind]
    const rungs = preferredEngine === 'mariadb' ? [mariadbBin, mysqlBin] : [mysqlBin, mariadbBin]
    const abort = new AbortController()
    const started = {
      bin: probe(exec, container, rungs, kind, abort.signal),
      abort,
      waiters: 0,
    }
    byKey.set(key, started)
    started.bin.catch(() => forget(started))
    shared = started
  }
  shared.waiters += 1
  try {
    return await untilAborted(shared.bin, signal)
  } catch (err) {
    // The last waiter left (or the probe failed): nobody may join it any more, and a running probe exec stops.
    if (shared.waiters === 1) {
      forget(shared)
      shared.abort.abort(err)
    }
    throw err
  } finally {
    shared.waiters -= 1
  }
}

/** The SQL client binary of a server-engine connection: `psql` for Postgres, else the resolved MySQL-family client. */
export function serverClientBin(
  conn: Extract<DbConnection, { readonly engine: 'postgres' | 'mysql' | 'mariadb' }>,
  exec: DbPlantExecutor,
  signal: AbortSignal,
): Promise<string> {
  return conn.engine === 'postgres'
    ? Promise.resolve('psql')
    : resolveMysqlFamilyBin(exec, conn.container, conn.engine, 'client', signal)
}
