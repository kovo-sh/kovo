/**
 * MySQL-family client binary ladder (`layer: runtime`, `db-plant.ts` sibling): which in-container binary speaks for a
 * MySQL / MariaDB lab server. Stock MariaDB 11.x images ship only the `mariadb*` binaries (even when configured through
 * the `MYSQL_*` env alias), MySQL images only `mysql*`, and older MariaDB both; so the host never assumes the binary
 * from the engine token. Each rung is probed by ONE no-shell `exec <ctr> <bin> --version` argv admitted by the lab
 * SANDBOX-RULE (the engine's own exit status is the attestation), the engine's own spelling first. A resolution is
 * cached per `(executor, container, kind, preferred engine)` (a `WeakMap` on the executor, so it lives exactly as long
 * as the executor); a failed or aborted resolution is never cached, and no rung answering throws naming every rung.
 */
import type { DbConnection, DbPlantExecutor } from './db-plant.ts'
import { assertSandboxRuleArgv } from './sandbox-rule.ts'

/** The MySQL-family tool a caller needs: the SQL `client`, the logical `dump`er, or the `admin` utility. */
export type MysqlFamilyBinKind = 'client' | 'dump' | 'admin'

/** Each kind's binaries, MySQL spelling first (reversed for a `mariadb` engine). */
const RUNGS: Readonly<Record<MysqlFamilyBinKind, readonly [string, string]>> = {
  client: ['mysql', 'mariadb'],
  dump: ['mysqldump', 'mariadb-dump'],
  admin: ['mysqladmin', 'mariadb-admin'],
}

const errText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

const resolved = new WeakMap<DbPlantExecutor, Map<string, Promise<string>>>()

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
export function resolveMysqlFamilyBin(
  exec: DbPlantExecutor,
  container: string,
  preferredEngine: 'mysql' | 'mariadb',
  kind: MysqlFamilyBinKind,
  signal: AbortSignal,
): Promise<string> {
  let byKey = resolved.get(exec)
  if (byKey === undefined) {
    byKey = new Map()
    resolved.set(exec, byKey)
  }
  const key = `${container}\u0000${kind}\u0000${preferredEngine}`
  const cached = byKey.get(key)
  if (cached !== undefined) return cached
  const [mysqlBin, mariadbBin] = RUNGS[kind]
  const rungs = preferredEngine === 'mariadb' ? [mariadbBin, mysqlBin] : [mysqlBin, mariadbBin]
  const pending = probe(exec, container, rungs, kind, signal)
  const owner = byKey
  owner.set(key, pending)
  pending.catch(() => {
    if (owner.get(key) === pending) owner.delete(key)
  })
  return pending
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
