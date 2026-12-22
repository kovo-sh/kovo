/**
 * Postgres env slots whose meaning is fixed by spec, shared by the lab fork router's env rewrite and its live-DB
 * selection: the libpq env vars (`PGDATABASE` / `PGUSER` / `PGPASSWORD`) and the official postgres image's init vars
 * (`POSTGRES_DB` / `POSTGRES_USER` / `POSTGRES_PASSWORD`).
 */
export const POSTGRES_ENV_SLOTS: ReadonlyMap<string, 'database' | 'user' | 'password'> = new Map([
  ['PGDATABASE', 'database'],
  ['POSTGRES_DB', 'database'],
  ['PGUSER', 'user'],
  ['PGPASSWORD', 'password'],
  ['POSTGRES_USER', 'user'],
  ['POSTGRES_PASSWORD', 'password'],
])

/**
 * Whether the env reaches `database` through the libpq default: with no database slot set anywhere in the
 * container's env, libpq connects to the database named like the user, so a user slot equal to `database` names it
 * even though no value is a database component. The rewrite cannot redirect it (the user is a credential): callers
 * fail closed on it.
 */
export function envDefaultsToDatabase(
  maps: readonly Readonly<Record<string, string>>[],
  database: string,
): boolean {
  const entries = maps.flatMap(map => Object.entries(map))
  if (entries.some(([key]) => POSTGRES_ENV_SLOTS.get(key) === 'database')) return false
  return entries.some(
    ([key, value]) => POSTGRES_ENV_SLOTS.get(key) === 'user' && value === database,
  )
}
