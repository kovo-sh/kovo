/**
 * The statement a SQLite client opens a file with (`layer: runtime`, a leaf `db-plant-sqlite-client.ts` can import
 * without a cycle): the shortest one that takes a read lock, so a file SQLite cannot read refuses it and no later one.
 */
export const SQLITE_OPEN_PROBE = 'PRAGMA schema_version'
