/**
 * The query-log settings a DB server held before `target-log-reader.ts` armed its statement log, and the SQL that puts
 * exactly those back (`layer: runtime`, pure). An answer outside the engine's own grammar parses to `null`: the reader
 * then refuses to arm rather than arm what it cannot restore.
 */

/** What `postgresql.auto.conf` (the one file `ALTER SYSTEM` writes) held for `log_statement`. */
export type PriorPgLogStatement =
  | { readonly kind: 'no_system_setting' }
  | { readonly kind: 'system_setting'; readonly value: 'none' | 'ddl' | 'mod' | 'all' }

/**
 * Reads the prior `ALTER SYSTEM` value itself, never `SHOW log_statement`: that answers this session's own override,
 * and pinning a `postgresql.conf` or command-line value into `postgresql.auto.conf` would not restore the server.
 */
export const PRIOR_PG_LOG_STATEMENT_SQL =
  "SELECT setting FROM pg_file_settings WHERE name = 'log_statement' AND sourcefile = " +
  "current_setting('data_directory') || '/postgresql.auto.conf' ORDER BY seqno DESC LIMIT 1"

export function parsePriorPgLogStatement(out: string): PriorPgLogStatement | null {
  const value = out.trim().toLowerCase()
  switch (value) {
    case '':
      return { kind: 'no_system_setting' }
    case 'none':
    case 'ddl':
    case 'mod':
    case 'all':
      return { kind: 'system_setting', value }
    default:
      return null
  }
}

/** The `ALTER SYSTEM` that restores `prior` (a `RESET` only when no system setting existed: it removes Kovo's own). */
export function restorePgLogStatementSql(prior: PriorPgLogStatement): string {
  return prior.kind === 'system_setting'
    ? `ALTER SYSTEM SET log_statement = '${prior.value}'`
    : 'ALTER SYSTEM RESET log_statement'
}

type MysqlLogOutput = 'FILE' | 'TABLE' | 'NONE'

/** MySQL / MariaDB `@@GLOBAL.general_log` and `@@GLOBAL.log_output`. */
export interface PriorMysqlGeneralLog {
  readonly generalLog: '0' | '1'
  /** The comma list's members (`FILE` / `TABLE` / `NONE`). */
  readonly logOutput: readonly MysqlLogOutput[]
}

export const PRIOR_MYSQL_GENERAL_LOG_SQL = 'SELECT @@GLOBAL.general_log, @@GLOBAL.log_output'

export function parsePriorMysqlGeneralLog(out: string): PriorMysqlGeneralLog | null {
  const [generalLog, output] = out.trim().split('\t')
  if ((generalLog !== '0' && generalLog !== '1') || output === undefined) return null
  const logOutput = output.split(',')
  return logOutput.every((t): t is MysqlLogOutput => t === 'FILE' || t === 'TABLE' || t === 'NONE')
    ? { generalLog, logOutput }
    : null
}

/**
 * Restores both settings. `mysql.general_log` is truncated only when the server did not already log to tables: its rows
 * are otherwise the operator's own, and MySQL deletes from a log table by `TRUNCATE` alone (never row by row).
 */
export function restoreMysqlGeneralLogSql(prior: PriorMysqlGeneralLog): string {
  const settings = restoreMysqlSettingsSql(prior)
  return prior.logOutput.includes('TABLE') ? settings : `${settings}; ${TRUNCATE_GENERAL_LOG_SQL}`
}

const TRUNCATE_GENERAL_LOG_SQL = 'TRUNCATE TABLE mysql.general_log'

const restoreMysqlSettingsSql = (prior: PriorMysqlGeneralLog): string =>
  `SET GLOBAL general_log = ${prior.generalLog}; ` +
  `SET GLOBAL log_output = '${prior.logOutput.join(',')}'`

/** What `ALTER SYSTEM` / `SET GLOBAL` left a server Kovo armed: only that exact state is Kovo's to undo. */
export const pgHoldsKovoArm = (current: PriorPgLogStatement): boolean =>
  current.kind === 'system_setting' && current.value === 'all'

/**
 * What a MySQL server still owes when its arm is not known to stand (the arm statement failed, or the process that
 * armed it died): its settings only while it holds Kovo's `log_output = TABLE` (a restart already dropped them, a later
 * operator change is theirs), and `mysql.general_log` emptied only when the arm took effect, so the rows are Kovo's.
 * `null`: nothing.
 */
export function owedMysqlRestoreSql(input: {
  readonly prior: PriorMysqlGeneralLog
  readonly current: PriorMysqlGeneralLog
  /** The arm statement was seen to succeed. */
  readonly armed: boolean
}): string | null {
  const { prior, current } = input
  const operatorLogsToTable =
    prior.logOutput.includes('TABLE') ||
    (current.logOutput.includes('TABLE') && current.logOutput.length > 1)
  const kovoOutput = current.logOutput.length === 1 && current.logOutput[0] === 'TABLE'
  const logged = input.armed || (kovoOutput && current.generalLog === '1')
  const statements = [
    ...(kovoOutput ? [restoreMysqlSettingsSql(prior)] : []),
    ...(logged && !operatorLogsToTable ? [TRUNCATE_GENERAL_LOG_SQL] : []),
  ]
  return statements.length === 0 ? null : statements.join('; ')
}
