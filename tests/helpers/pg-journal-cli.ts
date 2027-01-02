/**
 * The statement logs of a lab's cloned Postgres servers, behind a `docker` on `PATH` (test helper, no Docker): a launched
 * fork reads them through the real engine runner. Each server's log is one file. A dial as a role the server does not have
 * leaves the `FATAL` row the real server writes, and a server that never logged a row is no container the CLI knows.
 */
import { appendFileSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import type { TestContext } from 'node:test'

/** One PostgreSQL 16 `csvlog` row: 26 columns, quoted as the server writes them. */
function csvlogRow(columns: Readonly<Record<number, string>>): string {
  const row: Readonly<Record<number, string>> = {
    0: '2026-12-24 10:00:00.001 UTC',
    5: '6763a1.2f',
    ...columns,
  }
  const cells = Array.from({ length: 26 }, (_x, i) => row[i] ?? '')
  return cells.map(c => (c === '' ? '' : `"${c.replaceAll('"', '""')}"`)).join(',')
}

/** How the app asks its database for one search text: the text put into the SQL, or bound beside it. */
export type AppSql = 'interpolated' | 'parameterized'
const SEARCH = 'SELECT id, title FROM notes WHERE title = '
export const interpolatedSearch = (text: string): string => `${SEARCH}'${text}'`

/** The row a server with `log_statement=all` writes when the app's own role searches for `text`. */
const searchRow = (app: AppSql, text: string): string =>
  app === 'interpolated'
    ? csvlogRow({
        ...{ 1: 'app', 11: 'LOG', 13: `statement: ${interpolatedSearch(text)}` },
        21: 'exec_simple_query, postgres.c:1',
      })
    : csvlogRow({
        ...{ 1: 'app', 11: 'LOG', 13: `execute <unnamed>: ${SEARCH}$1` },
        14: `parameters: $1 = '${text.replaceAll("'", "''")}'`,
        21: 'exec_execute_message, postgres.c:2',
      })

const REFUSED_ROLE = csvlogRow({
  ...{ 1: '%s', 11: 'FATAL', 13: 'role does not exist' },
  21: 'InitializeSessionUserId, miscinit.c:1',
})

const cliOf = (dir: string): string => `#!/bin/sh
for server in "$@"; do case "$server" in kovo-lab-forkpg-*) break;; esac; done
log='${dir}'/"$server".csv
[ -f "$log" ] || { echo "No such container: $server" >&2; exit 1; }
for arg in "$@"; do case "$arg" in
  */kovo-statements.csv) exec cat "$log";;
  */postmaster.pid) printf '1\\n/data\\n1766570400\\n5432\\n/tmp\\n*\\n'; exit 0;;
  --username=*) printf '${REFUSED_ROLE}\\n' "\${arg#--username=}" >> "$log"; exit 2;;
esac; done
exit 1
`

/** Puts the CLI on `PATH` until the test ends; its files live in `dir`. */
export function clonedServerLogs(t: TestContext, dir: string) {
  writeFileSync(join(dir, 'docker'), cliOf(dir), { mode: 0o755 })
  const { PATH = '' } = process.env
  process.env.PATH = `${dir}${delimiter}${PATH}`
  t.after(() => void (process.env.PATH = PATH))
  return {
    search: (server: string, app: AppSql, text: string): void =>
      appendFileSync(join(dir, `${server}.csv`), `${searchRow(app, text)}\n`),
  }
}
