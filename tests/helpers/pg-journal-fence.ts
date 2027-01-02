/**
 * The engine boundary of a cloned Postgres server's statement `csvlog` (test helper, no Docker): `cat` answers the log and
 * `postmaster.pid`, and a client that dials as a role the server does not have leaves the `FATAL` row the real server's
 * refusal does, after every row written before it.
 */
export function fencedCsvlogRun(
  csvlog: () => string,
  seen: (argv: string[]) => void = () => {},
): (argv: string[]) => Promise<string> {
  /** Each refusal's row and how much of the log came before it. */
  const refusals: { readonly after: number; readonly row: string }[] = []
  return async argv => {
    seen(argv)
    const target = argv.at(-1) ?? ''
    if (target.endsWith('/postmaster.pid')) return '1\n/data\n1766570400\n5432\n/tmp\n*\n'
    const user = argv.find(arg => arg.startsWith('--username='))?.slice('--username='.length)
    if (user !== undefined) {
      refusals.push({ after: csvlog().length, row: refusalRow(user) })
      throw new Error(`FATAL:  role "${user}" does not exist`)
    }
    const log = csvlog()
    let out = ''
    let at = 0
    for (const { after, row } of refusals) {
      out += log.slice(at, after) + row
      at = after
    }
    return out + log.slice(at)
  }
}

function refusalRow(user: string): string {
  const cols = Array.from({ length: 26 }, () => '')
  cols[0] = '2026-12-24 10:00:00.002 UTC'
  cols[1] = user
  cols[5] = `f.${user.slice(-8)}`
  cols[11] = 'FATAL'
  cols[13] = `role "${user}" does not exist`
  cols[21] = 'InitializeSessionUserId, miscinit.c:1'
  return `${cols.map(c => (c === '' ? '' : `"${c.replaceAll('"', '""')}"`)).join(',')}\n`
}
