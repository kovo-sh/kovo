/** What a MySQL-family client prints for one `mysqlRowStream` read: one JSON object per line, then the row count. */
export function mysqlRowLines(rows: readonly Readonly<Record<string, unknown>>[]): string {
  return [...rows, { __kovo_rows: rows.length }].map(r => `${JSON.stringify(r)}\n`).join('')
}
