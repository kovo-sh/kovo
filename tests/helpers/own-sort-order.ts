/**
 * A healthy SQLite database with an index in a sort order that only its app registers, as a program for `node -e`: `node:sqlite`
 * cannot register one, so the index is made in one of SQLite's own and its text is changed after. The rows are in the same order
 * in both.
 */
export const ownSortOrder = (file: string): string => `
const db = new (require('node:sqlite').DatabaseSync)(${JSON.stringify(file)})
db.enableDefensive?.(false)
db.exec(\`CREATE TABLE IF NOT EXISTS city (name TEXT); INSERT INTO city VALUES ('Aachen'), ('bonn');
  CREATE INDEX by_name ON city (name COLLATE NOCASE); PRAGMA writable_schema = ON;
  UPDATE sqlite_schema SET sql = replace(sql, 'NOCASE', 'of_the_app') WHERE name = 'by_name'; PRAGMA writable_schema = RESET\`)`
