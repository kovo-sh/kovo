import { newId, signedIn, type User, type WhoIs } from './accounts.ts'
import type { Context, Routes } from './app.ts'

export const NOTES_SCHEMA = `CREATE TABLE notes (
  id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users (id), text TEXT NOT NULL
);`

export function addFirstNotes({ db }: Context, people: Readonly<Record<string, User>>): void {
  for (const { id, name } of Object.values(people))
    db.prepare('INSERT INTO notes VALUES (?, ?, ?)').run(
      newId('note', 27),
      id,
      `Private note of ${name}`,
    )
}

/** Each user's own notes. */
export const noteRoutes = ({ db }: Context, who: WhoIs): Routes => ({
  'GET /api/notes': signedIn(who, user =>
    Response.json({
      notes: db
        .prepare('SELECT id, text FROM notes WHERE owner_id = ? ORDER BY rowid')
        .all(user.id),
    }),
  ),
  'GET /api/notes/:id': signedIn(who, (user, _request, { id }) => {
    const note = db
      .prepare('SELECT id, text FROM notes WHERE id = ? AND owner_id = ?')
      .get(id ?? '', user.id)
    return note === undefined
      ? Response.json({ error: 'not found' }, { status: 404 })
      : Response.json(note)
  }),
})
