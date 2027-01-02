/**
 * One run's records, read straight from its folder for the length of one request.
 *
 * Kovo's own read-only `Store` refuses a database that lacks any column a newer Kovo added, so this answers the few
 * questions the timeline reader and the login loader ask, from the columns that are there.
 */
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { ok } from '../../../src/server/core/fx/result.ts'
import { kovoCredentialsDir } from '../../../src/server/core/config/kovo-paths.ts'
import { parseSessionId } from '../../../src/server/core/ids/custody-ids.ts'
import { safeJsonParse } from '../../../src/server/core/ports/store-primitives.ts'
import { reviewTranscriptDir } from '../../../src/server/orchestration/reviewer-conversation.ts'
import type { NamedSecret } from '../../../src/server/redact.ts'
import { sessionDbPath } from '../../../src/server/session-query/session-db.ts'
import type { Store } from '../../../src/server/store.ts'
import { isMarkedCleaned, runDbOf } from '../collect/run-copy.ts'
import { openUntouched, type UntouchedDb } from './open-untouched.ts'
import { columnsOf } from './run-index.ts'
import { loadRunLogins, loginIdsOf, loginRowsOf } from './run-logins.ts'

/** Whether the run's text may be shown, and the logins to take out of it first. */
export type TextRule =
  | { readonly kind: 'cleaned_copy' }
  | { readonly kind: 'in_place'; readonly secrets: readonly NamedSecret[] }
  | { readonly kind: 'withheld'; readonly reason: string }

/** The run's newest event ID and whether it is still going, without loading anything else. */
export function lookAtRun(dataDir: string, runId: string, workRoot: string) {
  using opened = openUntouched(runDbOf(dataDir), workRoot)
  const run = opened.db.prepare('SELECT status FROM runs WHERE id = ?').get(runId)
  return { newest: newestEvent(opened.db, runId), running: run?.status === 'running' }
}

function newestEvent(db: DatabaseSync, runId: string): number {
  const row = db.prepare('SELECT max(id) AS newest FROM events WHERE run_id = ?').get(runId)
  return Number(row?.newest ?? 0)
}

/** The sessions with a transcript in `dir`; none when the run saved no such folder. */
function sessionNamesIn(dir: string): string[] {
  if (!existsSync(dir)) return []
  return readdirSync(dir).flatMap(name =>
    name.endsWith('.sqlite') ? [name.slice(0, -'.sqlite'.length)] : [],
  )
}

export class RunRecords {
  readonly runId: string
  readonly dataDir: string
  readonly projectId: string
  readonly status: string
  readonly goal: string | null
  readonly text: TextRule
  private readonly opened: UntouchedDb
  private readonly workRoot: string
  private work: string | null = null

  /** Throws when the database is damaged or no longer holds the run. */
  constructor(dataDir: string, runId: string, workRoot: string) {
    this.dataDir = dataDir
    this.runId = runId
    this.workRoot = workRoot
    this.opened = openUntouched(runDbOf(dataDir), workRoot)
    try {
      const run = this.opened.db.prepare('SELECT * FROM runs WHERE id = ?').get(runId)
      if (!run) throw new Error('The database no longer holds this run.')
      this.projectId = String(run.project_id)
      this.status = String(run.status)
      this.goal = typeof run.goal === 'string' ? run.goal : null
      this.text = this.textRule()
    } catch (error) {
      this.opened[Symbol.dispose]()
      throw error
    }
  }

  [Symbol.dispose](): void {
    this.opened[Symbol.dispose]()
    // Removes the links to the run's files, never what they point at.
    if (this.work !== null) rmSync(this.work, { recursive: true, force: true })
  }

  /** ID of the newest recorded event. */
  cursor(): number {
    return newestEvent(this.opened.db, this.runId)
  }

  sessionIds(): string[] {
    const { db } = this.opened
    const tables = ['assignments', 'board_members'].filter(table => {
      const columns = columnsOf(db, table)
      return columns.has('run_id') && columns.has('session_id')
    })
    const rows = tables.flatMap(table =>
      db.prepare(`SELECT DISTINCT session_id FROM ${table} WHERE run_id = ?`).all(this.runId),
    )
    const ids = rows.map(row => row.session_id)
    return [...new Set(ids.filter(value => typeof value === 'string' && value !== ''))] as string[]
  }

  /** The part of `Store` the timeline reader and the login loader use. Nothing here can write. */
  asStore(): Store {
    const { text } = this
    return this.storeOver(() => this.transcriptRoot(), () => {
      if (text.kind === 'withheld') throw new Error(text.reason)
      return text.kind === 'cleaned_copy' ? [] : loginIdsOf(this.opened.db, this.runId)
    })
  }

  /** `directory` is asked for only when something is read from it: it may take a merged copy of the transcripts. */
  private storeOver(directory: () => string, runKeyringPersonaIds: () => string[]): Store {
    const { db } = this.opened
    const { runId, projectId, status } = this
    const store = {
      get directory() {
        return directory()
      },
      /** Read-only: request times and the saved endpoint list are looked up here. */
      client: db,
      findRun: () => ok({ id: runId, projectId, status }),
      findRunTenant: () => ok('default'),
      eventsOfKinds: (_runId: string, kinds: readonly string[]) =>
        db
          .prepare(
            `SELECT kind, detail FROM events
             WHERE run_id = ? AND kind IN (SELECT value FROM json_each(?)) ORDER BY id`,
          )
          .all(runId, JSON.stringify(kinds))
          .map(({ kind, detail }) => ({
            kind: String(kind),
            detail: safeJsonParse<unknown>(String(detail), null),
          })),
      session: { collectRunCleanupFiles: () => ({ sessionIds: this.sessionIds() }) },
      /** The login loader notes what it attached; a viewer records nothing. */
      event: () => {},
      boundaryRows: {
        runKeyringPersonaIds,
        listProjectPersonaRows: () => loginRowsOf(db, projectId),
      },
    }
    return store as unknown as Store
  }

  private textRule(): TextRule {
    if (isMarkedCleaned(this.dataDir, this.runId)) return { kind: 'cleaned_copy' }
    // A copy without its logins folder looks just like a run that needs no login, and may hold any login's text.
    if (!existsSync(kovoCredentialsDir(this.dataDir)))
      return { kind: 'withheld', reason: 'this copy is not marked as cleaned' }
    try {
      const run = { id: this.runId, projectId: this.projectId }
      const secrets = loadRunLogins(this.opened.db, this.dataDir, run, 'run viewer')
      return { kind: 'in_place', secrets }
    } catch {
      return { kind: 'withheld', reason: 'the run’s test logins could not be loaded' }
    }
  }

  /**
   * The transcript reader opens its files plainly, which would rewrite the `-shm` file beside a transcript that has one.
   * Such a run is read through a private folder: a merged copy of those transcripts, and links to the rest. It holds the
   * reviewers' transcripts too, which lie in a folder of their own.
   */
  private transcriptRoot(): string {
    if (this.work !== null) return this.work
    /** Transcripts by their path in the data folder; `dir` is the folder in it that their reader is given. */
    const pathsOf = (dir: string, names: readonly string[]) =>
      names.flatMap(name => {
        const sessionId = parseSessionId(name)
        return sessionId === null ? [] : [sessionDbPath(dir, sessionId)]
      })
    const reviews = reviewTranscriptDir('', this.runId)
    const files = [
      ...pathsOf('', this.sessionIds()),
      ...pathsOf(reviews, sessionNamesIn(join(this.dataDir, reviews, 'agent-sessions'))),
    ]
    const hasSideFile = (path: string) =>
      ['-wal', '-shm', '-journal'].some(part => existsSync(path + part))
    if (!files.some(file => hasSideFile(join(this.dataDir, file)))) return this.dataDir
    const work = mkdtempSync(join(this.workRoot, 'run-'))
    this.work = work
    if (existsSync(kovoCredentialsDir(this.dataDir)))
      symlinkSync(kovoCredentialsDir(this.dataDir), kovoCredentialsDir(work), 'dir')
    for (const file of files) {
      const source = join(this.dataDir, file)
      if (!lstatSync(source, { throwIfNoEntry: false })?.isFile()) continue
      const target = join(work, file)
      mkdirSync(dirname(target), { recursive: true, mode: 0o700 })
      if (!hasSideFile(source)) {
        symlinkSync(source, target)
        continue
      }
      try {
        using transcript = openUntouched(source, this.workRoot)
        transcript.db.prepare('VACUUM INTO ?').run(target)
      } catch {
        writeFileSync(target, 'unreadable') // not a database either, so the reader reports it as damaged
      }
    }
    return work
  }
}
