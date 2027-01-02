/**
 * The one list of files that have to go, and the one place that works it off. The transaction that deletes the rows puts the files on
 * the list, so a Kovo that is killed before the last file is gone still knows them: every start and every storage upkeep go on with
 * what is left. A path leaves the list only when it is gone. What the disk refuses stays on it and is tried again.
 *
 * The list is rows of `store_settings`, one per path and relative to the data folder: the form of the database stays as it is, an
 * older Kovo opens it and ignores them, and a copied data folder removes its own files.
 *
 * Stored answers are not on it. Runs share them by content, so a later run may need the same file again; the orphan sweep asks the rows.
 */
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { forceTreeSync } from '../core/fs/durable-file.ts'
import { mintScopedArtifactPath } from '../core/fs/scoped-path.ts'
import type { FileToRemove, FilesToRemovePort } from '../core/ports/files-to-remove.ts'
import { deletePersonaCredentialFiles } from '../core/ports/storage-upward.ts'
import type { DbContext } from './db-context.ts'
import { removeFromDisk } from './store-session-files.ts'

const LISTED = 'file_to_remove:'

interface Listed {
  readonly name: string
  readonly kind: string
}

export class FilesToRemove implements FilesToRemovePort {
  private readonly db: DbContext
  private readonly directory: string

  constructor(db: DbContext, directory: string) {
    this.db = db
    this.directory = directory
  }

  add(files: readonly FileToRemove[], options: { readonly durable: boolean } = { durable: false }) {
    const rows = files.map(file => ({ name: this.nameOf(file), kind: file.kind }))
    this.db.write(({ client }) => {
      const insert = client.prepare(
        'INSERT INTO store_settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO NOTHING',
      )
      for (const { name, kind } of rows) insert.run(LISTED + name, kind, Date.now())
    }, options)
  }

  keep(files: readonly FileToRemove[]): void {
    this.takeOff(files.map(file => this.nameOf(file)))
  }

  remove(files?: readonly FileToRemove[]): string[] {
    const wanted = files && new Set(files.map(file => this.nameOf(file)))
    const left: string[] = []
    const gone: string[] = []
    for (const listed of this.listed()) {
      if (wanted && !wanted.has(listed.name)) continue
      const stays = this.removeOne(listed)
      if (stays.length === 0) gone.push(listed.name)
      left.push(...stays)
    }
    if (gone.length === 0) return left
    try {
      // First on the disk: after a power cut a file could be back, and nothing would name it any more.
      forceTreeSync(
        gone.map(name => join(this.directory, name)),
        this.directory,
      )
      this.takeOff(gone)
    } catch (error) {
      // The files are gone and the caller's rows are committed: the next round finds nothing there and clears the list.
      console.warn(
        JSON.stringify({ type: 'storage.files.list_not_cleared', error: String(error) }),
      )
    }
    return left
  }

  private removeOne({ name, kind }: Listed): string[] {
    const path = join(this.directory, name)
    const refuse = (code: string): string[] => {
      console.warn(JSON.stringify({ type: 'storage.files.left_on_disk', path, code }))
      return [path]
    }
    const refusal = this.refusalOf(name)
    if (refusal !== null) return refuse(refusal)
    switch (kind) {
      case 'path':
        return removeFromDisk([path])
      case 'credential':
        return deletePersonaCredentialFiles(this.directory, [basename(path)])
      default: // a newer Kovo wrote it, and will know
        return refuse('unknown_kind')
    }
  }

  /** Why nothing may be removed there, or null. The last part may be a link itself: only the link goes then. */
  private refusalOf(name: string): string | null {
    if (!isInside(this.directory, name)) return 'outside_data_folder'
    try {
      const folder = mintScopedArtifactPath(resolve(this.directory), dirname(name))
      return folder === null ? 'behind_a_link' : null
    } catch (error) {
      return (error as NodeJS.ErrnoException).code ?? String(error)
    }
  }

  private nameOf({ path }: FileToRemove): string {
    const name = relative(this.directory, path)
    if (!isInside(this.directory, name))
      throw new Error(`Refusing to remove ${path}: it is outside the data folder.`)
    return name
  }

  private listed(): Listed[] {
    return this.db.client
      .prepare(
        'SELECT key, value FROM store_settings WHERE substr(key, 1, ?) = ? ORDER BY rowid',
      )
      .all(LISTED.length, LISTED)
      .map(row => ({ name: String(row.key).slice(LISTED.length), kind: String(row.value) }))
  }

  private takeOff(names: readonly string[]): void {
    this.db.write(({ client }) => {
      const drop = client.prepare('DELETE FROM store_settings WHERE key = ?')
      for (const name of names) drop.run(LISTED + name)
    })
  }
}

/** `name` is the plain way from `directory` to something below it: no `..`, and not the folder itself. */
function isInside(directory: string, name: string): boolean {
  if (name === '' || isAbsolute(name) || name.split(sep)[0] === '..') return false
  return relative(directory, join(directory, name)) === name
}
