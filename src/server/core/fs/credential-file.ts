/**
 * The file of a secret in the credentials folder: a plain name, no symbolic link, and nobody else can read it. The key of an AI model is
 * read here, by the server that uses it (`runtime/llm/model-settings-credentials.ts`) and by the way back from an update, which asks
 * whether the older server will find it (`storage/store-before-migration.ts`).
 */
import { accessSync, constants, lstatSync, readFileSync } from 'node:fs'
import type { Stats } from 'node:fs'
import { join } from 'node:path'

export function isSafeCredentialId(id: string): boolean {
  // @syntactic-regex: wire-grammar POSIX portable filename character set — credential ids are plain file names in credentials/.
  return /^[A-Za-z0-9._-]{1,128}$/.test(id) && id !== '.' && id !== '..'
}

export function assertSafeCredentialId(credentialId: string): string {
  if (typeof credentialId !== 'string' || !isSafeCredentialId(credentialId)) {
    throw new Error('The workspace credential identifier is invalid.')
  }
  return credentialId
}

export function assertNotSymlinkIfExists(path: string, label: string): Stats | null {
  try {
    const st = lstatSync(path)
    if (st.isSymbolicLink()) {
      throw new Error(`The workspace ${label} must not be a symbolic link.`)
    }
    return st
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/** What the dashboard and a refused scan say of a key whose file is there without it, and of one whose file is not there. */
const LOST_KEY =
  'The saved API key is gone, as after a power cut. Enter it again in Settings > Providers.'
const NO_KEY_FILE =
  'The saved API key is gone (ENOENT: no such file). Enter it again in Settings > Providers.'

/** The key in a credential file. Throws {@link LOST_KEY} when a power cut left the file without one. */
export function readCredentialKey(credDir: string, credentialId: string): string {
  const key = readFileSync(credentialPathInDir(credDir, credentialId), 'utf8').trim()
  // A file system can give a file its size before its bytes: they read as zeros.
  if (key === '' || key.includes('\0')) throw new Error(LOST_KEY)
  return key
}

export function credentialPathInDir(credDir: string, credentialId: string): string {
  const safeId = assertSafeCredentialId(credentialId)
  const dirSt = assertNotSymlinkIfExists(credDir, 'credentials directory')
  if (dirSt && !dirSt.isDirectory()) {
    throw new Error('The workspace credentials path is not a directory.')
  }
  const path = join(credDir, safeId)
  const file = assertNotSymlinkIfExists(path, 'credential')
  if (!file) throw new Error(NO_KEY_FILE)
  if ((file.mode & 0o077) !== 0)
    throw new Error('The workspace credential must have owner-only permissions.')
  if (!file.isFile()) throw new Error('The workspace credential is not a regular file.')
  if (file.size === 0) throw new Error(LOST_KEY)
  accessSync(path, constants.R_OK)
  return path
}
