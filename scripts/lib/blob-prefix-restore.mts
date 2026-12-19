/**
 * Cold-DR prefix restore for scripts/durable-blob-sync.mts `--pull-prefix <prefix> --out-dir <dir>`: list every blob
 * under `<prefix>` (scripts/lib/azure-blob-client.mts `listBlobs`), plan each one's target `<out-dir>/<name minus
 * prefix>`, then download each allowed blob atomically (exclusive temp file + rename, files 0600, dirs 0700).
 *
 * Fail closed, in two classes:
 *   - unsafe (`..`, `.`, empty or backslash segments, an absolute remainder, a NUL byte, or a target whose directory
 *     chain leaves `<out-dir>` through a symlink): the WHOLE restore is refused before any download.
 *   - secret-denied (the caller's structural deny-list, applied to the lexical + symlink-resolved target): the blob is
 *     never downloaded and is listed in the summary; the other blobs still restore.
 * An empty listing is `empty` (a Cold-DR restore of nothing is a wrong prefix, never a success).
 */
import { randomUUID } from 'node:crypto'
import { lstatSync, mkdirSync, realpathSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { join, sep } from 'node:path'
import { type BlobContainer, describeFailure, getBlob, listBlobs } from './azure-blob-client.mts'

/** Returns the deny rule name for an absolute target path, or null when the path may be written. */
export type DenyCheck = (absTarget: string) => string | null

type Planned =
  | {
      readonly kind: 'pull'
      readonly blobName: string
      readonly rel: string
      readonly target: string
    }
  | {
      readonly kind: 'denied'
      readonly blobName: string
      readonly rel: string
      readonly rule: string
    }
  | { readonly kind: 'unsafe'; readonly blobName: string; readonly reason: string }

export type PrefixRestoreSummary =
  | {
      readonly kind: 'restored'
      readonly pulled: readonly { readonly blob: string; readonly bytes: number }[]
      readonly denied: readonly { readonly blob: string; readonly rule: string }[]
      readonly errors: readonly { readonly blob: string; readonly detail: string }[]
      readonly pages: number
    }
  | { readonly kind: 'empty'; readonly pages: number }
  | {
      readonly kind: 'unsafe'
      readonly unsafe: readonly { readonly blob: string; readonly reason: string }[]
    }
  | { readonly kind: 'list_error'; readonly detail: string }

function unsafeRemainder(rel: string): string | null {
  if (rel === '') return 'names the prefix itself'
  if (rel.includes('\0')) return 'contains a NUL byte'
  if (rel.startsWith('/')) return 'is absolute below the prefix'
  for (const segment of rel.split('/')) {
    if (segment === '' || segment === '.' || segment === '..') return `has a "${segment}" segment`
    if (segment.includes('\\')) return 'has a backslash segment'
  }
  return null
}

function plan(
  names: readonly string[],
  prefix: string,
  outDir: string,
  deny: DenyCheck,
): Planned[] {
  return names.map(blobName => {
    if (!blobName.startsWith(prefix))
      return { kind: 'unsafe', blobName, reason: 'is outside the listed prefix' }
    const rel = blobName.slice(prefix.length)
    const reason = unsafeRemainder(rel)
    if (reason !== null) return { kind: 'unsafe', blobName, reason }
    const target = join(outDir, ...rel.split('/'))
    const rule = deny(target)
    return rule === null
      ? { kind: 'pull', blobName, rel, target }
      : { kind: 'denied', blobName, rel, rule }
  })
}

const within = (root: string, path: string): boolean => path === root || path.startsWith(root + sep)

/**
 * Create (0700) or walk each parent directory of `rel` under the real `outReal`; a symlinked component must resolve
 * inside `outReal`, and a non-directory component fails. Returns the real parent directory.
 */
function safeParentDir(outReal: string, rel: string): string {
  let cur = outReal
  for (const segment of rel.split('/').slice(0, -1)) {
    const next = join(cur, segment)
    let st
    try {
      st = lstatSync(next)
    } catch (err) {
      if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') throw err
      mkdirSync(next, { mode: 0o700 })
      cur = next
      continue
    }
    const real = st.isSymbolicLink() ? realpathSync.native(next) : next
    if (!within(outReal, real))
      throw new Error(`${rel}: directory ${segment} escapes the out dir through a symlink`)
    if (!lstatSync(real).isDirectory()) throw new Error(`${rel}: ${segment} is not a directory`)
    cur = real
  }
  return cur
}

/** Write `body` to `<parent>/<file>` via an exclusive (`wx`, never follows a planted link) temp file + rename. */
function writeAtomicIn(parent: string, file: string, body: Buffer): void {
  const target = join(parent, file)
  const existing = lstatSafe(target)
  if (existing?.isDirectory()) throw new Error(`${file}: target is a directory`)
  const tmp = join(parent, `.${file}.${randomUUID()}.tmp`)
  try {
    writeFileSync(tmp, body, { mode: 0o600, flag: 'wx' })
    renameSync(tmp, target)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

function lstatSafe(path: string): ReturnType<typeof lstatSync> | null {
  try {
    return lstatSync(path)
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return null
    throw err
  }
}

/** List `prefix`, refuse unsafe names up front, then restore every non-denied blob into `outDir` (absolute). */
export async function restorePrefix(
  container: BlobContainer,
  prefix: string,
  outDir: string,
  deny: DenyCheck,
): Promise<PrefixRestoreSummary> {
  const listed = await listBlobs(container, prefix)
  if (listed.kind === 'error')
    return { kind: 'list_error', detail: describeFailure(listed.failure) }
  if (listed.names.length === 0) return { kind: 'empty', pages: listed.pages }
  const planned = plan(listed.names, prefix, outDir, deny)
  const unsafe = planned.flatMap(p =>
    p.kind === 'unsafe' ? [{ blob: p.blobName, reason: p.reason }] : [],
  )
  if (unsafe.length > 0) return { kind: 'unsafe', unsafe }

  mkdirSync(outDir, { recursive: true, mode: 0o700 })
  const outReal = realpathSync.native(outDir)
  // Every directory chain is created / verified before the first download: a symlink escape refuses with zero writes.
  const parents = new Map<string, string>()
  for (const p of planned) {
    if (p.kind !== 'pull') continue
    try {
      parents.set(p.blobName, safeParentDir(outReal, p.rel))
    } catch (err) {
      return { kind: 'unsafe', unsafe: [{ blob: p.blobName, reason: (err as Error).message }] }
    }
  }
  const pulled: { blob: string; bytes: number }[] = []
  const denied: { blob: string; rule: string }[] = []
  const errors: { blob: string; detail: string }[] = []
  for (const p of planned) {
    if (p.kind === 'denied') {
      denied.push({ blob: p.blobName, rule: p.rule })
      continue
    }
    const parent = parents.get(p.blobName)
    if (p.kind !== 'pull' || parent === undefined) continue
    const got = await getBlob(container, p.blobName)
    if (got.kind === 'found') {
      try {
        writeAtomicIn(parent, p.rel.split('/').at(-1)!, got.body)
        pulled.push({ blob: p.blobName, bytes: got.body.byteLength })
      } catch (err) {
        errors.push({ blob: p.blobName, detail: `write failed: ${(err as Error).message}` })
      }
    } else {
      const detail =
        got.kind === 'error' ? describeFailure(got.failure) : 'blob vanished after listing'
      errors.push({ blob: p.blobName, detail })
    }
  }
  return { kind: 'restored', pulled, denied, errors, pages: listed.pages }
}
