/**
 * The per-apply HMAC key of `kovo seed apply | verify`, held only in a mode-`0600` key file on the host (never argv,
 * never printed, never in a report). `apply` generates a fresh key into the file when it is absent, so the vulnerable
 * target and its clean twin get disjoint minted credentials simply by using distinct key files; `verify` re-checks a
 * published generation and therefore requires the key file to exist already.
 */
import { randomBytes } from 'node:crypto'
import { chmod, lstat, mkdir, readFile, writeFile } from 'node:fs/promises'
import { dirname } from 'node:path'
import { assertNever } from '../../../shared/run-status.ts'
import { type SeedApplyKeySource, SeedCliUsageError } from './seed-cli-args.ts'

/** Bytes of entropy in a host-generated apply key (hex-encoded on disk). */
const HOST_APPLY_KEY_BYTES = 32

/** The key in an existing apply key file: a regular file the owner alone can read (mode `0600`), non-empty. */
async function readApplyKeyFile(path: string): Promise<string> {
  const stat = await lstat(path)
  if (!stat.isFile() || (stat.mode & 0o077) !== 0)
    throw new SeedCliUsageError(
      `--apply-key-file must be a regular file with mode 0600 (got ${(stat.mode & 0o777).toString(8)}).`,
    )
  const key = (await readFile(path, 'utf8')).replace(/\r?\n$/, '')
  if (key.trim().length === 0) throw new SeedCliUsageError('--apply-key-file is empty.')
  return key
}

/**
 * A fresh host apply key written exclusively (`wx`, mode `0600`, parent `0700`); a key file that appears concurrently
 * (`EEXIST`) is reused through the same `0600` check. The key is never printed or returned to a report.
 */
async function generateApplyKeyFile(path: string): Promise<string> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 })
  const key = randomBytes(HOST_APPLY_KEY_BYTES).toString('hex')
  try {
    await writeFile(path, `${key}\n`, { mode: 0o600, flag: 'wx' })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'EEXIST') return readApplyKeyFile(path)
    throw err
  }
  await chmod(path, 0o600)
  return key
}

export async function loadApplyKey(source: SeedApplyKeySource): Promise<string> {
  switch (source.kind) {
    case 'host_generated_file': {
      const present = await lstat(source.path).then(
        () => true,
        (err: NodeJS.ErrnoException) => (err.code === 'ENOENT' ? false : Promise.reject(err)),
      )
      return present ? readApplyKeyFile(source.path) : generateApplyKeyFile(source.path)
    }
    case 'existing_file':
      return readApplyKeyFile(source.path)
    default:
      return assertNever(source, 'Unhandled apply key source')
  }
}
