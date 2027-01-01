/**
 * Proof-GT bundle pin: the reader side of the atomic cassette sync (scripts/lib/pool-cassette-sync.mts).
 *
 * A synced alias (`latest.jsonl.gz`) is a symlink to an immutable `bundles/<first 16 hex of its sha256>.jsonl.gz`.
 * A reader resolves the alias ONCE, checks the bytes against the digest in the file name, and reads only the resolved
 * path from then on, so an alias swapped mid-replay never mixes two generations. A plain file (not synced yet, or an
 * operator's own path) has no recorded digest: it is `ready` with its measured sha256 and `immutable: false`.
 */
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, realpathSync } from 'node:fs'
import { basename, dirname } from 'node:path'

/** The immutable content-addressed bundle dir, beside the aliases. */
export const PROOF_GT_BUNDLES_DIR = 'bundles'
const BUNDLE_FILE_RE = /^([0-9a-f]{16})\.jsonl(?:\.gz)?$/

export const sha256Hex = (bytes: Uint8Array | string): string =>
  createHash('sha256').update(bytes).digest('hex')

/** A stable public handle of a private identifier (case id, cohort): equal ids render equal, no name is spelled. */
export const publicHandle = (prefix: string, id: string): string =>
  `${prefix}-${sha256Hex(id).slice(0, 12)}`

/** The immutable file name of the bundle with this digest, published under `alias`. */
export const bundleFileName = (sha256: string, alias: string): string =>
  `${sha256.slice(0, 16)}${alias.endsWith('.gz') ? '.jsonl.gz' : '.jsonl'}`

export type ProofGtBundlePin =
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'ready'
      readonly path: string
      readonly sha256: string
      readonly immutable: boolean
    }
  /** The alias dangles, or the bytes do not match the digest they were published under: never replay them. */
  | { readonly kind: 'broken'; readonly detail: string }

export function pinProofGtBundle(alias: string): ProofGtBundlePin {
  if (lstatSync(alias, { throwIfNoEntry: false }) === undefined) return { kind: 'absent' }
  let path: string
  let sha256: string
  try {
    path = realpathSync(alias)
    sha256 = sha256Hex(readFileSync(path))
  } catch (err) {
    return { kind: 'broken', detail: `${alias}: unreadable bundle (${(err as Error).message})` }
  }
  const published =
    basename(dirname(path)) === PROOF_GT_BUNDLES_DIR
      ? BUNDLE_FILE_RE.exec(basename(path))?.[1]
      : undefined
  if (published !== undefined && !sha256.startsWith(published))
    return { kind: 'broken', detail: `${path}: digest mismatch (content sha256=${sha256})` }
  return { kind: 'ready', path, sha256, immutable: published !== undefined }
}

/**
 * The same pin as POSIX-sh lines for a pool node: reads `$cassettes`; sets `$pinned` (resolved path), `$digest` (full
 * sha256) and `$published` (the immutable file name, empty for a plain file). Exits 75 (host fault) on a broken bundle.
 */
export const PIN_BUNDLE_SHELL: readonly string[] = Object.freeze([
  'pinned=$(readlink -e -- "$cassettes") || { echo "Cassette bundle missing or dangling: $cassettes" >&2; exit 75; }',
  'digest=$(sha256sum < "$pinned"); digest=${digest%% *}; published=',
  `case "$pinned" in */${PROOF_GT_BUNDLES_DIR}/????????????????.jsonl|*/${PROOF_GT_BUNDLES_DIR}/????????????????.jsonl.gz)`,
  '  published=${pinned##*/}',
  '  case "$digest" in "${published%%.*}"*) ;; *) echo "Cassette bundle digest mismatch: $pinned" >&2; exit 75;; esac;;',
  'esac',
])
