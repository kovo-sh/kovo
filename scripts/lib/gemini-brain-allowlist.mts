/**
 * The ONE `.gemini` exemption of scripts/durable-blob-sync.mts: a fail-closed allowlist for Antigravity room history.
 *
 * Allowed (and only when regular, singly-linked and symlink-free from `~/.gemini` down):
 *   ~/.gemini/antigravity-cli/brain/<uuid>/<name>.md                              (top-level room artifacts)
 *   ~/.gemini/antigravity-cli/brain/<uuid>/.system_generated/logs/<name>.jsonl    (compact / full transcripts)
 *
 * Everything else under `~/.gemini` (oauth tokens, credentials, keys, hooks, settings, scratch/, sqlite stores, nested
 * room subdirs, dotfiles, symlinks, hard links) stays on the `gemini_dir` deny rule.
 */
import { type Dirent, lstatSync, readdirSync } from 'node:fs'
import { isAbsolute, join, relative, resolve, sep } from 'node:path'

/** Home-relative segments of the room-history root. */
export const BRAIN_REL = ['.gemini', 'antigravity-cli', 'brain'] as const
const BRAIN_LOGS_REL = ['.system_generated', 'logs'] as const
const UUID_DIR = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
/** Name prefixes refused even with an allowlisted extension (auth / hook / settings stores never leave the host). */
const REFUSED_PREFIXES = ['antigravity-oauth-token', 'credentials', 'hooks', 'settings'] as const

const isMissing = (err: unknown): boolean => {
  const errno = (err as NodeJS.ErrnoException)?.code
  return errno === 'ENOENT' || errno === 'ENOTDIR'
}

/** `segs` relative to `brain/`: exactly `<uuid>/<name>.md` or `<uuid>/.system_generated/logs/<name>.jsonl`. */
function artifactShape(segs: readonly string[]): boolean {
  const room = segs[0]
  const name = segs[segs.length - 1]
  if (room === undefined || name === undefined || segs.length < 2 || !UUID_DIR.test(room))
    return false
  const lower = name.toLowerCase()
  if (name.startsWith('.') || REFUSED_PREFIXES.some(p => lower.startsWith(p))) return false
  const inner = segs.slice(1, -1)
  if (inner.length === 0) return name.endsWith('.md') && name.length > '.md'.length
  const isLogs =
    inner.length === BRAIN_LOGS_REL.length && inner.every((s, i) => s === BRAIN_LOGS_REL[i])
  return isLogs && name.endsWith('.jsonl') && name.length > '.jsonl'.length
}

/**
 * True only for an allowlist-shaped `abs` under `<home>/.gemini/antigravity-cli/brain/` with NO symlink hop from
 * `~/.gemini` down to the file, and the file itself regular with `nlink === 1` (a symlink or hard link could alias a
 * secret into an allowlisted name). A not-yet-existing tail (a `--pull` target) is allowed; non-ENOENT lstat errors
 * propagate so the caller fails closed.
 */
export function isBrainArtifact(abs: string, home: string): boolean {
  const root = resolve(home)
  const rel = relative(join(root, ...BRAIN_REL), abs)
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) return false
  const segs = rel.split(sep)
  if (!artifactShape(segs)) return false
  let cur = join(root, BRAIN_REL[0])
  for (const seg of [...BRAIN_REL.slice(1), ...segs, null]) {
    let st
    try {
      st = lstatSync(cur)
    } catch (err) {
      if (isMissing(err)) return true
      throw err
    }
    if (st.isSymbolicLink()) return false
    if (seg === null) return st.isFile() && st.nlink === 1
    cur = join(cur, seg)
  }
  return false
}

function entries(dir: string): Dirent[] {
  try {
    return readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))
  } catch (err) {
    if (isMissing(err)) return []
    throw err
  }
}

/**
 * Allowlist-shaped room files under `brainDir` (regular files and symlinks; `assertNotDeniedSecretPath` makes the
 * final call, so a symlink surfaces as refused). Symlinked room dirs and every other subdirectory are never walked.
 */
export function listBrainArtifacts(brainDir: string): string[] {
  const out: string[] = []
  for (const room of entries(brainDir)) {
    if (!room.isDirectory() || !UUID_DIR.test(room.name)) continue
    const roomDir = join(brainDir, room.name)
    for (const dir of [roomDir, join(roomDir, ...BRAIN_LOGS_REL)])
      for (const e of entries(dir)) {
        if (!e.isFile() && !e.isSymbolicLink()) continue
        const file = join(dir, e.name)
        if (artifactShape(relative(brainDir, file).split(sep))) out.push(file)
      }
  }
  return out
}
