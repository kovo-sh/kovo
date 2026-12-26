/**
 * Don't re-ask git what can't have changed. A landing verdict is a function of the shas its refs name (plus the
 * caller's own inputs), so a waiter re-judges only when one of those refs moved.
 *
 * The refs are read from the ref files themselves (loose file, else `packed-refs`), never through a git child: an idle
 * poll spawns nothing. The key holds the resolved shas, so `git pack-refs` alone (same shas) re-judges nothing. When the
 * refs cannot be read this way (reftable, a symbolic ref, no plain `.git`), every call judges, as without the memo.
 *
 * One verdict is kept per slot (the awaited branch), so a wait's memo never outgrows its branches. A judge that throws
 * is never remembered.
 */
import { existsSync, readFileSync, statSync } from 'node:fs'
import { isAbsolute, join, resolve } from 'node:path'
import { readFileTextOrNull } from './file-lock.mts'
import { statCached } from './stat-cached-read.mts'

const SHA_RE = /^[0-9a-f]{40}$/

/** The git common dir of the checkout at `repoDir` (a linked worktree's `.git` file is followed), or null. */
export function gitCommonDir(repoDir: string): string | null {
  const dotGit = join(repoDir, '.git')
  const s = statSync(dotGit, { throwIfNoEntry: false })
  if (s === undefined) return null
  if (s.isDirectory()) return dotGit
  const text = readFileSync(dotGit, 'utf8').trim()
  if (!text.startsWith('gitdir: ')) return null
  const target = text.slice('gitdir: '.length)
  const gitDir = isAbsolute(target) ? target : resolve(repoDir, target)
  const common = readFileTextOrNull(join(gitDir, 'commondir'))?.trim()
  return common ? resolve(gitDir, common) : gitDir
}

function parsePackedRefs(file: string): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  for (const line of (readFileTextOrNull(file) ?? '').split('\n')) {
    const [sha = '', ref] = line.split(' ')
    if (ref !== undefined && SHA_RE.test(sha)) out.set(ref, sha)
  }
  return out
}

/** Loose ref text; null when no loose file names `ref` (absent, or `ref` is a directory of refs). */
function looseRef(common: string, ref: string): string | null {
  try {
    return readFileSync(join(common, ref), 'utf8').trim()
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'EISDIR') return null
    throw err
  }
}

export interface LandingMemo {
  /** `judge()`, or the slot's last verdict while every ref in `refs` names the same sha and `inputs` is unchanged. */
  judge<V>(slot: string, refs: readonly string[], inputs: string, judge: () => V): V
}

/** Always judges (an injected git answers from facts the ref files do not show). */
export const NO_LANDING_MEMO: LandingMemo = { judge: (_slot, _refs, _inputs, judge) => judge() }

export function createLandingMemo(repoDir: string): LandingMemo {
  const common = gitCommonDir(repoDir)
  if (common === null || existsSync(join(common, 'reftable'))) return NO_LANDING_MEMO
  const packed = statCached(parsePackedRefs)
  const last = new Map<string, { readonly key: string; readonly verdict: unknown }>()
  /** `<ref>=<sha>` per ref, or null when one cannot be read as a plain sha. */
  const snapshot = (refs: readonly string[]): string | null => {
    const shas: string[] = []
    for (const ref of refs) {
      // Loose first: `git pack-refs` publishes packed-refs before it removes the loose file.
      const sha = looseRef(common, ref) ?? packed(join(common, 'packed-refs')).get(ref) ?? ''
      if (sha !== '' && !SHA_RE.test(sha)) return null
      shas.push(`${ref}=${sha}`)
    }
    return shas.join(' ')
  }
  return {
    judge<V>(slot: string, refs: readonly string[], inputs: string, judge: () => V): V {
      const at = snapshot(refs)
      if (at === null) return judge()
      const key = `${at}\n${inputs}`
      const hit = last.get(slot)
      if (hit?.key === key) return hit.verdict as V
      // Keyed by the refs as they were BEFORE the judgment: a ref moving under it is judged again next time.
      const verdict = judge()
      last.set(slot, { key, verdict })
      return verdict
    },
  }
}
