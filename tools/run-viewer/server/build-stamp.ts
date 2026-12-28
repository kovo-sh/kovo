/**
 * The commit the viewer was built from. The build writes it beside the pages, and the server reads it from the pages it
 * serves, so what the runs list shows is always the build in use, whatever the checkout has moved on to.
 */
import { execFileSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'

export const BUILD_STAMP = 'viewer-build.json'

const stampSchema = z.object({ commit: z.string().min(1) })

/** The checkout's commit, with `-dirty` when tracked files were changed. Throws outside a git checkout. */
export const checkoutCommit = (dir: string): string =>
  execFileSync('git', ['describe', '--always', '--dirty', '--abbrev=10', '--exclude=*'], {
    ...{ cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' },
  }).trim()

export const stampOf = (commit: string): string => JSON.stringify({ commit })

/** Null: the pages were built without a stamp. A damaged stamp throws: the build is not whole. */
export function builtCommit(pagesDir: string): string | null {
  const path = join(pagesDir, BUILD_STAMP)
  if (!existsSync(path)) return null
  return stampSchema.parse(JSON.parse(readFileSync(path, 'utf8'))).commit
}
