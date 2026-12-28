/** What a release of the viewer says about itself. The updater writes it into each release; a checkout has none. */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'

/** On every answer of a release, so that whoever asks can tell which one is running. */
export const COMMIT_HEADER = 'x-kovo-viewer-commit'

/** Under `tools/run-viewer/` of the release. */
export const RELEASE_FILE = 'release.json'

const releaseInfo = z.object({
  commit: z.string().regex(/^[0-9a-f]{40,64}$/),
  /** Every file of the repository the pages were built from or the server imports. */
  inputs: z.array(z.string()),
})
export type ReleaseInfo = z.output<typeof releaseInfo>

/** Null: `viewerDir` is not in a release. A damaged file throws. */
export function readRelease(viewerDir: string): ReleaseInfo | null {
  const path = join(viewerDir, RELEASE_FILE)
  return existsSync(path) ? releaseInfo.parse(JSON.parse(readFileSync(path, 'utf8'))) : null
}
