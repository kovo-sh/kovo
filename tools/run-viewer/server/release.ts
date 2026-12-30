/** What a release of the viewer says about itself. The updater writes it into each release; a checkout has none. */
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { listOf, matching, object, type Read, text } from '../json-shape.ts'

/** On every answer of a release, so that whoever asks can tell which one is running. */
export const COMMIT_HEADER = 'x-kovo-viewer-commit'

/** Under `tools/run-viewer/` of the release. */
export const RELEASE_FILE = 'release.json'

export const COMMIT = /^[0-9a-f]{40,64}$/
const releaseInfo = object({
  commit: matching(COMMIT),
  /** Every file of the repository the pages were built from or the server imports. */
  inputs: listOf(text),
})
export type ReleaseInfo = Read<typeof releaseInfo>

/** Null: `viewerDir` is not in a release. A damaged file throws. */
export function readRelease(viewerDir: string): ReleaseInfo | null {
  const path = join(viewerDir, RELEASE_FILE)
  return existsSync(path) ? releaseInfo(JSON.parse(readFileSync(path, 'utf8')), path) : null
}
