import { writeFileSync } from 'node:fs'
import { join } from 'node:path'

export function writeRecallCorpusManifest(
  dir: string,
  entries: Record<string, 'train' | 'clean_twin'>,
): string {
  const path = join(dir, 'corpus-manifest.json')
  const repos = Object.fromEntries(
    Object.entries(entries).map(([label, cohort]) => [label, { cohort }]),
  )
  writeFileSync(path, JSON.stringify({ schema: 'kovo.oss-corpus-manifest/v1', repos }))
  return path
}
