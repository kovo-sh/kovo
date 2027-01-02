/**
 * The files `kovo scan` leaves in its output directory: each is written owner-only and recorded in the run timeline
 * (post-loop step "Write the results") with its name, size and time, or with the error that stopped it. Recording never
 * changes what is written or how the scan exits: a failed export is rethrown to the scan as before.
 */
import { writeFileSync } from 'node:fs'
import { basename, dirname, resolve } from 'node:path'
import { loadExportRedactionPolicy } from '../../src/server/app/export/export-redaction-policy.ts'
import { liveHostRuntime } from '../../src/server/core/fx/host-runtime.ts'
import {
  PostLoopResultsRecorder,
  type ExportArtifact,
} from '../../src/server/observability/post-loop-results.ts'
import { CloseTrace } from '../../src/server/observability/post-loop-review.ts'
import { redact, type NamedSecret } from '../../src/server/redact.ts'
import type { Store } from '../../src/server/store.ts'
import { sanitizeHomePaths } from './log-redact.mts'

export interface CliExportFiles {
  /** Renders and writes one file, and returns what `render` gave. */
  write<T extends { readonly path: string; readonly content: string }>(
    artifact: ExportArtifact,
    render: () => T,
  ): T
  /** There is no report, so there is no Markdown file. */
  noReport(): void
}

/** `paths` are the output paths the operator chose: an error may quote them, and a record never does. */
export function openCliExportFiles(
  storage: Store,
  run: { readonly id: string; readonly projectId: string },
  paths: { readonly outputDir: string; readonly sarifPath: string | undefined },
): CliExportFiles {
  const directories = [paths.outputDir, ...(paths.sarifPath ? [dirname(paths.sarifPath)] : [])]
    .map(directory => resolve(directory))
    .filter(directory => dirname(directory) !== directory) // the file system root hides nothing
    .sort((a, b) => b.length - a.length)
  let secrets: readonly NamedSecret[] | null = null
  const scrub = (text: string): string => {
    const context = 'scan export timeline'
    secrets ??= loadExportRedactionPolicy(storage, run, {
      zdr: false,
      extraSecrets: [],
      context,
    }).secrets
    const placeless = directories.reduce((rest, dir) => rest.replaceAll(dir, '<output>'), text)
    return redact(sanitizeHomePaths(placeless), [...secrets])
  }
  const recorder = new PostLoopResultsRecorder(
    new CloseTrace(storage, run.id, liveHostRuntime, scrub),
  )
  return {
    write: (artifact, render) =>
      recorder.exporting(artifact, writing => {
        const file = render()
        const { path, content } = file
        writing({ filename: basename(path), bytes: Buffer.byteLength(content) })
        writeFileSync(path, content, { mode: 0o600 })
        return file
      }),
    noReport: () => recorder.noReportToExport(),
  }
}
