/**
 * The model-facing output of one `kovo-run` explore round: the compact `[r<N>]` table (`renderExploreRun`) plus the
 * arithmetic `[diff]` footer and a compact artifact footer pointing at what the round left on disk (its archived
 * exchange bodies `exchanges/r<N>-e<M>.body`, the run-shared browser wire index, the page-bundle index and the plane
 * README), or — with `kovo-run --json` — the same facts as ONE JSON document a `| jq` filter can address.
 */
import { existsSync } from 'node:fs'
import { join, posix } from 'node:path'
import { WIRE_INDEX_FILE } from '../../boundary/browser/har-scratch-sink.ts'
import type { ExploreScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import type { ProveExploreExchange } from '../../verify/coding-prove/prove-explore.ts'
import {
  SHARED_BUNDLES_INDEX_FILE,
  SHARED_BUNDLES_SUBDIR,
} from '../../verify/coding-prove/prove-shared-plane.ts'
import { renderExploreRun } from './kovo-run-render.ts'
import type { RunSharedPlane } from './run-artifacts.ts'
import { SHARED_PLANE_README_FILE } from './shared-plane-readme.ts'

interface ExploreArtifacts {
  /** Container glob of this round's archived bodies (`<exchangesDir>/r<N>-e*.body`); absent when none archived. */
  readonly bodies?: string
  /** Browser frames the round captured and the wire index they were appended to. */
  readonly browser?: { readonly exchanges: number; readonly wireIndex: string }
  /** The run-shared page-bundle index (present once any round archived a bundle). */
  readonly bundlesIndex?: string
  readonly readme: string
}

function artifactsOf(
  id: string,
  out: ExploreScriptOutcome,
  plane: RunSharedPlane,
): ExploreArtifacts {
  const exchanges: readonly ProveExploreExchange[] = out.exchanges
  const archived = exchanges.find(ex => ex.archive !== undefined)
  const bundlesHost = join(plane.hostDir, SHARED_BUNDLES_SUBDIR, SHARED_BUNDLES_INDEX_FILE)
  const shown = (...parts: string[]): string => posix.join(plane.mountedAt, ...parts)
  return {
    ...(archived?.archive
      ? { bodies: posix.join(posix.dirname(archived.archive.artifact), `${id}-e*.body`) }
      : {}),
    ...(out.browserExchanges > 0
      ? { browser: { exchanges: out.browserExchanges, wireIndex: shown(WIRE_INDEX_FILE) } }
      : {}),
    ...(existsSync(bundlesHost)
      ? { bundlesIndex: shown(SHARED_BUNDLES_SUBDIR, SHARED_BUNDLES_INDEX_FILE) }
      : {}),
    readme: shown(SHARED_PLANE_README_FILE),
  }
}

function renderArtifactFooter(a: ExploreArtifacts): string {
  const parts = [
    a.bodies ? `bodies ${a.bodies}` : '',
    a.browser ? `browser ${a.browser.exchanges} exchange(s) -> ${a.browser.wireIndex}` : '',
    a.bundlesIndex ? `bundles ${a.bundlesIndex}` : '',
    `plane ${a.readme}`,
  ]
  return `artifacts: ${parts.filter(Boolean).join(' · ')}`
}

/** The explore round as the model sees it: the `[r<N>]` table + footers, or (`json`) one JSON document. */
export function renderExploreOutput(
  id: string,
  out: ExploreScriptOutcome,
  diff: string | undefined,
  plane: RunSharedPlane,
  json: boolean,
): string {
  const artifacts = artifactsOf(id, out, plane)
  if (json) {
    const rows: readonly ProveExploreExchange[] = out.exchanges
    const exchanges = rows.map((ex, i) => ({
      n: i + 1,
      exchangeId: ex.exchangeId,
      persona: ex.persona,
      method: ex.method,
      path: ex.path,
      status: ex.status,
      bytes: ex.bytes,
      preview: ex.preview,
      ...(ex.redirectCanaryOrigin ? { redirectCanaryOrigin: ex.redirectCanaryOrigin } : {}),
      ...(ex.foreignCanaryHits ? { foreignCanaryHits: ex.foreignCanaryHits } : {}),
      ...(ex.archive
        ? {
            body: {
              path: ex.archive.artifact,
              contentType: ex.archive.contentType,
              bytes: ex.archive.bodyBytes,
              bodyTruncated: ex.archive.bodyTruncated,
            },
          }
        : {}),
      ...(ex.archiveError ? { archiveError: ex.archiveError } : {}),
    }))
    const doc = {
      id,
      ok: out.ok,
      exchanges,
      console: out.consoleLines,
      notes: out.notes,
      ...(out.returnValue !== undefined ? { return: out.returnValue } : {}),
      ...(out.error ? { error: out.error } : {}),
      ...(diff !== undefined ? { diff } : {}),
      artifacts,
      prove: `kovo-run --prove <oracle> --mode <mode> --from ${id}`,
    }
    return JSON.stringify(doc, null, 2)
  }
  const table = renderExploreRun(id, out)
  return [table, ...(diff !== undefined ? [diff] : []), renderArtifactFooter(artifacts)].join('\n')
}
