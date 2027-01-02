/**
 * The place in the app's source of the function that answered a finding's request, from what the run already holds: the
 * `path:line` anchors its surface ledger keeps for the route, and the code graph on the run's shared plane
 * (`routeFunctionOf` says when a function is certain). It is written beside a finding and is never part of its proof: a
 * place that cannot be read is counted and left out, and the finding is stored all the same.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import type { CodeLocation } from '../../../domain.ts'
import type { OperationSpelling } from '../../core/coverage/operation-identity.ts'
import type { RunSurfaceLedger } from '../../core/coverage/run-surface-ledger.ts'
import { mintScopedRepoPath } from '../../core/fs/scoped-path.ts'
import { isSecretWorkspacePath } from '../../core/fs/secret-workspace-path.ts'
import { routeFunctionOf, type AnchoredRoute } from '../../discovery/code-graph/index.ts'
import { repoRelativeCodeLocation } from '../../discovery/providers/code-routes.ts'
import { codeGraphStatus } from './code-graph-plane.ts'
import { mountedSpellingsOf } from './mounted-source-spelling.ts'
import { CODE_GRAPH_DB_FILE } from './shared-plane-readme.ts'

/** The function that answered one request (`null`: the run is not certain of one). */
export type FindingPlaceReader = (request: OperationSpelling) => CodeLocation | null

/** A run without source names no place. */
export const NO_FINDING_PLACES: FindingPlaceReader = () => null

interface FindingPlaceSources {
  readonly ledger: RunSurfaceLedger
  readonly repoRoot: string
  /** The repositories (`owner/repo`) under the root; a single one is the root itself. */
  readonly mountedRepos: readonly string[]
  /** The run's shared plane (`null`: not prepared yet). */
  readonly planeDir: () => string | null
  readonly bump: (name: string) => void
}

/** Every anchor of the route a request reached, its spelling without the mount the app puts in front of it included. */
function anchoredRouteOf(
  ledger: RunSurfaceLedger,
  request: OperationSpelling,
): AnchoredRoute | null {
  const reached = ledger.identityOf(request)
  if (reached.kind === 'rejected') return null
  const { key, origin, operation } = reached.identity
  // Several operations share one URL: its function only hands them on, and which one answers is not certain.
  if (operation.opId !== '') return null
  const { operations, mounts } = ledger.snapshot()
  const mountedOf = mountedSpellingsOf(operations, mounts)
  const anchors = operations
    .filter(
      o =>
        o.handlers.length > 0 &&
        (o.identity.key === key ||
          (o.identity.origin === origin &&
            mountedOf(o).some(m => m.operation.key === operation.key))),
    )
    .flatMap(o => o.handlers)
  return { method: operation.method, template: operation.template, anchors }
}

export function createFindingPlaceReader(sources: FindingPlaceSources): FindingPlaceReader {
  const { ledger, repoRoot, mountedRepos, planeDir, bump } = sources
  const [onlyRepo, ...otherRepos] = mountedRepos
  if (onlyRepo === undefined) return NO_FINDING_PLACES
  const textOf = (path: string): string | null => {
    const file = mintScopedRepoPath(repoRoot, path, { isSecretPath: isSecretWorkspacePath })
    return file === null ? null : readFileSync(file, 'utf8')
  }
  return request => {
    try {
      const plane = planeDir()
      const route = anchoredRouteOf(ledger, request)
      if (plane === null || route === null || codeGraphStatus(plane).kind !== 'ready') return null
      const found = routeFunctionOf(join(plane, CODE_GRAPH_DB_FILE), textOf, route)
      if (found === null) return null
      bump('finding.place_named')
      const path = otherRepos.length === 0 ? `${onlyRepo}/${found.path}` : found.path
      return {
        ...repoRelativeCodeLocation(path, mountedRepos),
        startLine: found.line,
        endLine: found.endLine,
      }
    } catch {
      bump('finding.place_unreadable')
      return null
    }
  }
}
