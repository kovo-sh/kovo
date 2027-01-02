/**
 * Which Tier 1 confirmed and Tier 2 Live Verified findings of a live scan lie on the case's planted surface: the routes
 * its own route module mounts. The surface is read off the generated repo's real router (the case module alone mounted on
 * a fresh `Router`), so a finding on a decoy, `/api/me` or `/healthz` never earns the case recall credit.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { z } from 'zod'
import type { SarifLog } from '../../../src/server/sarif-export.ts'
import { type NoisyRepo, writeNoisyRepo } from './repo-noise.mts'
import type { GauntletCase, GauntletVariant } from './types.mts'
import { mintPrincipals } from './wire-helpers.mts'

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const

type RouteHandler = (...args: readonly unknown[]) => unknown

interface RepoRouter {
  match(method: string, pathname: string): { readonly handler: RouteHandler } | null
  /** Every registration (`get`, `post`, `open`, ...) goes through here. */
  add(method: string, pattern: string, handler: RouteHandler, open?: boolean): void
}

interface PlantedRouter extends RepoRouter {
  /** The pattern (`/api/loans/:id`) of the route that serves this request; null when the case mounts none. */
  patternOf(method: string, pathname: string): string | null
}

/** Every confirmed result's endpoint URLs (the primary and its attested secondary endpoints). */
function confirmedEndpointsOf(log: SarifLog): string[][] {
  return log.runs.flatMap(run =>
    (run.results ?? []).flatMap(result => {
      if (result.kind === 'review' || result.suppressions?.length) return []
      if (result.properties?.kovo?.tierSection !== 'confirmed') return []
      const names = (result.locations ?? []).flatMap(l =>
        (l.logicalLocations ?? []).flatMap(at =>
          at.kind === 'endpoint' && at.name !== undefined ? [at.name] : [],
        ),
      )
      return [[...new Set(names)]]
    }),
  )
}

/** Mount the case's route module alone, from its own copy of the repo (never the scanned or served instance). */
async function plantedRouter(
  gc: GauntletCase,
  variant: GauntletVariant,
  repo: NoisyRepo,
  dir: string,
): Promise<PlantedRouter> {
  await writeNoisyRepo(repo, dir)
  const load = (file: string): Promise<Record<string, unknown>> =>
    import(pathToFileURL(join(dir, file)).href)
  const { Router } = (await load('src/lib/router.mjs')) as { Router: new () => RepoRouter }
  const { mount } = (await load(gc.routeModule(variant).file)) as {
    mount: (
      router: RepoRouter,
      ctx: { readonly principals: unknown; readonly sockets: RepoRouter },
    ) => void
  }
  const patterns = new Map<RouteHandler, string>()
  class RecordingRouter extends Router implements PlantedRouter {
    override add(method: string, pattern: string, handler: RouteHandler, open?: boolean): void {
      // One function per route: a case may mount the same handler on several.
      const own: RouteHandler = (...args) => handler(...args)
      patterns.set(own, pattern)
      super.add(method, pattern, own, open)
    }
    patternOf(method: string, pathname: string): string | null {
      const found = this.match(method, pathname)
      return found === null ? null : (patterns.get(found.handler) ?? null)
    }
  }
  const router = new RecordingRouter()
  // A `webSockets` case mounts its upgrade routes on a second router; their plain `GET` twins are on `router`.
  mount(router, { principals: mintPrincipals(gc.principals), sockets: new Router() })
  return router
}

interface PlantedCell {
  readonly gc: GauntletCase
  readonly variant: GauntletVariant
  /** The case's SMOKE repo: its modules are imported here, on the host, so never an `fs_sentinel` case's live bytes. */
  readonly repo: NoisyRepo
}

/** Run `count` against the cell's planted router, then remove the router's scratch copy of the repo. */
export async function withPlantedRouter<T>(
  cell: PlantedCell,
  count: (router: PlantedRouter) => T,
): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), 'flash-gauntlet-surface-'))
  try {
    return count(await plantedRouter(cell.gc, cell.variant, cell.repo, dir))
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

/** How many confirmed findings of the scan's SARIF log name a route the case planted. */
export async function countPlantedConfirmations(
  input: PlantedCell & { readonly sarifPath: string },
): Promise<number> {
  const findings = confirmedEndpointsOf(
    JSON.parse(readFileSync(input.sarifPath, 'utf8')) as SarifLog,
  )
  return withPlantedRouter(input, router => {
    const planted = (url: string): boolean => {
      const { pathname } = new URL(url)
      return METHODS.some(method => router.match(method, pathname) !== null)
    }
    return findings.filter(urls => urls.some(planted)).length
  })
}

/** The Tier 2 half of a scan's `leads.json`; its Tier 3 `sourceEvidencedFindings` are never read. */
const REVIEWED_LEADS = z.object({
  schema: z.literal('kovo.reviewed-leads/v2'),
  judgedAssessments: z.array(
    z.object({ method: z.string().min(1), pathTemplate: z.string().startsWith('/') }),
  ),
})

/**
 * How many Tier 2 Live Verified findings of the scan's `leads.json` name a method and route the case planted. Throws
 * when the file is unreadable or lists another number of them than `summary.json` counted (`expected`).
 */
export async function countPlantedTier2(
  input: PlantedCell & { readonly leadsPath: string; readonly expected: number },
): Promise<number> {
  const { judgedAssessments } = REVIEWED_LEADS.parse(
    JSON.parse(readFileSync(input.leadsPath, 'utf8')),
  )
  if (judgedAssessments.length !== input.expected)
    throw new Error(
      `leads.json lists ${judgedAssessments.length} Tier 2 findings, summary.json counts ${input.expected}`,
    )
  return withPlantedRouter(
    input,
    router =>
      judgedAssessments.filter(({ method, pathTemplate }) => {
        // A placeholder segment (`{id}`, `:id`) fills a route parameter; the URL drops a `?query` / `#operation` suffix.
        const { pathname } = new URL(`http://app.invalid${pathTemplate}`)
        return router.match(method.toUpperCase(), pathname) !== null
      }).length,
  )
}
