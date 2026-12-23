/**
 * Which confirmed findings of a live scan lie on the case's planted surface: the routes its own route module mounts.
 * The surface is read off the generated repo's real router (the case module alone mounted on a fresh `Router`), so a
 * confirmation on a decoy, `/api/me` or `/healthz` never earns the case recall credit.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import type { SarifLog } from '../../../src/server/sarif-export.ts'
import { type NoisyRepo, writeNoisyRepo } from './repo-noise.mts'
import type { GauntletCase, GauntletVariant } from './types.mts'
import { mintPrincipals } from './wire-helpers.mts'

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const

interface RepoRouter {
  match(method: string, pathname: string): unknown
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
): Promise<RepoRouter> {
  await writeNoisyRepo(repo, dir)
  const load = (file: string): Promise<Record<string, unknown>> =>
    import(pathToFileURL(join(dir, file)).href)
  const { Router } = (await load('src/lib/router.mjs')) as { Router: new () => RepoRouter }
  const { mount } = (await load(gc.routeModule(variant).file)) as {
    mount: (router: RepoRouter, ctx: { readonly principals: unknown }) => void
  }
  const router = new Router()
  mount(router, { principals: mintPrincipals(gc.principals) })
  return router
}

/** How many confirmed findings of the scan's SARIF log name a route the case planted. */
export async function countPlantedConfirmations(input: {
  readonly gc: GauntletCase
  readonly variant: GauntletVariant
  readonly repo: NoisyRepo
  readonly sarifPath: string
}): Promise<number> {
  const findings = confirmedEndpointsOf(
    JSON.parse(readFileSync(input.sarifPath, 'utf8')) as SarifLog,
  )
  const dir = mkdtempSync(join(tmpdir(), 'flash-gauntlet-surface-'))
  try {
    const router = await plantedRouter(input.gc, input.variant, input.repo, dir)
    const planted = (url: string): boolean => {
      const { pathname } = new URL(url)
      return METHODS.some(method => router.match(method, pathname) !== null)
    }
    return findings.filter(urls => urls.some(planted)).length
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
