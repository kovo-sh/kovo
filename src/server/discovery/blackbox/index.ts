/**
 * P2 black-box (URL-only) surface harvest: one call that streams UI-seeded API templates from the multi-persona
 * browser seeder while the JS-bundle / OpenAPI / GraphQL harvester builds the advisory `/surface:ro` directory.
 *
 * The harvester starts as soon as the seeder's Phase-A bootstrap settles, so it runs concurrently with the seeder's
 * background crawl; both settle before the combined `ui-templates.json` artifact is written.
 */
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { redact } from '../../core/redact/redact-heuristic.ts'
import { harvestBlackboxSurface } from './js-bundle-openapi-harvester.ts'
import type { SurfaceHarvestOptions, SurfaceHarvestResult } from './js-bundle-openapi-harvester.ts'
import { playwrightSeederBrowser, startStreamingCrudSeeder } from './streaming-crud-seeder.ts'
import type {
  PlaywrightBrowserLike,
  SeederBrowserPort,
  StreamingSeederOptions,
  StreamingSeederResult,
} from './streaming-crud-seeder.ts'

export type * from './js-bundle-openapi-harvester.ts'
export type * from './streaming-crud-seeder.ts'

export interface BlackboxSurfaceHarvestOptions extends Omit<SurfaceHarvestOptions, 'outDir'> {
  /** Surface directory mounted read-only at `/surface:ro` for repo-less scans. */
  readonly surfaceDir: string
  /** Browser for the UI seeder: a structural port, or a launched Playwright browser. Omit for HTTP-only harvest. */
  readonly browser?: SeederBrowserPort | PlaywrightBrowserLike
  readonly seeder?: Omit<StreamingSeederOptions, 'origin' | 'browser' | 'signal'>
}

export interface BlackboxSurfaceHarvestResult {
  readonly surface: SurfaceHarvestResult
  readonly seeder: StreamingSeederResult | null
  readonly artifacts: readonly string[]
}

function isSeederPort(
  browser: SeederBrowserPort | PlaywrightBrowserLike,
): browser is SeederBrowserPort {
  return typeof (browser as SeederBrowserPort).openPersona === 'function'
}

export async function runBlackboxSurfaceHarvest(
  opts: BlackboxSurfaceHarvestOptions,
): Promise<BlackboxSurfaceHarvestResult> {
  const { surfaceDir, browser, seeder: seederOpts, ...harvestOpts } = opts
  if (browser && !seederOpts)
    throw new Error('blackbox surface harvest: a browser was given without seeder options')
  const handle =
    browser && seederOpts
      ? startStreamingCrudSeeder({
          ...seederOpts,
          origin: opts.origin,
          browser: isSeederPort(browser) ? browser : playwrightSeederBrowser(browser),
          ...(opts.signal ? { signal: opts.signal } : {}),
        })
      : null
  if (handle) await handle.bootstrap
  const [surface, seeded] = await Promise.all([
    harvestBlackboxSurface({ ...harvestOpts, outDir: surfaceDir }),
    handle ? handle.done : Promise.resolve(null),
  ])
  const artifacts = [...surface.artifacts]
  if (seeded) {
    const doc = {
      advisory: true,
      origin: new URL(opts.origin).origin,
      stoppedReason: seeded.stoppedReason,
      rounds: seeded.rounds,
      templates: seeded.templates,
      roleDenialPairs: seeded.roleDenialPairs,
    }
    writeFileSync(
      join(surfaceDir, 'ui-templates.json'),
      `${redact(JSON.stringify(doc, null, 2))}\n`,
      { mode: 0o644 },
    )
    artifacts.push('ui-templates.json')
  }
  return { surface, seeder: seeded, artifacts }
}
