/**
 * Discovery explorer entry: the persona-paired browser harvest (`runAutorizeHarvest`) for scans with a repository
 * or a seeded crawl, and the P2 black-box URL-only surface harvest (`runBlackboxSurfaceHarvest`: streaming
 * multi-persona UI CRUD seeder + JS-bundle / OpenAPI / GraphQL `/surface:ro` harvester) for `repo === null` scans.
 */
export { runAutorizeHarvest } from './autorize-harvester.ts'
export type {
  AutorizeHarvestOptions,
  AutorizeHarvestPorts,
  AutorizeHarvestResult,
} from './autorize-harvester.ts'
export { runBlackboxSurfaceHarvest } from '../blackbox/index.ts'
export type {
  BlackboxSurfaceHarvestOptions,
  BlackboxSurfaceHarvestResult,
} from '../blackbox/index.ts'
