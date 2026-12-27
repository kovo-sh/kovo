/**
 * C103-RECALL-HUNT C1: web / browser / form archetypes on the real-seam twin-cell spine.
 *
 * One archetype = one top blocked web pattern from the 32-app recall triage, expressed as a closed-vocabulary record
 * `Substrate` projection (one wire level set, one PK shape) the twin-cell spine serves over real HTTP bytes:
 * `recordApp` -> real `RequestBroker` -> `HostFactLog` -> `createCodingProveHost` -> the untouched kernel.
 *
 * Every archetype lives in its own file under `web-archetypes/` and is auto-discovered (no hand-edited registry hub).
 * The `recall` arm is a discriminated union:
 *   - `gated`:   the vulnerable twin must confirm today (an `active` scenario).
 *   - `open_policy`: the vulnerable twin must settle at `effect_policy_open` (a Tier 2 lead), its clean twin refuted.
 *   - `pending`: the vulnerable twin runs in shadow (`tdd_target` with the kernel bucket it is rejected for) until the
 *                named in-flight wave lands.
 * `facet` names the archetype facet the record spine does not express yet (`none` = fully expressed), independent of
 * the recall arm: a projection that confirms today stays `gated` even when a facet is still unexpressed.
 * The clean twin is ALWAYS gated: a non-vacuous, non-structural kernel rejection (0 FP today, every archetype).
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  bodyHash16,
  type PkShape,
  type RejectCode,
  type WireLevels,
} from '../../../scripts/lib/tp-scenario.ts'
import {
  SCENARIO_ACTIVE,
  SCENARIO_OPEN_POLICY,
  scenarioTddTarget,
} from '../quirk-kit/neutral-tokens.ts'
import { scenariosOf, type Substrate } from '../quirk-kit/substrates/contract.ts'
import { assertNever } from '../quirk-kit/types.ts'
import type { ScenarioEntry } from './record-cell.ts'
import type { TwinCellResult } from './twin-cell.ts'

/** In-flight waves a pending vulnerable arm waits on. */
export const PENDING_WAVES = ['c104', 'c105', 'c106', 'c107', 'c108'] as const
export type PendingWave = (typeof PENDING_WAVES)[number]

/** Archetype facets the record spine cannot serve yet (the reason a vulnerable arm is pending beyond its bucket). */
export type SpineGapFacet =
  | 'none'
  | 'websocket_upload_transport'
  | 'browser_script_execution'
  | 'public_sibling_row'
  | 'host_planted_row'

export type ArchetypeRecall =
  | { readonly kind: 'gated' }
  | { readonly kind: 'open_policy' }
  | {
      readonly kind: 'pending'
      readonly expectedPendingWave: PendingWave
      readonly bucket: RejectCode
    }

/** The access-substrate slice an archetype declares; projection-only fields are derived. */
export type ArchetypeSubstrate = Omit<Substrate, 'wire' | 'pk' | 'status'>

export interface WebArchetype {
  /** Must equal the item file's stem (checked at load). */
  readonly slug: string
  /** The triaged blocked web pattern this archetype mirrors. */
  readonly pattern: string
  readonly substrate: ArchetypeSubstrate
  readonly wire: WireLevels
  readonly pk: PkShape
  readonly facet: SpineGapFacet
  readonly recall: ArchetypeRecall
}

export interface LoadedArchetype {
  readonly archetype: WebArchetype
  readonly entry: ScenarioEntry
}

const ITEM_DIR = join(fileURLToPath(new URL('.', import.meta.url)), 'web-archetypes')

function statusOf(recall: ArchetypeRecall) {
  switch (recall.kind) {
    case 'gated':
      return SCENARIO_ACTIVE
    case 'open_policy':
      return SCENARIO_OPEN_POLICY
    case 'pending':
      return scenarioTddTarget(recall.bucket)
    default:
      return assertNever(recall)
  }
}

/** The archetype as the twin-cell spine's scenario entry (status derived from its recall arm). */
export function entryOf(a: WebArchetype): ScenarioEntry {
  const status = statusOf(a.recall)
  const substrate: Substrate = { ...a.substrate, wire: [a.wire], pk: [a.pk], status }
  const [scenario] = scenariosOf(substrate)
  if (scenario === undefined || scenariosOf(substrate).length !== 1)
    throw new Error(`web-archetype ${a.slug}: projection must be exactly one scenario`)
  return { stem: bodyHash16(scenario), scenario, source: { model: 'access', substrate } }
}

/** Every `web-archetypes/*.ts` item, sorted by file name; each must export `archetype` named after its file. */
export async function loadWebArchetypes(): Promise<LoadedArchetype[]> {
  const names = readdirSync(ITEM_DIR)
    .filter(n => n.endsWith('.ts'))
    .sort()
  const out: LoadedArchetype[] = []
  for (const name of names) {
    const mod = (await import(join(ITEM_DIR, name))) as { readonly archetype?: WebArchetype }
    const archetype = mod.archetype
    if (archetype === undefined) throw new Error(`web-archetype ${name}: no \`archetype\` export`)
    if (`${archetype.slug}.ts` !== name)
      throw new Error(`web-archetype ${name}: slug ${archetype.slug} != file stem`)
    out.push({ archetype, entry: entryOf(archetype) })
  }
  return out
}

/** The recall progress line a vulnerable cell reports. */
export type RecallProgress =
  | 'RECALL_CONFIRMED'
  | 'RECALL_TIER2'
  | 'RECALL_PENDING'
  | 'RECALL_FLIPPED'

export function recallProgressOf(a: WebArchetype, vuln: TwinCellResult): RecallProgress {
  switch (a.recall.kind) {
    case 'gated':
      return 'RECALL_CONFIRMED'
    case 'open_policy':
      return 'RECALL_TIER2'
    case 'pending':
      return vuln.prove.confirmed ? 'RECALL_FLIPPED' : 'RECALL_PENDING'
    default:
      return assertNever(a.recall)
  }
}

export function formatRecallProgress(a: WebArchetype, vuln: TwinCellResult): string {
  const progress = recallProgressOf(a, vuln)
  const verdict = vuln.prove.confirmed ? 'confirmed' : `rejected:${vuln.prove.reasonCode ?? '-'}`
  const head = `${progress} ${a.slug} facet=${a.facet}`
  if (a.recall.kind !== 'pending') return `${head} ${verdict}`
  const { expectedPendingWave, bucket } = a.recall
  return `${head} wave=${expectedPendingWave} bucket=${bucket} ${verdict}`
}
