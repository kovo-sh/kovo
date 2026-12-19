/**
 * Shared `$0`-LLM cassette helpers for `scripts/sim-gate.sh` suites: committed-cassette discovery + budgets, the
 * production default Recall profile (`v10-default-on`: no Recall env flag set), and scoped env application.
 * The Option-7-era end-to-end `Execution` replay retired with the Option-7 engine (C38 W3).
 */
import { readdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadCassetteFile, type CassetteManifest } from '../../src/server/engine/cassette.ts'

export const MAX_COMMITTED_CASSETTES = 8
export const MAX_CASSETTE_BYTES = 100_000
export const CASSETTES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'cassettes')

/**
 * The Recall env flags flipped default-ON in cf62a8cf, all since retired (Plan M1-M3): the Lead Market, matrix sweep,
 * policy leads and browser discovery are unconditional stages that read no env, so setting any of these is a no-op.
 */
export const RETIRED_RECALL_FLAGS = ['KOVO_V10_LEAD_MARKET', 'KOVO_V10_MATRIX_SWEEP', 'KOVO_V10_POLICY_LEADS', 'KOVO_V9_BROWSER_DISCOVERY'] as const

export type RecallProfile = 'v10-default-on'
export const DEFAULT_ON_RECALL_PROFILE: RecallProfile = 'v10-default-on'

/** Env overrides per profile; every Recall v10 flag is pinned explicitly (value or `undefined` = unset). */
export const RECALL_PROFILE_ENV: Readonly<Record<RecallProfile, Readonly<Record<string, string | undefined>>>> = {
  'v10-default-on': {},
}

/**
 * Hermetic `$0` sim gate: real Chromium is hidden (same missing-path sentinel convention as the backend fast gate),
 * so the default-ON browser-discovery stage is still built and attempted but fails soft in milliseconds instead of
 * spending seconds on a browser launch. Real-Chromium discovery is certified by the Layer 1 UI E2E, not here.
 */
export const SIM_GATE_NO_CHROMIUM = '/nonexistent/kovo-sim-gate-has-no-chromium--browser-discovery-is-certified-by-layer1-ui-e2e'

export interface DiscoveredCassette {
  readonly path: string
  readonly label: string
  readonly manifest: CassetteManifest | null
  readonly profile: RecallProfile
}

/** Recall profile a cassette was recorded under (manifest `recallProfile`; the retired pre-flip profile fails closed). */
export function cassetteRecallProfile(manifest: CassetteManifest | null): RecallProfile {
  const raw = (manifest as { recallProfile?: unknown } | null)?.recallProfile
  if (raw === 'v10-default-on') return raw
  throw new Error(`Unsupported cassette recallProfile '${String(raw)}' (fail-closed; only 'v10-default-on' replays).`)
}

export function discoverCassettes(): DiscoveredCassette[] {
  return readdirSync(CASSETTES_DIR)
    .filter(name => name.endsWith('.cassette.jsonl') || name.endsWith('.cassette.json'))
    .sort()
    .map(name => {
      const path = join(CASSETTES_DIR, name)
      const { manifest } = loadCassetteFile(path)
      return { path, label: name, manifest, profile: cassetteRecallProfile(manifest) }
    })
}

export function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}
