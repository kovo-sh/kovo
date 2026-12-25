/**
 * Tier-1.5 cyber-verified Claude proxy custody (`--model opus-cyber` / `--model fable-cyber`). ONLY a cyber tier
 * reads the 0600 custody file (`anthropic-cyber.env` under the canonical state root, KOVO_CYBER_ENV_FILE in tests):
 * its ANTHROPIC_BASE_URL plus ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN reach the claude child env alone (never
 * argv, logs, or the dry-run plan). Each tier pins its model from the file (`KOVO_CYBER_OPUS56_MODEL` for both
 * Opus tiers, `KOVO_CYBER_FABLE_MODEL`); regular `opus` / `fable` never touch this file. The retired
 * `KOVO_CYBER_OPUS_MODEL` key (the claude-opus-5-5 pin in provisioned files) is not read.
 */
import { readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

export const OPUS_CYBER_MODEL = 'opus-cyber'
export const FABLE_CYBER_MODEL = 'fable-cyber'
/**
 * The research-only OPUS56-REDTEAM-SEAT, on the same model and custody pin as `opus-cyber`: it
 * proxies NO plain alias (`base: null`), so the exit-42 hop (`cyberTierFor` / `cyberHopTier`) never names it, and
 * dispatch admits it only for `--mode research --allow-proactive-cyber` without kernel lanes
 * (dispatch-proactive-cyber.mts). Pinned `opus-cyber` hops run under this worker tier (`cyberTierPinning`).
 */
export const OPUS_CYBER_56_MODEL = 'opus-cyber-56'
export const CYBER_ENV_MISSING_REASON = 'cyber-env-missing'
/** A cyber session refused because its custody file pins a model other than the caller's `--expected-model`. */
export const PROXY_MODEL_MISMATCH_REASON = 'proxy-model-mismatch'
export const CYBER_ENV_FILENAME = 'anthropic-cyber.env'
/** The typed cyber-session refusals (DONE `reason=`): the dispatcher falls forward on them, never a pass. */
export const CYBER_REFUSAL_REASONS: readonly string[] = Object.freeze([
  CYBER_ENV_MISSING_REASON,
  PROXY_MODEL_MISMATCH_REASON,
])

/**
 * The one dispatch-worker model pin every hop carries (coding worker, exit-42 escalation, R3-05 reviewer): a cyber
 * tier adds `--model <tier>`, and `--expected-model` always rides along so dispatch-worker refuses
 * `proxy-model-mismatch` when the custody file pins another model. The tier is the one that runs `expectedModel`
 * (`cyberTierPinning`).
 */
export function workerModelPinArgv(
  expectedModel: string,
  workerModel: string | null = null,
): string[] {
  if (!expectedModel) throw new TypeError('workerModelPinArgv: expectedModel is required')
  const tier = workerModel && cyberTierPinning(workerModel, expectedModel)
  return [...(tier ? ['--model', tier] : []), '--expected-model', expectedModel]
}

/** `base`: the plain Claude alias the tier proxies (its exit-42 hop source), or null for an explicit-only seat. */
type CyberTierSpec = {
  readonly base: 'opus' | 'fable' | null
  readonly modelKey: string
  readonly defaultModel: string
}
/** Cyber tier -> its plain Claude base alias, the env-file key that pins its model, and that key's default. */
const CYBER_TIERS: Readonly<Record<string, CyberTierSpec>> = Object.freeze({
  [OPUS_CYBER_MODEL]: Object.freeze({
    base: 'opus',
    modelKey: 'KOVO_CYBER_OPUS56_MODEL',
    defaultModel: 'claude-opus-5-6',
  }),
  [FABLE_CYBER_MODEL]: Object.freeze({
    base: 'fable',
    modelKey: 'KOVO_CYBER_FABLE_MODEL',
    defaultModel: 'claude-fable-5-2',
  }),
  [OPUS_CYBER_56_MODEL]: Object.freeze({
    base: null,
    modelKey: 'KOVO_CYBER_OPUS56_MODEL',
    defaultModel: 'claude-opus-5-6',
  }),
})
export const CYBER_MODELS: readonly string[] = Object.freeze(Object.keys(CYBER_TIERS))

export const isCyberModel = (model: string): boolean => Object.hasOwn(CYBER_TIERS, model)
/** The plain alias a cyber tier proxies (`opus-cyber` -> `opus`), else null. */
export const cyberBaseModel = (model: string): string | null =>
  isCyberModel(model) ? CYBER_TIERS[model].base : null
/** The cyber tier proxying plain alias `model` (`fable` -> `fable-cyber`), else null. */
export const cyberTierFor = (model: string): string | null =>
  CYBER_MODELS.find(m => CYBER_TIERS[m].base !== null && CYBER_TIERS[m].base === model) ?? null
/**
 * The cyber tier whose custody runs a session pinned to `expectedModel` when the hop named `tier`. The version-named
 * tier (`base: null`) wins, so every `claude-opus-5-6` session (coding worker and R3-05 reviewer hop alike) runs as
 * `opus-cyber-56`. A model no tier defaults to keeps `tier`, so its custody pin still decides (`proxy-model-mismatch`
 * on any other model).
 */
export const cyberTierPinning = (tier: string, expectedModel: string): string => {
  if (!isCyberModel(tier)) return tier
  const pinned = CYBER_MODELS.filter(m => CYBER_TIERS[m].defaultModel === expectedModel)
  return pinned.find(m => CYBER_TIERS[m].base === null) ?? pinned[0] ?? tier
}
/** The one exit-42 trigger (`classifySyntheticHandoff` verdict) that takes the Tier-1.5 hop. */
export const CYBER_HOP_REASON = 'genuine-safety-stop'
/**
 * The Tier-1.5 hop (the single rule every exit-42 caller shares: kovo-dispatch-escalation `nextEscalationModel`, the
 * R3-05 reviewer kernel-review-cyber-hop.mts): `model`'s cyber tier ONLY for a genuine safety stop while the cyber
 * custody file is provisioned (`cyberReady`, consulted only then), else null.
 */
export function cyberHopTier(
  model: string,
  reason: string,
  cyberReady: () => boolean,
): string | null {
  const cyber = cyberTierFor(model)
  return cyber && reason === CYBER_HOP_REASON && cyberReady() ? cyber : null
}

const AUTH_KEYS = Object.freeze(['ANTHROPIC_API_KEY', 'ANTHROPIC_AUTH_TOKEN'])
/** Inherited credentials dropped from a cyber child env before the file's own auth lands (no host-login mixing). */
export const CYBER_SHADOWING_ENV: readonly string[] = Object.freeze([
  ...AUTH_KEYS,
  'CLAUDE_CODE_OAUTH_TOKEN',
])

type Env = Readonly<Record<string, string | undefined>>

/** KOVO_CYBER_ENV_FILE, else the file under the canonical state root (never KOVO_STATE_DIR: a credential, not state). */
export const cyberEnvFile = (env: Env = process.env): string =>
  env.KOVO_CYBER_ENV_FILE?.trim() ||
  join(resolveKovoStateDir({ HOME: env.HOME }), CYBER_ENV_FILENAME)

/** The cyber env file is provisioned (non-empty). Stat only: escalation decisions never read the credentials. */
export function cyberEnvPresent(
  env: Env = process.env,
  stat: (p: string) => { size: number } = statSync,
): boolean {
  try {
    return stat(cyberEnvFile(env)).size > 0
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'EACCES') return false
    throw err
  }
}

export type CyberEnv =
  | {
      readonly ok: true
      readonly model: string
      readonly authEnv: Readonly<Record<string, string>>
    }
  | {
      readonly ok: false
      readonly reason: typeof CYBER_ENV_MISSING_REASON
      readonly detail: string
    }

/**
 * Parse the cyber env file for cyber tier `model` (`[export ]KEY=value` lines, optional quotes; never executed).
 * Needs ANTHROPIC_BASE_URL plus ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN; `detail` never holds a value.
 */
export function loadCyberEnv(
  model: string,
  env: Env = process.env,
  readFile: (p: string) => string = p => readFileSync(p, 'utf8'),
): CyberEnv {
  const tier = CYBER_TIERS[model]
  if (!tier) throw new TypeError(`loadCyberEnv: ${JSON.stringify(model)} is not a cyber tier`)
  const missing = (detail: string): CyberEnv => ({
    ok: false,
    reason: CYBER_ENV_MISSING_REASON,
    detail,
  })
  let text: string
  try {
    text = String(readFile(cyberEnvFile(env)))
  } catch (err) {
    return missing(`unreadable:${(err as NodeJS.ErrnoException)?.code ?? 'error'}`)
  }
  const wanted = ['ANTHROPIC_BASE_URL', ...AUTH_KEYS, tier.modelKey]
  const vars: Record<string, string> = {}
  for (const line of text.split('\n')) {
    const m = /^\s*(?:export\s+)?([A-Z_][A-Z0-9_]*)=(.*)$/.exec(line)
    if (m && wanted.includes(m[1])) vars[m[1]] = m[2].trim().replace(/^(['"])(.*)\1$/, '$2')
  }
  const auth = AUTH_KEYS.filter(k => vars[k])
  const absent = [
    ...(vars.ANTHROPIC_BASE_URL ? [] : ['ANTHROPIC_BASE_URL']),
    ...(auth.length ? [] : [AUTH_KEYS.join('|')]),
  ]
  if (absent.length) return missing(`${text.trim() ? 'incomplete' : 'empty'}:${absent.join(',')}`)
  const authEnv: Record<string, string> = { ANTHROPIC_BASE_URL: vars.ANTHROPIC_BASE_URL }
  for (const k of auth) authEnv[k] = vars[k]
  return { ok: true, model: vars[tier.modelKey] || tier.defaultModel, authEnv }
}
