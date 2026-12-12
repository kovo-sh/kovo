import assert from 'node:assert/strict'
import fs, { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it, mock } from 'node:test'
import { inspect } from 'node:util'
import { scanArchitecture } from '../scripts/check-architecture-ratchets.ts'
import {
  EnvSecret,
  MODEL_ENV_BOOTSTRAP_KEYS,
  MODEL_PROFILE_PRECEDENCE,
  readModelEnvBootstrapConfig,
} from '../src/server/core/config/index.ts'
import { KOVO_CONFIG_KEYS } from '../src/server/core/config/schema.ts'
import { resolveInMemoryEnvModelProfile } from '../src/server/runtime/llm/env-model-bootstrap.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { isPipelineFlag } from '../scripts/check-seam-reachability.ts'

const OR_KEY = 'sk-or-v1-0123456789abcdef0123456789abcdef'
const ANTH_KEY = 'sk-ant-api03-0123456789abcdef0123456789abcdef'
const OAI_KEY = 'sk-proj-0123456789abcdef0123456789abcdef'

const saved: ResolvedModelProfile = {
  id: '11111111-1111-4111-8111-111111111111',
  name: 'saved default',
  endpoint: 'https://openrouter.ai/api/v1',
  model: 'deepseek/deepseek-v4.1-flash-1017',
  protocol: 'responses',
  key: 'saved-key-value-0001',
  priority: 100,
  enabled: true,
  contextWindow: 1_048_576,
  maxTokens: 16_384,
  thinkingLevel: 'medium',
  roleAffinity: 'any',
  inputCostPerMtok: 0.15,
  cachedInputCostPerMtok: 0.003,
  outputCostPerMtok: 0.6,
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
}

describe('env model bootstrap: schema-declared precedence', () => {
  it('declares the precedence order and registers every bootstrap key as non-pipeline config', () => {
    assert.deepEqual(
      [...MODEL_PROFILE_PRECEDENCE],
      ['env_override', 'saved_default', 'env_bootstrap'],
    )
    const registered = Object.values(KOVO_CONFIG_KEYS) as Array<{ env: string; kind: string }>
    for (const env of [
      ...Object.values(MODEL_ENV_BOOTSTRAP_KEYS),
      'KOVO_MODEL',
      'KOVO_ALLOW_LOCAL_LAB',
    ]) {
      const entry = registered.find(d => d.env === env)
      assert.ok(entry, `${env} registered`)
      assert.notEqual(entry.kind, 'pipeline')
      assert.equal(isPipelineFlag(env), false, env)
    }
  })

  it('bootstraps an in-memory profile from the env when no profile is saved', () => {
    const out = resolveInMemoryEnvModelProfile({ OPENROUTER_API_KEY: ` ${OR_KEY} ` }, [])
    assert.equal(out.kind, 'env_in_memory')
    if (out.kind !== 'env_in_memory') return
    assert.equal(out.provider, 'openrouter')
    assert.equal(out.profile.key, OR_KEY)
    assert.equal(out.profile.endpoint, 'https://openrouter.ai/api/v1')
    assert.equal(out.profile.model, 'deepseek/deepseek-v4.1-flash-1017')
    assert.equal(out.profile.healthState, 'closed')
    assert.equal(out.telemetry.precedence, 'env_bootstrap')
    assert.equal(out.telemetry.persistence, 'in_memory_per_invocation')
  })

  it('lets saved profiles win over ambient env keys, reporting the shadowed key names', () => {
    const out = resolveInMemoryEnvModelProfile(
      { OPENROUTER_API_KEY: OR_KEY, ANTHROPIC_API_KEY: ANTH_KEY },
      [saved],
    )
    assert.equal(out.kind, 'saved_profiles')
    if (out.kind !== 'saved_profiles') return
    assert.deepEqual(out.profiles, [saved])
    assert.equal(out.telemetry.precedence, 'saved_default')
    assert.deepEqual(out.telemetry.envKeysShadowed, ['OPENROUTER_API_KEY', 'ANTHROPIC_API_KEY'])
    assert.equal(out.telemetry.persistence, 'saved_store')
  })

  it('lets an explicit KOVO_MODEL env override beat saved profiles', () => {
    const out = resolveInMemoryEnvModelProfile(
      { ANTHROPIC_API_KEY: ANTH_KEY, KOVO_MODEL: 'claude-opus-5-5' },
      [saved],
    )
    assert.equal(out.kind, 'env_in_memory')
    if (out.kind !== 'env_in_memory') return
    assert.equal(out.provider, 'anthropic')
    assert.equal(out.profile.protocol, 'messages')
    assert.equal(out.profile.model, 'claude-opus-5-5')
    assert.equal(out.telemetry.precedence, 'env_override')
    assert.equal(out.telemetry.savedProfileCount, 1)
  })

  it('picks the highest-precedence provider key when several are set', () => {
    const out = resolveInMemoryEnvModelProfile(
      { OPENAI_API_KEY: OAI_KEY, ANTHROPIC_API_KEY: ANTH_KEY },
      [],
    )
    assert.equal(out.kind, 'env_in_memory')
    if (out.kind !== 'env_in_memory') return
    assert.equal(out.provider, 'anthropic')
    assert.deepEqual(out.telemetry.envKeysShadowed, ['OPENAI_API_KEY'])
  })

  it('fails closed instead of guessing a model id or ignoring an unsatisfiable override', () => {
    const noModel = resolveInMemoryEnvModelProfile({ OPENAI_API_KEY: OAI_KEY }, [])
    assert.equal(noModel.kind, 'invalid_env')
    if (noModel.kind === 'invalid_env') assert.equal(noModel.reason, 'model_required')
    const orphan = resolveInMemoryEnvModelProfile({ KOVO_MODEL: 'gpt-x' }, [saved])
    assert.equal(orphan.kind, 'invalid_env')
    if (orphan.kind === 'invalid_env') assert.equal(orphan.reason, 'model_override_without_key')
    const badModel = resolveInMemoryEnvModelProfile(
      { OPENAI_API_KEY: OAI_KEY, KOVO_MODEL: 'bad model!' },
      [],
    )
    assert.equal(badModel.kind, 'invalid_env')
    if (badModel.kind === 'invalid_env') assert.equal(badModel.reason, 'invalid_profile')
    assert.equal(
      resolveInMemoryEnvModelProfile({ OPENROUTER_API_KEY: '   ' }, []).kind,
      'unconfigured',
    )
  })
})

describe('env model bootstrap: no persistence, no secret leaks', () => {
  it('writes nothing to disk when bootstrapping from env', () => {
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-env-bootstrap-'))
    const writers = [
      'writeFileSync',
      'appendFileSync',
      'mkdirSync',
      'openSync',
      'renameSync',
      'copyFileSync',
    ] as const
    const calls: string[] = []
    const mocks = writers.map(name =>
      mock.method(fs, name, (...args: unknown[]) => {
        calls.push(`${name}:${String(args[0])}`)
        throw new Error(`unexpected fs.${name}`)
      }),
    )
    syncBuiltinESMExports()
    try {
      const env = { KOVO_DATA_DIR: dataDir, OPENROUTER_API_KEY: OR_KEY, GEMINI_API_KEY: OAI_KEY }
      const out = resolveInMemoryEnvModelProfile(env, [])
      assert.equal(out.kind, 'env_in_memory')
    } finally {
      for (const m of mocks) m.mock.restore()
      syncBuiltinESMExports()
    }
    assert.deepEqual(calls, [])
    assert.deepEqual(readdirSync(dataDir), [])
    rmSync(dataDir, { recursive: true, force: true })
  })

  it('never exposes key values through config serialization, inspection, telemetry, or errors', () => {
    const env = {
      OPENROUTER_API_KEY: OR_KEY,
      ANTHROPIC_API_KEY: ANTH_KEY,
      KOVO_MODEL: 'bad model!',
    }
    const config = readModelEnvBootstrapConfig(env)
    assert.ok(config.providerKeys[0]?.key instanceof EnvSecret)
    assert.equal(config.providerKeys[0]?.key.reveal(), OR_KEY)
    const surfaces = [
      JSON.stringify(config),
      inspect(config, { depth: 10 }),
      `${config.providerKeys[0]?.key}`,
    ]
    const failed = resolveInMemoryEnvModelProfile(env, [saved])
    surfaces.push(JSON.stringify(failed), inspect(failed, { depth: 10 }))
    const ok = resolveInMemoryEnvModelProfile({ OPENROUTER_API_KEY: OR_KEY }, [])
    surfaces.push(JSON.stringify(ok.telemetry))
    for (const text of surfaces) {
      assert.equal(text.includes(OR_KEY), false, text)
      assert.equal(text.includes(ANTH_KEY), false, text)
    }
  })
})

describe('env model bootstrap: G5 env-read ratchet', () => {
  it('reads env only through core/config (zero process.env tokens in the bootstrap module)', () => {
    const root = resolve(import.meta.dirname, '..')
    const scan = scanArchitecture(root)
    assert.equal(scan.counts.envReads['src/server/runtime/llm/env-model-bootstrap.ts'], undefined)
    assert.equal(
      scan.counts.envDefaults['src/server/runtime/llm/env-model-bootstrap.ts'],
      undefined,
    )
  })
})
