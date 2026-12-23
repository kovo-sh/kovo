import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildTier2AttorneyConfig } from '../src/server/core/config/schema.ts'
import { attorneyPoolOf } from '../src/server/orchestration/pinned-repo-reviewer.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'

const profile = (id: string, model: string, endpoint: string): ResolvedModelProfile =>
  ({
    id,
    model,
    endpoint,
    protocol: 'responses',
    roleAffinity: 'any',
    priority: 0,
    enabled: true,
  }) as never

const flash = profile('flash', 'deepseek/deepseek-v4.1-flash-1017', 'https://openrouter.ai/api/v1')
const sonnet = profile('sonnet-pin', 'anthropic/claude-sonnet-5-5', 'https://openrouter.ai/api/v1')
const direct = profile('direct', 'some-model', 'https://api.anthropic.com/v1')
const FORBIDDEN = /TIER2_ATTORNEY_ANTHROPIC_FORBIDDEN.*KOVO_TIER2_ATTORNEY_PROFILE/

test('default run_pool and an explicit DeepSeek Flash profile pass cleanly', () => {
  assert.deepEqual(buildTier2AttorneyConfig({}), { kind: 'run_pool' })
  assert.deepEqual(buildTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: 'flash' }), {
    kind: 'profile',
    profileId: 'flash',
  })
  assert.deepEqual(attorneyPoolOf({ kind: 'profile', profileId: 'flash' }, [flash, sonnet]), [
    flash,
  ])
})

test('an Anthropic / Claude attorney profile fails closed', () => {
  for (const id of ['claude-sonnet', 'Opus-5', 'my-haiku'])
    assert.throws(() => buildTier2AttorneyConfig({ KOVO_TIER2_ATTORNEY_PROFILE: id }), FORBIDDEN)
  assert.throws(
    () => attorneyPoolOf({ kind: 'profile', profileId: 'sonnet-pin' }, [flash, sonnet]),
    FORBIDDEN,
  )
  assert.throws(() => attorneyPoolOf({ kind: 'profile', profileId: 'direct' }, [direct]), FORBIDDEN)
})
