import assert from 'node:assert/strict'
import { join } from 'node:path'
import { test } from 'node:test'
import { selectEvalProfiles } from '../scripts/eval-tier2-stratified-live.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const openRouter = { name: 'OpenRouter', model: 'deepseek/deepseek-v4.1-flash-1017', priority: 400 }
const openCode = { name: 'OpenCode Go', model: 'deepseek-v4.1-flash', priority: 425 }
const relace = { name: 'Relace 1214', model: 'deepseek-ai/DeepSeek-V4.1-Flash-1214', priority: 415 }
const azure = { name: 'Azure', model: 'deepseek-v4.1-flash-1017', priority: 450 }
const profiles = [
  openRouter,
  relace,
  { name: 'Pro', model: 'deepseek-v4-pro', priority: 500 },
  openCode,
  { name: 'Muse Ember', model: 'meta/muse-ember-1.1', priority: 550 },
  azure,
] as const

test('default routing requires the exact locked model ID', () => {
  const upperCase = { ...openRouter, model: openRouter.model.toUpperCase() }
  assert.deepEqual(selectEvalProfiles([...profiles, upperCase]), [openRouter])
  assert.deepEqual(selectEvalProfiles(profiles, { excludeProfiles: ['OPENROUTER'] }), [])
})

test('the opt-in Flash family sorts by descending priority and excludes Azure by name', () => {
  assert.deepEqual(selectEvalProfiles(profiles, { allowFlashFamily: true }), [
    azure,
    openCode,
    relace,
    openRouter,
  ])
  assert.deepEqual(
    selectEvalProfiles(profiles, { allowFlashFamily: true, excludeProfiles: ['azure'] }),
    [openCode, relace, openRouter],
  )
})

test('the family rejects lookalike namespaces, versions and suffixes', () => {
  const lookalikes = [
    'vendor/deepseek-v4.1-flash-1017',
    'prefix-deepseek-v4.1-flash',
    'deepseek-v4x1-flash-1017',
    'deepseek-v4.1-flash-1018',
    'deepseek-v4.1-flash-1214-preview',
  ].map(model => ({ ...openRouter, model }))
  assert.deepEqual(selectEvalProfiles(lookalikes, { allowFlashFamily: true }), [])
})

test('comma-separated and repeated exclusions match names or model IDs case-insensitively', () => {
  for (const excludeProfiles of [
    [' AZURE, OpenCode, DEEPSEEK-AI/ '],
    ['AZURE', 'OpenCode', 'DEEPSEEK-AI/'],
  ]) {
    assert.deepEqual(selectEvalProfiles(profiles, { allowFlashFamily: true, excludeProfiles }), [
      openRouter,
    ])
  }
})

test('the real CLI accepts the family and repeated, comma-separated exclusions in dry-run mode', async t => {
  const result = await spawnAsync(
    t,
    process.execPath,
    [
      'scripts/eval-tier2-stratified-live.mts',
      '--dry-run',
      '--allow-flash-family',
      '--exclude-profile',
      'azure',
      '--exclude-profile',
      'opencode,relace',
    ],
    { cwd: join(import.meta.dirname, '..'), signal: t.signal },
  )
  assert.equal(result.status, 0, result.stderr)
  assert.match(result.stdout, /dry run OK/)
})
