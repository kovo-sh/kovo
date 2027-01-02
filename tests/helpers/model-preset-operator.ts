/** An operator data dir for the model preset tests: one profile switched on, one switched off, and a preset of each kind. */
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { DEFAULT_PROVIDER } from '../../src/domain/provider.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'

export const LOCKED = DEFAULT_PROVIDER.model
export const OTHER = 'vendor/other-flash'
export const KEY = 'sk-test-model-preset-key'

export const fileOf = (presets: object) => ({ schema: 'kovo.model-presets/v1', presets })
export const writePresets = (dataDir: string, file: unknown) =>
  writeFileSync(
    join(dataDir, 'model-presets.json'),
    typeof file === 'string' ? file : JSON.stringify(file),
  )
interface Seed {
  readonly name: string
  readonly model: string
  readonly enabled: boolean
}
const SEEDS: readonly Seed[] = [
  { name: 'Locked', model: LOCKED, enabled: true },
  { name: 'Other', model: OTHER, enabled: false },
]
export const PRESETS = fileOf({
  other: { description: 'switched off for everybody else', profiles: ['Other', 'locked'] },
  locked: { profiles: ['Locked'] },
})

/** An operator data dir with `SEEDS`, all at `endpoint`, and `PRESETS`. */
export async function presetOperator(scratch: string, endpoint = 'https://llm.example/v1') {
  const dataDir = mkdtempSync(join(scratch, 'data-'))
  const store = new Store(dataDir, { autoRecover: false })
  const credentials = new Map<string, string>()
  try {
    for (const [i, { name, model, enabled }] of SEEDS.entries())
      await saveModelProfile(
        {
          ...{ name, model, enabled, protocol: 'responses', key: `${KEY}-${i}` },
          endpoint: `${endpoint}${i === 0 ? '' : '/'}`,
          ...{ priority: 100 - i, contextWindow: 128_000 },
          ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
        },
        store,
        { skipConnectionCheck: true },
      )
    for (const row of store.modelProfileRows.list()) {
      const provider = store.modelProviderRows.find(row.providerId)
      assert.ok(provider)
      credentials.set(row.name, join(dataDir, 'credentials', provider.credentialId))
    }
  } finally {
    store.close()
  }
  writePresets(dataDir, PRESETS)
  const keyOf = (name: string) => credentials.get(name) ?? assert.fail(name)
  return { dataDir, keyOf }
}

export const rowsOf = (dataDir: string) => {
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'), { readOnly: true })
  try {
    return db
      .prepare(
        'select name, enabled, priority, health_state, cooldown_until from model_profiles order by priority desc',
      )
      .all()
      .map(row => ({ ...row }))
  } finally {
    db.close()
  }
}
