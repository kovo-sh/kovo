import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  autoLimitPrefill,
  isOpenRouterBaseUrl,
  pickOption,
  type ProfileFormDefaults,
  readAutoLimitFields,
  readHostLimitFields,
} from '../src/components/settings/model-profile-form.ts'
import {
  DEFAULT_PROVIDER,
  providerProtocols,
  providerSettings,
  providerSettingsInput,
} from '../src/domain.ts'
import { normalizeModelProfilePricingInput } from '../src/server/runtime/llm/model-settings-pricing.ts'
import { CONSERVATIVE_FALLBACK_PRICING } from '../src/server/provider-runtime-policy.ts'

function formOf(entries: Record<string, string>): Pick<FormData, 'get'> {
  return { get: name => (name in entries ? entries[name]! : null) }
}

const editedProfile: ProfileFormDefaults = {
  name: 'Custom',
  endpoint: 'https://api.example.test/v1',
  model: 'vendor/model-a',
  protocol: 'responses',
  priority: 100,
  enabled: true,
  maxTokens: 16_384,
  thinkingLevel: 'medium',
  roleAffinity: 'any',
  retention: 'none',
  region: 'any',
  contextWindow: 131_072,
  inputCostPerMtok: 3,
  cachedInputCostPerMtok: 0.3,
  outputCostPerMtok: 15,
}

test('model profile form omits blank window and prices instead of submitting 0 or a default', () => {
  const blank = formOf({
    contextWindow: '',
    inputCostPerMtok: '  ',
    cachedInputCostPerMtok: '',
    outputCostPerMtok: '',
  })
  assert.deepEqual(readAutoLimitFields(blank), {})
  assert.deepEqual(readAutoLimitFields(formOf({})), {})
})

test('model profile form keeps operator-entered window and prices, including an explicit 0', () => {
  const filled = formOf({
    contextWindow: '8192',
    inputCostPerMtok: '2.5',
    cachedInputCostPerMtok: '0',
    outputCostPerMtok: '10',
  })
  assert.deepEqual(readAutoLimitFields(filled), {
    contextWindow: 8192,
    inputCostPerMtok: 2.5,
    cachedInputCostPerMtok: 0,
    outputCostPerMtok: 10,
  })
})

test('model profile form drops the previous model window and prices once the model ID changes', () => {
  assert.equal(autoLimitPrefill(editedProfile, 'contextWindow', 'vendor/model-a'), '131072')
  assert.equal(autoLimitPrefill(editedProfile, 'outputCostPerMtok', ' vendor/model-a '), '15')
  assert.equal(autoLimitPrefill(editedProfile, 'contextWindow', 'vendor/model-b'), '')
  assert.equal(autoLimitPrefill(editedProfile, 'inputCostPerMtok', 'vendor/model-b'), '')
  const { contextWindow: _window, ...newCustom } = {
    ...editedProfile,
    model: DEFAULT_PROVIDER.model,
  }
  assert.equal(autoLimitPrefill(newCustom, 'contextWindow', DEFAULT_PROVIDER.model), '')
})

test('model profile form sends the chosen prompt storage and region, and nothing when they are not shown', () => {
  const chosen = readHostLimitFields(formOf({ retention: 'allowed', region: 'eu' }))
  assert.deepEqual(chosen, { retention: 'allowed', region: 'eu' })
  const wire = providerSettingsInput.parse({
    ...blankAutoLimitPayload('vendor/model-b'),
    ...chosen,
  })
  assert.deepEqual([wire.retention, wire.region], ['allowed', 'eu'])
  assert.deepEqual(readHostLimitFields(formOf({})), {})
  assert.deepEqual(readHostLimitFields(formOf({ retention: 'bogus', region: '' })), {})
})

test('prompt storage and region are offered for OpenRouter base URLs only', () => {
  for (const url of [DEFAULT_PROVIDER.endpoint, 'https://eu.openrouter.ai/api/v1'])
    assert.equal(isOpenRouterBaseUrl(url), true, url)
  for (const url of [
    '',
    'https://',
    'http://openrouter.ai/api/v1',
    'https://openrouter.ai:8443/api/v1',
    'https://notopenrouter.ai/v1',
    'https://openrouter.ai.example.test/v1',
  ])
    assert.equal(isOpenRouterBaseUrl(url), false, url)
})

test('model profile form select values narrow to their option tuple', () => {
  assert.equal(pickOption(providerProtocols, 'messages', DEFAULT_PROVIDER.protocol), 'messages')
  assert.equal(
    pickOption(providerProtocols, 'bogus', DEFAULT_PROVIDER.protocol),
    DEFAULT_PROVIDER.protocol,
  )
  assert.equal(
    pickOption(providerProtocols, null, DEFAULT_PROVIDER.protocol),
    DEFAULT_PROVIDER.protocol,
  )
})

function blankAutoLimitPayload(model: string) {
  return {
    name: 'Custom',
    endpoint: 'https://api.example.test/v1',
    model,
    protocol: 'responses' as const,
    key: 'sk-test-12345678',
    ...readAutoLimitFields(
      formOf({
        contextWindow: '',
        inputCostPerMtok: '',
        cachedInputCostPerMtok: '',
        outputCostPerMtok: '',
      }),
    ),
  }
}

test('blank custom-model prices survive the save/test wire validator, so conservative fallback applies', () => {
  // Production path: server-fn validator (`providerSettingsInput`) -> normalizer -> `providerSettings.parse`.
  const wire = providerSettingsInput.parse(blankAutoLimitPayload('vendor/model-b'))
  assert.equal('contextWindow' in wire && wire.contextWindow !== undefined, false)
  for (const field of [
    'inputCostPerMtok',
    'cachedInputCostPerMtok',
    'outputCostPerMtok',
  ] as const) {
    assert.equal(wire[field], undefined, `${field} must stay absent on the wire`)
  }
  const saved = providerSettings.parse(normalizeModelProfilePricingInput(wire))
  assert.equal(saved.inputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok)
  assert.equal(saved.cachedInputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.cachedInputCostPerMtok)
  assert.equal(saved.outputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok)
  assert.ok(saved.inputCostPerMtok > DEFAULT_PROVIDER.inputCostPerMtok)
  assert.ok(saved.outputCostPerMtok > DEFAULT_PROVIDER.outputCostPerMtok)
})

test('wire validator keeps explicit prices and the same key rules as providerSettings', () => {
  const wire = providerSettingsInput.parse({
    ...blankAutoLimitPayload('vendor/model-b'),
    inputCostPerMtok: 2.5,
    outputCostPerMtok: 10,
  })
  assert.equal(wire.inputCostPerMtok, 2.5)
  assert.equal(wire.outputCostPerMtok, 10)
  const keyless = { ...blankAutoLimitPayload('vendor/model-b'), key: '' }
  assert.equal(providerSettingsInput.safeParse(keyless).success, false)
  assert.equal(providerSettings.safeParse(keyless).success, false)
  assert.equal(
    providerSettingsInput.safeParse({ ...keyless, id: '00000000-0000-4000-8000-000000000001' })
      .success,
    true,
  )
})
