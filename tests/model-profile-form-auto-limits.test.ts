import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  autoLimitPrefill,
  pickOption,
  type ProfileFormDefaults,
  readAutoLimitFields,
} from '../src/components/settings/model-profile-form.ts'
import { DEFAULT_PROVIDER, providerProtocols } from '../src/domain.ts'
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

test('blank custom-model prices reach the server pricing normalizer as absent, so conservative fallback applies', () => {
  const payload = {
    name: 'Custom',
    endpoint: 'https://api.example.test/v1',
    model: 'vendor/model-b',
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
  assert.equal('contextWindow' in payload, false)
  const normalized = normalizeModelProfilePricingInput(payload)
  assert.equal(normalized.inputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.inputCostPerMtok)
  assert.equal(normalized.outputCostPerMtok, CONSERVATIVE_FALLBACK_PRICING.outputCostPerMtok)
})
