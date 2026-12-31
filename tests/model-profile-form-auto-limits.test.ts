import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  autoLimitPrefill,
  defaultModelSetup,
  hostChoiceNotes,
  hostsLeftSentence,
  pickOption,
  type ProfileFormDefaults,
  readAutoLimitFields,
  readHostChoiceFields,
  untouchedAutoLimits,
} from '../src/components/settings/model-profile-form.ts'
import {
  DEFAULT_PROVIDER,
  isOpenRouterEndpoint,
  knownProviders,
  providerProtocols,
  providerSettings,
  providerSettingsInput,
  type HostChoices,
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

test('another region brings its listed price, and leaves every other price alone', () => {
  const fireworks = knownProviders.find(({ id }) => id === 'fireworks')!
  const defaults = { ...editedProfile, ...defaultModelSetup(fireworks) }
  const us = { endpoint: defaults.endpoint, region: 'us' as const }
  assert.equal(autoLimitPrefill(defaults, 'outputCostPerMtok', defaults.model, us), '1.8')
  assert.equal(autoLimitPrefill(defaults, 'contextWindow', defaults.model, us), '1048576')
  // One name for the model in both regions, and a smaller window than elsewhere.
  const together = defaultModelSetup(knownProviders.find(({ id }) => id === 'together')!)
  assert.equal(together.contextWindow, 1_000_000)
  const atTogether = { ...editedProfile, ...together }
  const togetherUs = { endpoint: together.endpoint, region: 'us' as const }
  assert.equal(autoLimitPrefill(atTogether, 'outputCostPerMtok', together.model, togetherUs), '1.5')
  const inUs = { endpoint: editedProfile.endpoint, region: 'us' as const }
  assert.equal(autoLimitPrefill(editedProfile, 'outputCostPerMtok', 'vendor/model-a', inUs), '15')
})

test('another provider drops the window and prices of the previous one, and brings its listed prices', () => {
  const [deepInfra, together] = ['deepinfra', 'together'].map(
    id => knownProviders.find(known => known.id === id)!,
  )
  const defaults = { ...editedProfile, ...defaultModelSetup(deepInfra!) }
  const at = (endpoint: string, touched: string[] = []) =>
    Object.fromEntries(
      untouchedAutoLimits(defaults, new Set(touched), {
        model: defaults.model,
        endpoint,
        region: 'any',
      }),
    )
  const own = {
    contextWindow: String(defaults.contextWindow),
    inputCostPerMtok: '0.098',
    cachedInputCostPerMtok: '0.00294',
    outputCostPerMtok: '0.294',
  }
  assert.deepEqual(at(defaults.endpoint), own)
  assert.deepEqual(at(` ${defaults.endpoint}/ `), own, 'the same address, written another way')
  assert.deepEqual(at(together!.endpoint), {
    contextWindow: '',
    inputCostPerMtok: '0.3',
    cachedInputCostPerMtok: '0.006',
    outputCostPerMtok: '1.2',
  })
  // Blank: the server applies its conservative fallback.
  assert.deepEqual(at('https://api.example.test/v1'), {
    contextWindow: '',
    inputCostPerMtok: '',
    cachedInputCostPerMtok: '',
    outputCostPerMtok: '',
  })
  // What the operator typed is never replaced.
  assert.deepEqual(at(together!.endpoint, ['contextWindow', 'outputCostPerMtok']), {
    inputCostPerMtok: '0.3',
    cachedInputCostPerMtok: '0.006',
  })
})

test('prompt storage and region are offered for OpenRouter base URLs only', () => {
  for (const url of [DEFAULT_PROVIDER.endpoint, 'https://eu.openrouter.ai/api/v1'])
    assert.equal(isOpenRouterEndpoint(url), true, url)
  for (const url of [
    '',
    'https://',
    'http://openrouter.ai/api/v1',
    'https://openrouter.ai:8443/api/v1',
    'https://notopenrouter.ai/v1',
    'https://openrouter.ai.example.test/v1',
  ])
    assert.equal(isOpenRouterEndpoint(url), false, url)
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

test('the form sends the two choices about hosts only when it shows them', () => {
  const form = (entries: Record<string, string>) => {
    const data = new FormData()
    for (const [name, value] of Object.entries(entries)) data.set(name, value)
    return readHostChoiceFields(data)
  }
  assert.deepEqual(form({}), {})
  assert.deepEqual(form({ region: 'any' }), { retention: 'none', region: 'any' })
  const chosen = form({ region: 'eu', storesPrompts: 'on' })
  assert.deepEqual(chosen, { retention: 'allowed', region: 'eu' })
  const wire = providerSettingsInput.parse({
    ...blankAutoLimitPayload('vendor/model-b'),
    ...chosen,
  })
  assert.deepEqual([wire.retention, wire.region], ['allowed', 'eu'])
})

test('the table names a choice about hosts only where it differs from the default and counts', () => {
  const at = DEFAULT_PROVIDER.endpoint
  const changed = { retention: 'allowed', region: 'us' } as const
  assert.deepEqual(hostChoiceNotes({ endpoint: at, retention: 'none', region: 'any' }), [])
  assert.deepEqual(hostChoiceNotes({ endpoint: at, ...changed }), [
    'Hosts may store prompts',
    'United States only',
  ])
  assert.deepEqual(hostChoiceNotes({ endpoint: 'https://api.example.test/v1', ...changed }), [])
  assert.deepEqual(
    hostChoiceNotes({ endpoint: 'https://api.deepinfra.com/v1/openai', ...changed }),
    [],
  )
  assert.deepEqual(
    hostChoiceNotes({ endpoint: 'https://api.fireworks.ai/inference/v1', ...changed }),
    ['United States only'],
  )
})

test('the sheet says how many hosts are left and what they cost, and warns when none is', () => {
  const none = { kind: 'none' } as const
  const some = { kind: 'some', hosts: 12, input: [0.04, 1.2], output: [0.25, 4.8] } as const
  const one = { kind: 'some', hosts: 1, input: [0.3, 0.3], output: [1.2, 1.2] } as const
  const listed: HostChoices = {
    kind: 'listed',
    left: { none: { any: some, us: one, eu: none }, allowed: { any: some, us: one, eu: one } },
  }
  assert.deepEqual(hostsLeftSentence(listed, 'none', 'any'), {
    tone: 'plain',
    text: '12 hosts left · $0.04 to $1.20 in, $0.25 to $4.80 out per 1M tokens',
  })
  assert.equal(
    hostsLeftSentence(listed, 'none', 'us').text,
    '1 host left · $0.30 in, $1.20 out per 1M tokens',
  )
  assert.equal(hostsLeftSentence(listed, 'none', 'eu').tone, 'warn')
  assert.equal(hostsLeftSentence(listed, 'allowed', 'eu').tone, 'plain')
  assert.equal(hostsLeftSentence({ kind: 'unknown_model' }, 'none', 'any').tone, 'warn')
  const unread = hostsLeftSentence({ kind: 'unreadable', why: 'HTTP 500' }, 'none', 'any')
  assert.match(unread.text, /could not read .* \(HTTP 500\)/)
})
