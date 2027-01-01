// The re-check of a key without credit asks the server, which takes a while. What another command saved meanwhile has to stay, and
// a warning about a model that Kovo no longer uses has to end. Hermetic: the setup harness with a temp home.
import assert from 'node:assert/strict'
import test from 'node:test'
import { recheckModelCredit } from '../packages/cli/src/model-credit.mjs'
import { loadSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'
import { harness } from './helpers/cli-setup-harness.ts'

const LOW = { kind: 'low', cause: 'balance', amountUsd: 0 }
const noCredit = async () => {
  throw new Error('402 insufficient credits')
}

/** Setup has saved a key without credit. */
async function withLowKey(t) {
  const h = harness(t)
  h.model.credit = LOW
  await h.cli(['setup', '--json'])
  const state = () => loadSetupState(h.home, 0)
  const id = state().steps.model_key.details.profileId
  const ctx = { env: {}, homedir: h.home, platform: 'linux', now: () => 0 }
  const recheck = ports =>
    recheckModelCredit(ctx, h.home, state(), {
      testModel: async () => ({ ok: true }),
      listSavedModels: async () => [],
      ...ports,
    })
  const changeKey = details => {
    const now = state()
    const key = now.steps.model_key
    saveSetupState(h.home, {
      ...now,
      steps: { ...now.steps, model_key: { ...key, details: { ...key.details, ...details } } },
    })
  }
  return { h, id, state, recheck, changeKey }
}

test('a check that passes clears the warning and keeps what was saved meanwhile', async t => {
  const { h, state, recheck } = await withLowKey(t)
  const testModel = async () => saveSetupState(h.home, { ...state(), restartPending: true })
  const { check, state: after } = await recheck({ testModel })
  assert.equal(check.kind, 'cleared')
  assert.equal(after.restartPending, true)
  assert.equal(state().restartPending, true)
  assert.equal(state().steps.model_key.details.credit.kind, 'ok')
})

test('a check of the key before says nothing of a key that was saved meanwhile', async t => {
  const { state, recheck, changeKey } = await withLowKey(t)
  const { check } = await recheck({ testModel: async () => changeKey({ profileId: 'another' }) })
  assert.equal(check.kind, 'none')
  assert.equal(state().steps.model_key.details.profileId, 'another')
  assert.equal(state().steps.model_key.details.credit.kind, 'low')
})

test('the warning ends once another model is in use instead', async t => {
  const { id, state, recheck } = await withLowKey(t)
  const listSavedModels = async () => [
    { id, enabled: false },
    { id: 'another', enabled: true },
  ]
  assert.equal((await recheck({ testModel: noCredit, listSavedModels })).check.kind, 'cleared')
  assert.equal(state().steps.model_key.details.credit.kind, 'ok')
})

test('the warning stays while the model is in use, and when no model is', async t => {
  const { id, state, recheck } = await withLowKey(t)
  for (const models of [
    [
      { id, enabled: true },
      { id: 'another', enabled: true },
    ],
    [{ id, enabled: false }],
    [],
  ]) {
    const { check } = await recheck({ testModel: noCredit, listSavedModels: async () => models })
    assert.equal(check.kind, 'still_low')
    assert.equal(state().steps.model_key.details.credit.kind, 'low')
  }
})
