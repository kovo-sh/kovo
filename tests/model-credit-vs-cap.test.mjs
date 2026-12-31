import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  creditBelowCap,
  paidProvider,
  scanCreditBelowCap,
  withCreditWarning,
} from '../packages/cli/src/model-credit.mjs'
import { OPENROUTER_CREDITS_URL } from '../packages/cli/src/openrouter-auth.mjs'
import { localConnection } from '../packages/cli/src/setup-recovery.mjs'
import { initialSetupState, saveSetupState } from '../packages/cli/src/setup-state.mjs'

const lower = usd => `kovo scan --budget-usd ${usd}`

function stateWithCredit(credit) {
  const state = initialSetupState(0)
  const done = details => ({ status: 'done', at: new Date(0).toISOString(), details })
  const steps = { ...state.steps, preflight: done({}), runtime: done({}), start: done({}) }
  return { ...state, steps: { ...steps, model_key: done({ profileId: 'p1', credit }) } }
}

function withHome(fn) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-credit-cap-'))
  try {
    return fn(join(root, 'kovo'))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const fakeCtx = { env: {}, now: () => 0, installSource: () => ({ kind: 'package' }) }

test('a known balance below the scan cap names both amounts, the credits page and the exact lower-cap command', () => {
  const result = creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: 4.69 }), 25, lower)
  assert.equal(result.kind, 'below_cap')
  assert.equal(result.warning.code, 'model_credit_below_cap')
  assert.equal(
    result.warning.message,
    "Your OpenRouter balance ($4.69) is below the scan's cap ($25.00); the scan stops when credit runs out. " +
      `Add credit at ${OPENROUTER_CREDITS_URL} or lower the cap with \`kovo scan --budget-usd 4.69\`.`,
  )
})

test('the suggested cap rounds down to whole cents and never goes under the --budget-usd minimum', () => {
  assert.match(
    creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: 4.699 }), 25, lower).warning.message,
    /--budget-usd 4\.69`/,
  )
  assert.match(
    creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: 0.05 }), 25, lower).warning.message,
    /--budget-usd 0\.10`/,
  )
})

test('an unknown balance, enough credit, an open low warning or no saved key say nothing', () => {
  assert.equal(
    creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: null }), 25, lower).kind,
    'none',
  )
  assert.equal(
    creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: 25 }), 25, lower).kind,
    'none',
  )
  assert.equal(
    creditBelowCap(stateWithCredit({ kind: 'ok', balanceUsd: 80 }), 25, lower).kind,
    'none',
  )
  assert.equal(
    creditBelowCap(stateWithCredit({ kind: 'low', cause: 'balance', amountUsd: 0.2 }), 25, lower)
      .kind,
    'none',
  )
  assert.equal(creditBelowCap(initialSetupState(0), 25, lower).kind, 'none')
})

/** The warnings of one setup/status envelope emitted while `credit` is the saved key's credit. */
function envelopeWarnings(credit) {
  return withHome(home => {
    saveSetupState(home, stateWithCredit(credit))
    const calls = []
    const emit = withCreditWarning(
      (...args) => calls.push(args),
      home,
      () => 0,
    )
    emit('ok', 'Kovo is ready.')
    return calls[0][4]
  })
}

test('a setup envelope warns once against the default lab scan cap ($25)', () => {
  const warnings = envelopeWarnings({ kind: 'ok', balanceUsd: 4.69 })
  assert.equal(warnings.length, 1)
  assert.match(warnings[0].message, /\(\$4\.69\) is below the scan's cap \(\$25\.00\)/)
  assert.deepEqual(envelopeWarnings({ kind: 'ok', balanceUsd: 30 }), [])
  assert.deepEqual(envelopeWarnings({ kind: 'ok', balanceUsd: null }), [])
})

test('an open low-credit warning is not repeated as a below-cap warning', () => {
  assert.deepEqual(
    envelopeWarnings({ kind: 'low', cause: 'balance', amountUsd: 0.2 }).map(w => w.code),
    ['model_credit_low'],
  )
})

test('who is paid: the provider in use, also from the kept data of an earlier install; a wish only where no key is in use', () => {
  withHome(home => {
    const place = provider => ({ provider, region: 'any' })
    const local = localConnection(fakeCtx, home)
    const wish = { modelProvider: place('together') }
    for (const [more, paid] of [
      [{}, 'OpenRouter'],
      [wish, 'Together'],
      [{ ...wish, keptKey: { profileId: 'p1', ...place('fireworks') } }, 'Fireworks'],
      [{ ...wish, declinedKeyPlace: place('fireworks') }, 'Fireworks'],
      [{ ...stateWithCredit({ kind: 'ok', balanceUsd: 4 }), ...wish }, 'OpenRouter'],
    ]) {
      saveSetupState(home, { ...initialSetupState(0), ...more })
      assert.equal(paidProvider(fakeCtx, home, local), paid)
    }
    assert.equal(paidProvider(fakeCtx, home, { url: 'https://kovo.other.example' }), 'the AI model')
  })
})

test('a scan of the local Kovo reads the saved balance; a scan of another Kovo says nothing', () => {
  withHome(home => {
    saveSetupState(home, stateWithCredit({ kind: 'ok', balanceUsd: 4.69 }))
    const local = localConnection(fakeCtx, home)
    const result = scanCreditBelowCap(fakeCtx, home, local, 10)
    assert.equal(result.kind, 'below_cap')
    assert.match(result.warning.message, /cap \(\$10\.00\).*`kovo scan --budget-usd 4\.69`/)
    assert.equal(
      scanCreditBelowCap(fakeCtx, home, { url: 'https://kovo.other.example' }, 10).kind,
      'none',
    )
    assert.equal(scanCreditBelowCap(fakeCtx, home, local, 4).kind, 'none')
  })
})
