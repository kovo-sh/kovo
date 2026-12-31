/**
 * Proof pin (P1 candidate 21): the run-wide spent-TOTP-step ledger must be one ledger per process, however many copies
 * of `factor-custody.ts` the process loads. `kovo serve` holds two: the native ESM copy (`scripts/serve.ts` ->
 * `AppRuntime.composeExecutionServices` -> `PersonaAuthManager` -> `signInFactorCode`) and the SSR bundle copy (run
 * engine -> `seamCredentialVaultPort.stepUpFactorCode` -> `dispatchFactorCode`). Two module URLs of the same file
 * reproduce that layout in one process. A code a sign-in sent must not be re-sent by a step-up in the same time step,
 * in either order.
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'

type FactorCustody = typeof import('../src/server/boundary/auth/factor-custody.ts')

const SEED = 'JBSWY3DPEHPK3PXP'
const STEP_MS = 30_000

const persona: ResolvedPersona = {
  id: 'alice',
  handle: 'alice',
  roleLabel: 'member',
  originAllowlist: ['http://127.0.0.1:9'],
  authKind: 'login',
  headerName: null,
  loginConfig: { adapter: 'json', email: 'alice@example.test', totpSeed: SEED },
  secret: 'alice-password-77c1',
  canaryMarkers: [],
}

/** One module copy of `factor-custody.ts`, as a separate bundle of the same source would load it. */
async function loadCopy(tag: string): Promise<FactorCustody> {
  const url = new URL('../src/server/boundary/auth/factor-custody.ts', import.meta.url)
  url.searchParams.set('copy', tag)
  return (await import(url.href)) as FactorCustody
}

function freezeClock(t: TestContext): void {
  const now = Math.floor(Date.now() / STEP_MS) * STEP_MS + 1_000
  t.mock.timers.enable({ apis: ['Date'], now })
}

test('a sign-in in the native copy spends the step a step-up in the SSR copy draws', async t => {
  const native = await loadCopy('native-sign-in')
  const ssr = await loadCopy('ssr-step-up')
  assert.notEqual(native, ssr, 'two distinct module copies are loaded')
  freezeClock(t)
  const runId = 'run-cross-copy-a'
  t.after(() => [native, ssr].forEach(m => m.disposeRunFactorSteps(runId)))

  const signedIn = await native.signInFactorCode(
    { kind: 'run', runId },
    persona.id,
    SEED,
    undefined,
  )
  assert.match(signedIn, /^\d{6}$/)

  const stepUp = ssr.dispatchFactorCode(
    runId,
    persona,
    { validity: 'derived', sender: native.OWNER_SENDER, mode: 'draw' },
    Date.now(),
  )
  assert.equal(
    stepUp?.kind,
    'step_spent',
    'the step-up must not re-send the code the sign-in already sent',
  )
})

test('a step-up in the SSR copy spends the step a sign-in in the native copy would re-send', async t => {
  const native = await loadCopy('native-sign-in-b')
  const ssr = await loadCopy('ssr-step-up-b')
  freezeClock(t)
  const runId = 'run-cross-copy-b'
  t.after(() => [native, ssr].forEach(m => m.disposeRunFactorSteps(runId)))

  const stepUp = ssr.dispatchFactorCode(
    runId,
    persona,
    { validity: 'derived', sender: ssr.OWNER_SENDER, mode: 'draw' },
    Date.now(),
  )
  assert.equal(stepUp?.kind, 'code')

  const signIn = native.dispatchFactorCode(
    runId,
    persona,
    { validity: 'derived', sender: native.OWNER_SENDER, mode: 'peek' },
    Date.now(),
  )
  assert.equal(signIn?.kind, 'step_spent', 'the native copy must see the step the SSR copy spent')
})

test('clean twin: within one copy the ledger already refuses a re-sent step', async t => {
  const one = await loadCopy('single')
  freezeClock(t)
  const runId = 'run-single-copy'
  t.after(() => one.disposeRunFactorSteps(runId))
  await one.signInFactorCode({ kind: 'run', runId }, persona.id, SEED, undefined)
  const again = one.dispatchFactorCode(
    runId,
    persona,
    { validity: 'derived', sender: one.OWNER_SENDER, mode: 'draw' },
    Date.now(),
  )
  assert.equal(again?.kind, 'step_spent')
})
