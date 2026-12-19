/**
 * Principal custody exact-scrub tiers follow the shared needle builder (R4-H-2 / R4-H-17).
 *
 * A target-minted cookie value (login session `Cookie` header, login `secretHistory` cookie entries, a cookie-shaped
 * browser-session secret) is `heuristic_derived` in `vault-secret-needles.ts` and goes through the strict cookie gate,
 * so a planted protocol-event / identifier-chain value never becomes a run-wide exact needle. Operator credentials keep
 * the primary floor, and custodied single word-chain values stay scrubbed (fail closed).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { PrincipalCustodyStore } from '../src/server/boundary/custody/principal.ts'

const PLANTED_EVENT = 'content_block_delta'
const PLANTED_DOTTED = 'response.output_text.delta'
const REAL_SID = 'real_login_sid_a1b2c3d4e5f6'

function persona(overrides: Partial<ResolvedPersona> & { handle: string }): ResolvedPersona {
  return {
    id: `p_${overrides.handle}`,
    roleLabel: 'Account',
    tenantRef: null,
    privilege: 'member',
    originAllowlist: ['https://app.example.test'],
    authKind: 'login',
    headerName: null,
    loginConfig: {
      adapter: 'json',
      email: 'qa@example.test',
      loginUrl: 'https://app.example.test/api/login',
    },
    secret: 'CorrectHorseBattery1!',
    canaryMarkers: [],
    ...overrides,
  }
}

function scrubbedValues(register: (store: PrincipalCustodyStore) => void): Set<string> {
  const store = new PrincipalCustodyStore({
    runId: `run-principal-tier-${Math.random().toString(36).slice(2)}`,
  })
  try {
    register(store)
    return new Set(store.scrubDescriptors().map(d => d.value))
  } finally {
    store.dispose()
  }
}

test('principal custody: a target-minted session cookie value goes through the strict cookie gate', () => {
  const values = scrubbedValues(store =>
    store.registerPersona(
      persona({
        handle: 'login_cookie_session',
        session: {
          headerType: 'cookie',
          value: `x_anth=${PLANTED_EVENT}`,
          adapterUsed: 'json',
          generation: 1,
        },
      }),
      0,
    ),
  )
  assert.equal(
    values.has(PLANTED_EVENT),
    false,
    'planted Set-Cookie identifier chain must not become an exact needle',
  )
  assert.equal(
    values.has(`x_anth=${PLANTED_EVENT}`),
    false,
    'its single-pair header must not be custodied whole',
  )
  assert.ok(values.has('CorrectHorseBattery1!'), 'operator login password keeps the primary floor')

  const genuine = scrubbedValues(store =>
    store.registerPersona(
      persona({
        handle: 'login_cookie_genuine',
        session: {
          headerType: 'cookie',
          value: `app_session=${REAL_SID}`,
          adapterUsed: 'json',
          generation: 1,
        },
      }),
      0,
    ),
  )
  assert.ok(genuine.has(REAL_SID), 'a genuine target session cookie value is still exact-scrubbed')
})

test('principal custody: login history cookie entries and cookie-shaped browser-session secrets stay derived', () => {
  const history = scrubbedValues(store =>
    store.registerPersona(
      persona({
        handle: 'login_history_cookie',
        secretHistory: [`x_track=${PLANTED_DOTTED}`, `x_anth=${PLANTED_EVENT}`],
      }),
      0,
    ),
  )
  for (const planted of [PLANTED_DOTTED, PLANTED_EVENT]) {
    assert.equal(
      history.has(planted),
      false,
      `login history cookie value must use the derived gate: ${planted}`,
    )
  }

  const browser = scrubbedValues(store =>
    store.registerPersona(
      persona({
        handle: 'browser_cookie_secret',
        loginConfig: { adapter: 'browser_session' },
        secret: `x_anth=${PLANTED_EVENT}`,
      }),
      0,
    ),
  )
  assert.equal(
    browser.has(PLANTED_EVENT),
    false,
    'browser-session cookie-shaped secret must use the derived gate',
  )

  const cloned = scrubbedValues(store => {
    const session = {
      headerType: 'cookie' as const,
      value: `x_anth=${PLANTED_EVENT}`,
      adapterUsed: 'json' as const,
      generation: 1,
    }
    const p = persona({ handle: 'clone_cookie', session })
    store.registerPersona(p, 0)
    store.registerClonedPersona({ assignmentId: 'a1', persona: p, cloneId: 'c1' })
  })
  assert.equal(
    cloned.has(PLANTED_EVENT),
    false,
    'cloned persona registration keeps the builder tier',
  )
})

test('principal custody: operator cookies keep the primary floor and single word-chain values fail closed', () => {
  const values = scrubbedValues(store => {
    store.registerPersona(
      persona({
        handle: 'operator_cookie',
        authKind: 'cookie',
        loginConfig: null,
        secret: 'sid=letmein',
      }),
      0,
    )
    store.registerPersona(
      persona({
        handle: 'login_words',
        secret: 'letmein',
        secretHistory: ['correct-horse-battery-staple'],
        session: {
          headerType: 'bearer',
          value: 'quiet_meadow_river_lantern',
          adapterUsed: 'json',
          generation: 1,
          scrubTokens: ['amber_harbor_willow_cascade'],
        },
      }),
      1,
    )
  })
  for (const secret of [
    'letmein',
    'correct-horse-battery-staple',
    'quiet_meadow_river_lantern',
    'amber_harbor_willow_cascade',
  ]) {
    assert.ok(
      values.has(secret),
      `custodied credential must stay exact-scrubbed: ${secret.slice(0, 6)}`,
    )
  }
})

test('principal custody: persona fields widen only the builder shape gate, never its non-secret exclusions', () => {
  const values = scrubbedValues(store => {
    // pmr-a0e7fa0774ed: a browser-session persona with no session file and no bundle secrets carries the host
    // sentinel `browser_session` as its secret; it is a label, never a credential.
    store.registerPersona(
      persona({
        handle: 'browser_sentinel',
        loginConfig: { adapter: 'browser_session' },
        secret: 'browser_session',
        secretHistory: ['browser-session-state'],
        session: null,
      }),
      0,
    )
    // pmr-008434f276a9: a target-minted single Set-Cookie session value stays on the strict cookie gate.
    store.registerPersona(
      persona({
        handle: 'login_cookie_session',
        session: {
          headerType: 'cookie',
          value: `x_anth=${PLANTED_EVENT}`,
          adapterUsed: 'json',
          generation: 1,
        },
      }),
      1,
    )
    // A declared identity label echoed as a scrub token is never a needle (the builder's identity filter).
    store.registerPersona(
      persona({
        handle: 'tenant_echo',
        tenantRef: 'northwind_tenant_workspace',
        session: {
          headerType: 'bearer',
          value: 'Zq8vR2mX7pL4kT9w',
          adapterUsed: 'json',
          generation: 1,
          scrubTokens: ['northwind_tenant_workspace', 'Bearer browser_session'],
        },
      }),
      2,
    )
  })
  for (const label of ['browser_session', 'browser-session-state', 'northwind_tenant_workspace']) {
    assert.equal(
      values.has(label),
      false,
      `non-secret label must not become an exact needle: ${label}`,
    )
  }
  assert.equal(
    values.has(PLANTED_EVENT),
    false,
    'planted Set-Cookie value must not reach any persona tier',
  )
  assert.equal(
    values.has(`x_anth=${PLANTED_EVENT}`),
    false,
    'its single-pair header must not be custodied whole',
  )
  assert.ok(
    values.has('Zq8vR2mX7pL4kT9w'),
    'the minted bearer session value is still exact-scrubbed',
  )
})
