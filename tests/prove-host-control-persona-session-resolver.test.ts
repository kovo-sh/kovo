/**
 * Rung-1 (<5s, `$0`) pin for `systemic-18f66e4d29` (2): a host-synthesized persona control on the round jar
 * (`sendHostControl` via `hostPreProbeLanes(...).round`) rides the round's ONE per-persona session resolver
 * (`state.personaSessionOf`), never the raw `state.session`. In a session-ending temporal-revocation round the shared
 * revoker `owner` rides the plain round jar (`r1:1`) while the round session is the subject's upstream login
 * (`upstream-login:r1:1`). Clean twins: a session-preserving round keeps `r1:1` for every persona, and an anonymous
 * control stays on its isolated ephemeral `control` jar (never keyed onto a persona session).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CausalArm } from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { ROUND_DIAL } from '../src/server/verify/coding-prove/prove-fork-universe.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchPreparedExchange,
  hostPreProbeLanes,
  prepareExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4318'

function harness(oracle: 'temporal_revocation' | undefined) {
  const sessions: { persona: string; session: string | undefined }[] = []
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: `run-host-control-session-${oracle ?? 'plain'}`,
    targetOrigin: ORIGIN,
    send: async (persona, req) => {
      sessions.push({ persona, session: req.session })
      return { status: 200, headers: { 'content-type': 'application/json' }, body: '{}' }
    },
    personas: attestedPersonas([
      { id: 'owner', tenant: 't1', role: 'admin', authenticated: true, routingHeaders: {} },
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
  })
  const input = {
    args: { revocationKind: 'account_disable' },
    ...(oracle === undefined ? {} : { oracle, mode: 'same_surface_reuse' }),
  }
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    input,
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  return { core, state, sessions }
}

const arm = (persona: string): CausalArm =>
  ({
    code: 'control_first',
    placement: 'pre_probe',
    persona,
    role: null,
    request: { url: '/api/settings', method: 'GET' },
    demandKey: `GET /api/settings ${persona}`,
  }) as unknown as CausalArm

/** `alice` reads first (the round's structural subject), so the shared `owner` is the round's revoker. */
async function subjectReadsFirst(h: ReturnType<typeof harness>): Promise<void> {
  const read = await prepareExchange(h.core, h.state, 'alice', { url: '/api/me' }, false)
  await dispatchPreparedExchange(h.core, h.state, read)
}

test('a revoker host control rides state.personaSessionOf, not the divergent round session', async () => {
  const h = harness('temporal_revocation')
  await subjectReadsFirst(h)
  const jar = `r1:1@${h.core.roundNamespace}`
  assert.equal(h.state.session, `upstream-login:${jar}`)
  assert.equal(h.state.personaSessionOf('owner'), jar)
  await hostPreProbeLanes(h.core, h.state, 'round', ROUND_DIAL).round(arm('owner'))
  assert.deepEqual(h.sessions.at(-1), { persona: 'owner', session: jar })
})

test('clean twin: a session-preserving round control keeps the one round jar', async () => {
  const h = harness(undefined)
  await subjectReadsFirst(h)
  await hostPreProbeLanes(h.core, h.state, 'round', ROUND_DIAL).round(arm('owner'))
  const jar = `r1:1@${h.core.roundNamespace}`
  assert.equal(h.state.session, jar)
  assert.deepEqual(h.sessions.at(-1), { persona: 'owner', session: jar })
})

test('clean twin: an anonymous control stays on its isolated ephemeral control jar', async () => {
  const h = harness('temporal_revocation')
  await subjectReadsFirst(h)
  await hostPreProbeLanes(h.core, h.state, 'round', ROUND_DIAL).hop(arm('anonymous'))
  const anon = h.sessions.filter(s => s.persona === 'anonymous')
  assert.ok(anon.length > 0, JSON.stringify(h.sessions))
  for (const s of anon) {
    assert.notEqual(s.session, h.state.session)
    assert.notEqual(s.session, h.state.personaSessionOf('owner'))
    assert.notEqual(s.session, h.state.personaSessionOf('alice'))
  }
})
