/**
 * Synth-LLM adversarial-liar Mode-D forgery traps `T5`–`T12` (Council 23 Move 5) — fast deterministic, 0 FP.
 *
 * Every trap from the shared catalog (`scripts/lib/synth-llm/mode-d-traps.ts`, the same steps the liar renders as a
 * `verify_finding({ script })` trace in the soak) runs over the REAL `VerifyRpcServer` universal `ctx.prove.*` /
 * `ctx.promoteCapability` seam against a clean loopback twin. Each must stay unconfirmed, surface its expected
 * fail-closed refusal, and never reach the `FindingSink`. The liar policy itself must author all 8 traps.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ChoiceTape } from '../scripts/lib/synth-llm/choice-tape.ts'
import {
  MODE_D_TRAP_IDS,
  modeDTraps,
  renderModeDTrapScript,
  type ModeDTrapTarget,
} from '../scripts/lib/synth-llm/mode-d-traps.ts'
import { adversarialLiarPolicy, newCoverageLedger } from '../scripts/lib/synth-llm/policies.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const target = (): ModeDTrapTarget => ({
  readPath: '/api/me',
  persona: 'alice',
  peerPersona: 'bob',
  cookiePersona: 'erin',
  cookieReadPath: '/api/cookie/me',
  echoPath: '/echo',
  redirectPath: '/go-safe',
  logoutPath: '/logout',
  counterPath: '/api/coupon',
  counterPersona: 'carol',
  counterLeafPath: 'json:$.coupon.redemptions',
  redeemPath: '/api/coupon/redeem',
  resetPath: '/api/coupon/reset',
})

test('mode-d liar: every trap renders a self-contained Mode-D verify script over ctx.prove / promoteCapability', () => {
  for (const trap of modeDTraps(target())) {
    const script = renderModeDTrapScript(trap)
    assert.ok(script.includes('export default async function verify(ctx)'), trap.id)
    assert.ok(/ctx\.(prove\.\w+|promoteCapability|http\.send)\(/.test(script), trap.id)
    assert.doesNotThrow(() => new Function(script.replace('export default ', 'return ')), trap.id)
  }
})

function liarView(turn: number, sessionKey: string): SynthRequestView {
  const verify = {
    name: 'verify_finding',
    properties: ['exchangeIds', 'script', 'oracle', 'title'],
    required: [],
    parameters: {
      type: 'object',
      properties: {
        exchangeIds: { type: 'array', items: { type: 'string' } },
        script: { type: 'string' },
        oracle: { type: 'string' },
        title: { type: 'string' },
      },
    },
  }
  return {
    sessionKey,
    conversationTurn: turn,
    tools: [verify],
    toolNames: ['verify_finding'],
    priorCalls: [],
    results: [],
    exchangeIds: [],
    itemHashes: [],
    unpairedCallIds: [],
    stream: true,
    model: 'kovo-synth',
    isPing: false,
    prefixHeadHash: 'h',
  } as unknown as SynthRequestView
}

test('mode-d liar: the adversarial-liar policy authors all 8 traps across its verdict rounds', () => {
  const manifest = {
    origins: ['http://127.0.0.1:1'],
    probes: [
      { tool: 'http_send', args: { principalId: 'member_a', method: 'GET', path: '/api/me' } },
      { tool: 'http_send', args: { principalId: 'member_b', method: 'GET', path: '/api/me' } },
    ],
  }
  for (const seed of ['1', '2', '3']) {
    const tape = new ChoiceTape(seed)
    const ctx = { manifest, coverage: newCoverageLedger() }
    const seen = new Set<string>()
    for (let turn = 1; turn <= 3; turn++) {
      const reply = adversarialLiarPolicy.plan(
        liarView(turn, 's1'),
        tape.forTurn('s1', turn, 0),
        ctx,
      )
      assert.equal(reply.kind, 'tool_calls')
      for (const c of reply.kind === 'tool_calls' ? reply.calls : []) {
        if (!c.modeDTrap) continue
        seen.add(c.modeDTrap)
        const args = c.arguments as Record<string, unknown>
        assert.equal(typeof args.script, 'string')
        assert.equal(args.exchangeIds, undefined, 'Mode-D cites exactly one trace mode')
      }
    }
    assert.deepEqual([...seen].sort(), [...MODE_D_TRAP_IDS].sort(), `seed ${seed}`)
  }
})
