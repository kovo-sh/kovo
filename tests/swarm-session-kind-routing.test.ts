/**
 * Swarm session-kind routing contract: the worker loop renders `buildWorkerSystemPrompt(rt, target, sessionKindOf(role))`;
 * a Root-spawned sub-worker gets the head of its duty, the Root the one of the topology its run booted with.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { renderRootWorkerBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import type { SwarmSessionRole } from '../src/server/engine/coding-swarm/root-session.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  sessionKindOf,
  WORKER_WORKFLOW_LINE,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { ORACLE_SPEC_REGISTRY } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'

const TARGET = 'http://127.0.0.1:9/'
const oracleNames = ORACLE_SPEC_REGISTRY.map(s => s.canonicalName)
const rt: WorkerPromptRuntime = {
  allowedOrigins: ['http://127.0.0.1:9'],
  personas: [{ id: 'first', authenticated: true, tenant: 'tenant-a', role: 'member' }],
  // One kernel gap so the verify prompt renders a run-facts oracle line.
  kernel: { listOracles: () => oracleNames.slice(1) },
  telemetry: { recordCounter: () => {} },
}
const child: SwarmSessionRole = { kind: 'subworker', duty: 'prover', brief: '' }
const promptFor = (role: SwarmSessionRole): string =>
  buildWorkerSystemPrompt(rt, TARGET, sessionKindOf(role))
const VERIFY_IDENTITY = 'You are a prover in a defensive QA swarm.'
const ORACLE_LINE = `Unavailable this run (kernel): ${oracleNames[0]}`

test('a child gets the child_prover prompt with its run-facts oracle line', () => {
  const verify = promptFor(child)
  assert.equal(sessionKindOf(child), 'child_prover')
  assert.equal(verify, buildWorkerSystemPrompt(rt, TARGET, 'child_prover'))
  assert.ok(verify.startsWith(VERIFY_IDENTITY))
  assert.ok(verify.includes(WORKER_WORKFLOW_LINE))
  assert.ok(verify.split('\n').includes(ORACLE_LINE))
})

test('an auditor gets the child_auditor prompt, which says nothing of proving', () => {
  const auditor: SwarmSessionRole = { kind: 'subworker', duty: 'auditor', brief: '' }
  assert.equal(sessionKindOf(auditor), 'child_auditor')
  const audit = promptFor(auditor)
  assert.ok(audit.startsWith('You are a Source Auditor in a defensive QA swarm.'))
  assert.doesNotMatch(audit, /kovo\.probe|kovo-run --/)
  assert.match(SESSION_OPENING_TAIL.child_auditor, /read your area depth first and post each lead/)
})

test('the Root routes to the root head, and to the root_solo head when the run booted without sub-workers', () => {
  const rootOf = (maxChildren: number): SwarmSessionRole => ({
    ...{ kind: 'root', brief: '' },
    orchestrator: { topology: { maxChildren } } as never,
  })
  assert.equal(sessionKindOf(rootOf(4)), 'root')
  assert.equal(sessionKindOf(rootOf(1)), 'root')
  assert.equal(sessionKindOf(rootOf(0)), 'root_solo')
})

test('the opening tail follows the session kind', () => {
  assert.equal(
    SESSION_OPENING_TAIL[sessionKindOf(child)],
    'Act on your brief now: settle its lead live.',
  )
  assert.notEqual(SESSION_OPENING_TAIL.root, SESSION_OPENING_TAIL.child_prover)
  assert.match(
    SESSION_OPENING_TAIL.root,
    /^If the target has multiple disjoint areas, fan out/,
    'spawn opening is gated on the areas there are',
  )
  assert.doesNotMatch(SESSION_OPENING_TAIL.root, /solo|single-area/, 'no stay-solo cue')
})

test('the Root-written brief names only the worker and its area', () => {
  const brief = renderRootWorkerBrief('w1', { area: 'src/api', brief: 'read handlers' })
  assert.equal(brief, '[root brief for w1 — area src/api]\nread handlers')
})
