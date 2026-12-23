/**
 * Swarm session-kind routing contract: a Root-spawned sub-worker's system prompt follows its spawn `mode`.
 *
 * The worker loop renders `buildWorkerSystemPrompt(rt, target, sessionKindOf(role))`; an audit child gets the
 * `child_audit` head (no run-facts oracle line, `kovo-board lead` guidance, no verification identity) while a verify
 * child keeps the byte-identical `child_verify` prompt.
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
  repo: null,
  // One kernel gap so the verify prompt renders a run-facts oracle line.
  kernel: { listOracles: () => oracleNames.slice(1) },
  telemetry: { recordCounter: () => {} },
}
const child = (mode: 'audit' | 'verify'): SwarmSessionRole => ({ kind: 'child', mode, brief: '' })
const promptFor = (role: SwarmSessionRole): string =>
  buildWorkerSystemPrompt(rt, TARGET, sessionKindOf(role))
const VERIFY_IDENTITY = 'You are a verification worker'
const AUDIT_IDENTITY = 'You are a source audit worker'
const ORACLE_LINE = `Unavailable this run (kernel): ${oracleNames[0]}`

test('an audit child gets the child_audit head: full Script API + oracle line, lead guidance, no verify identity', () => {
  const audit = promptFor(child('audit'))
  assert.equal(sessionKindOf(child('audit')), 'child_audit')
  assert.equal(audit, buildWorkerSystemPrompt(rt, TARGET, 'child_audit'))
  assert.ok(audit.startsWith(AUDIT_IDENTITY))
  assert.ok(audit.includes('`kovo-board lead <targetArea> <text>`'))
  assert.ok(!audit.includes(VERIFY_IDENTITY))
  assert.ok(!audit.includes(WORKER_WORKFLOW_LINE))
  assert.ok(audit.split('\n').includes(ORACLE_LINE))
  assert.ok(!audit.includes('kovo-run calls are refused'))
})

test('a verify child keeps the child_verify prompt with its run-facts oracle line', () => {
  const verify = promptFor(child('verify'))
  assert.equal(sessionKindOf(child('verify')), 'child_verify')
  assert.equal(verify, buildWorkerSystemPrompt(rt, TARGET, 'child_verify'))
  assert.ok(verify.startsWith(VERIFY_IDENTITY))
  assert.ok(verify.includes(WORKER_WORKFLOW_LINE))
  assert.ok(verify.split('\n').includes(ORACLE_LINE))
  assert.notEqual(verify, promptFor(child('audit')))
})

test('the Root routes to the root head', () => {
  assert.equal(sessionKindOf({ kind: 'root', orchestrator: {} as never, brief: '' }), 'root')
})

test('the opening tail follows the session kind: only live sessions are pointed at kovo-run', () => {
  assert.equal(SESSION_OPENING_TAIL[sessionKindOf(child('audit'))].includes('kovo-run'), false)
  assert.match(
    SESSION_OPENING_TAIL[sessionKindOf(child('verify'))],
    /kovo-run, or prove .* kovo\.prove/,
  )
  assert.notEqual(SESSION_OPENING_TAIL.root, SESSION_OPENING_TAIL.child_verify)
  assert.match(
    SESSION_OPENING_TAIL.root,
    /idle_worker_slots > 0/,
    'spawn opening is gated on raw slot facts',
  )
  assert.match(SESSION_OPENING_TAIL.root, /read and probe solo/, 'single-area targets stay solo')
})

test('the audit scope lives once, in the child_audit head (never repeated in the Root-written brief)', () => {
  const brief = renderRootWorkerBrief('w1', {
    mode: 'audit',
    area: 'src/api',
    brief: 'read handlers',
  })
  assert.equal(brief, '[root brief for w1 — mode audit, area src/api]\nread handlers')
  const head = promptFor(child('audit'))
  assert.equal(`${head}\n${brief}`.split('Work source-first').length - 1, 1)
})
