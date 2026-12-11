/**
 * Universal empirical-falsification guidance (rung 1, hermetic, `$0`, well under 5s): a verification worker treats a
 * suspect authorization / ownership check as a hypothesis to falsify with a live control-vs-variant differential —
 * including persona boundaries inside one tenant — never as something to dismiss from reading code alone. The
 * guidance lives once in the static `child_verify` head (KV-prefix stable), carries no framework / app vocabulary and
 * stays compact.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import {
  buildWorkerSystemPrompt,
  WORKER_WORKFLOW_LINE,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'

const FALSIFY_SENTENCES =
  'A suspect authorization or ownership check is a hypothesis to falsify on the wire, never to dismiss from ' +
  "reading code alone: send a cheap control-vs-variant differential (same request, another persona's object " +
  'identifier) before ruling it out. Test object boundaries between personas inside the same tenant, not only ' +
  'across tenants.'

const rt: WorkerPromptRuntime = {
  allowedOrigins: ['http://127.0.0.1:9'],
  personas: [],
  repo: null,
  kernel: { listOracles: () => ['cross_tenant_read'] },
  telemetry: { recordCounter: () => {} },
}
const prompt = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind)
const staticHead = (text: string): string => text.slice(0, text.indexOf('\nRun facts:\n'))

test('falsify-on-wire guidance rides the static child_verify head only', () => {
  assert.ok(WORKER_WORKFLOW_LINE.includes(FALSIFY_SENTENCES))
  assert.match(WORKER_WORKFLOW_LINE, /before reading transitive helpers/)
  assert.ok(staticHead(prompt('child_verify')).includes(FALSIFY_SENTENCES))
  for (const kind of ['root', 'child_audit'] as const) {
    assert.equal(prompt(kind).includes(FALSIFY_SENTENCES), false, kind)
    assert.doesNotMatch(prompt(kind), /hypothesis to falsify on the wire/, kind)
  }
})

test('falsify-on-wire guidance is universal and compact', () => {
  const banned = [
    'role',
    'title',
    'project',
    'tag',
    'admin',
    'owner',
    'member',
    'express',
    'django',
    'rails',
    'laravel',
    'spring',
    'graphql',
    'trpc',
  ]
  const words = new Set(FALSIFY_SENTENCES.toLowerCase().split(/[^a-z]+/))
  for (const term of banned) assert.equal(words.has(term), false, term)
  assert.ok(
    Buffer.byteLength(FALSIFY_SENTENCES) <= 600,
    `${Buffer.byteLength(FALSIFY_SENTENCES)} B`,
  )
  assert.ok(
    Buffer.byteLength(WORKER_WORKFLOW_LINE) <= 600,
    `${Buffer.byteLength(WORKER_WORKFLOW_LINE)} B`,
  )
})
