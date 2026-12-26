/** Each violating shape of `scripts/static-invariants/no-absence-collapse.mts` is caught on its own, by its own rule. */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { createRepoContext } from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/no-absence-collapse.mts'

function violationsOf(rel: string, text: string): readonly string[] {
  const root = mkdtempSync(join(tmpdir(), 'kovo-absence-'))
  try {
    mkdirSync(join(root, dirname(rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
    return invariant.check(createRepoContext(root))
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}

const RULE_OF_FILE: readonly (readonly [prefix: string, rule: string])[] = [
  ['absent-', 'absent-from-unobserved'],
  ['headers-', 'headers-coalesced'],
  ['plane-', 'unguarded-request-plane'],
  ['decode-', 'decode-error-as-wire-failure'],
  ['arity-', 'arity-one-to-null'],
  ['stamp-', 'host-order-stamp-dropped'],
  ['evidence-pins', 'shape-mismatch-to-empty'],
  ['malformed-', 'malformed-path-to-empty'],
  ['prove-outcome-classifier', 'premise-absent-unattached'],
  ['nullable-', 'nullable-decode-to-empty'],
  ['leaf-', 'request-leaf-to-empty'],
  ['status-', 'unrecorded-status-accepted'],
  ['dangling-', 'dangling-claim-dropped'],
  ['faulted-', 'faulted-leads-to-empty'],
  ['orphan-', 'orphan-row-dropped'],
  ['document-', 'engine-document-to-empty'],
  ['container-', 'unreadable-container-dropped'],
  ['stream-', 'stream-end-unjudged'],
  ['engine-', 'engine-from-unanswered'],
  ['mount-', 'missing-mount-as-unset'],
  ['origin-', 'unresolved-origin-to-primary'],
  ['security-', 'declared-security-to-empty'],
  ['server-', 'server-mount-to-null'],
]

for (const [rel, text] of Object.entries(invariant.fixtures.violating))
  test(`caught: ${rel}`, () => {
    const file = rel.split('/').at(-1)!
    const rule = RULE_OF_FILE.find(([prefix]) => file.startsWith(prefix))![1]
    const found = violationsOf(rel, text)
    assert.equal(found.length, 1, JSON.stringify(found))
    assert.ok(found[0]!.includes(`[${rule}]`), found[0])
  })

for (const [rel, text] of Object.entries(invariant.fixtures.clean))
  test(`clean: ${rel}`, () => assert.deepEqual(violationsOf(rel, text), []))
