/** Approved write rules are edited one at a time against the stored list, so an outdated client cannot undo a revoke. */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { ApprovedEndpointPattern, SandboxWriteRuleChange } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'

const origin = 'https://staging.example.test'
const rule = (pathPattern: string) => ({ origin, method: 'POST', pathPattern })

function setup(t: TestContext, sandboxWriteAllowlist: ApprovedEndpointPattern[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-write-rules-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Write rules',
    seeds: [origin],
    environment: 'public',
    sandboxWriteAllowlist,
  })
  return {
    apply: (change: SandboxWriteRuleChange) =>
      store.updateProjectSandboxWriteAllowlist({ requestId: randomUUID(), projectId, change }),
    stored: () => store.project(projectId).sandboxWriteAllowlist,
    paths: () => store.project(projectId).sandboxWriteAllowlist.map(entry => entry.pathPattern),
  }
}

test('add and remove touch only their own rule', t => {
  const { apply, paths } = setup(t, [rule('/r1'), rule('/r2')])
  apply({ kind: 'remove', target: rule('/r2') })
  apply({ kind: 'add', rule: { ...rule('/r3'), method: 'post' } })
  assert.deepEqual(paths(), ['/r1', '/r3'])
  assert.throws(() => apply({ kind: 'add', rule: rule('/r3') }), /already approved\. Reload/)
  assert.throws(() => apply({ kind: 'add', rule: rule('no-slash') }), /must start with/)
  assert.deepEqual(paths(), ['/r1', '/r3'])
})

test('change targets the rule itself, keeps its metadata, and fails once the rule is gone', t => {
  const { apply, paths, stored } = setup(t, [
    rule('/r1'),
    { ...rule('/r2'), source: 'operator_explicit', scopeRevision: 4, createdAt: 7 },
  ])
  apply({ kind: 'remove', target: rule('/r1') })
  apply({ kind: 'change', target: rule('/r2'), rule: rule('/r2-new') })
  assert.deepEqual(stored(), [
    { ...rule('/r2-new'), source: 'operator_explicit', scopeRevision: 4, createdAt: 7 },
  ])
  for (const stale of [
    { kind: 'change', target: rule('/r1'), rule: rule('/r1-new') },
    { kind: 'remove', target: rule('/r1') },
  ] as const)
    assert.throws(() => apply(stale), /Reload the page/)
  apply({ kind: 'add', rule: rule('/r3') })
  assert.throws(
    () => apply({ kind: 'change', target: rule('/r3'), rule: rule('/r2-new') }),
    /already approved/,
  )
  assert.deepEqual(paths(), ['/r2-new', '/r3'])
})

test('revoking a rule that was stored twice removes every copy', t => {
  const { apply, paths } = setup(t, [rule('/r1'), rule('/r2'), rule('/r1')])
  apply({ kind: 'remove', target: rule('/r1') })
  assert.deepEqual(paths(), ['/r2'])
})

test('the 100-rule limit still holds, and a full list can still be reduced', t => {
  const { apply, paths } = setup(
    t,
    Array.from({ length: 100 }, (_, i) => rule(`/r${i}`)),
  )
  assert.throws(() => apply({ kind: 'add', rule: rule('/extra') }), /at most 100/)
  apply({ kind: 'remove', target: rule('/r0') })
  apply({ kind: 'add', rule: rule('/extra') })
  assert.equal(paths().length, 100)
})
