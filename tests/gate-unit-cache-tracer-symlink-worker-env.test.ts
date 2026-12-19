/**
 * QA bug-hunt 6552abd0b (P2): two under-recorded unit inputs that made a stale hit possible.
 *  - A read through a symlink in the unit's own temp dir also reads where the link resolves (a tree file is a tree
 *    read), exactly like a checkout path.
 *  - A Worker created with the default env sees the parent's whole env: it is copied through the traced `process.env`
 *    (an explicit env is a function of traced reads; one without the trace dir fails the unit closed).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-link-env-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

test('own temp dir symlink into the tree: the link target is a traced tree read', () => {
  const t = twin(
    scratch,
    'own-link',
    `import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'\n` +
      `import { tmpdir } from 'node:os'\nimport { join, resolve } from 'node:path'\n` +
      `const dir = mkdtempSync(join(tmpdir(), 'own-link-'))\n` +
      `symlinkSync(resolve('target.txt'), join(dir, 'link.txt'))\n` +
      `readFileSync(join(dir, 'link.txt'), 'utf8')\nrmSync(dir, { recursive: true })\n`,
    { 'target.txt': 'one' },
  )
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  // Negative control: nothing changed, a hit.
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.root, 'target.txt'), 'two')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'read_changed:target.txt' })
})

test('own temp dir symlink out of the tree and allowed dirs: an outside_tree read', () => {
  const outside = join(scratch, 'outside.txt')
  writeFileSync(outside, 'o')
  const t = twin(
    scratch,
    'own-escape',
    `import { mkdtempSync, readFileSync, rmSync, symlinkSync } from 'node:fs'\n` +
      `import { tmpdir } from 'node:os'\nimport { join } from 'node:path'\n` +
      `const dir = mkdtempSync(join(tmpdir(), 'own-escape-'))\n` +
      `symlinkSync(${JSON.stringify(outside)}, join(dir, 'link.txt'))\n` +
      `readFileSync(join(dir, 'link.txt'), 'utf8')\nrmSync(dir, { recursive: true })\n`,
  )
  assert.deepEqual(t.run(), { would: 'uncacheable', reason: `outside_tree:${outside}` })
})

test('Worker with the default env: an env var only the Worker reads is a keyed input', () => {
  const t = twin(
    scratch,
    'worker-env',
    `import { Worker } from 'node:worker_threads'\n` +
      `await new Promise((res, rej) => new Worker(new URL('./w.mjs', import.meta.url)).on('exit', res).on('error', rej))\n`,
    { 'w.mjs': `if (process.env.WORKER_FLAG === undefined) process.exit(4)\n` },
  )
  assert.deepEqual(t.run({ WORKER_FLAG: 'one' }), { would: 'miss', reason: 'no_entry' })
  assert.equal(t.run({ WORKER_FLAG: 'one' }).would, 'hit')
  const changed = t.run({ WORKER_FLAG: 'two' })
  assert.equal(changed.would, 'miss')
  assert.match(changed.would === 'miss' ? changed.reason : '', /^read_changed:env:/)
})

test('Worker with an explicit env lacking the trace dir: it never starts the tracer, the unit fails closed', () => {
  const t = twin(
    scratch,
    'worker-explicit-env',
    `import { Worker } from 'node:worker_threads'\n` +
      `const env = { WORKER_FLAG: process.env.WORKER_FLAG }\n` +
      `await new Promise((res, rej) => new Worker(new URL('./w.mjs', import.meta.url), { env }).on('exit', res).on('error', rej))\n`,
    { 'w.mjs': `if (process.env.WORKER_FLAG === undefined) process.exit(4)\n` },
  )
  assert.deepEqual(t.run({ WORKER_FLAG: 'one' }), {
    would: 'uncacheable',
    reason: 'worker_or_child_no_handshake:start',
  })
})
