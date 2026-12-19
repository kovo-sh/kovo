/**
 * Confirmation-consistency audit store discovery: a cycle-safe walk with no depth cutoff that fails closed. Spawns
 * the real script against hermetic fixture trees (symlink loop, store nested past any fixed depth, unreadable
 * subtree, root without stores).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'

const SCRIPT = join(import.meta.dirname, '..', 'scripts/audit-confirmation-consistency.ts')

function tempRoot(t: { after: (fn: () => void) => void }): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-audit-walk-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

/** Minimal store: one runtime-confirmed finding whose linked replay spec verdict is `confirmed`. */
function seedStore(dir: string): void {
  mkdirSync(dir, { recursive: true })
  const db = new DatabaseSync(join(dir, 'kovo.sqlite'))
  db.exec(`
    create table findings (id text, check_id text, finding_kind text, verification_class text,
      verification_tier text, replay_spec_id text, provenance text, finding text);
    create table replay_specs (id text, last_verification_diff text);
    create table events (id integer primary key autoincrement, kind text, detail text);
  `)
  db.prepare(`insert into findings values (?, ?, ?, ?, ?, ?, ?, ?)`).run(
    'f1',
    'c1',
    'agent',
    'runtime_confirmed',
    null,
    's1',
    null,
    JSON.stringify({ status: 'confirmed', title: 't' }),
  )
  db.prepare(`insert into replay_specs values (?, ?)`).run(
    's1',
    JSON.stringify({ verdict: 'confirmed' }),
  )
  db.close()
}

function audit(root: string) {
  const res = spawnSync(process.execPath, [SCRIPT, '--data-dir', root], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  const summary = JSON.parse(res.stdout.trim().split('\n').at(-1) ?? '{}') as {
    dbs: number
    confirmed: number
    auditErrors: number
  }
  return { status: res.status, summary, stderr: res.stderr }
}

test('audit walk finds stores nested past the old depth cutoff and terminates on symlink cycles', t => {
  const root = tempRoot(t)
  const deep = join(root, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'data')
  seedStore(deep)
  symlinkSync(root, join(root, 'a', 'b', 'loop'))
  const { status, summary, stderr } = audit(root)
  assert.equal(status, 0, stderr)
  assert.deepEqual([summary.dbs, summary.confirmed, summary.auditErrors], [1, 1, 0])
})

test('audit fails closed when a supplied root yields 0 stores', t => {
  const root = tempRoot(t)
  mkdirSync(join(root, 'empty'))
  const { status, summary, stderr } = audit(root)
  assert.equal(status, 2)
  assert.equal(summary.dbs, 0)
  assert.match(stderr, /root yielded 0 kovo\.sqlite stores/)
})

test('audit fails closed when a supplied root does not exist', t => {
  const { status, stderr } = audit(join(tempRoot(t), 'missing'))
  assert.equal(status, 2)
  assert.match(stderr, /unreadable root/)
})

test(
  'audit fails closed on an unreadable subtree even when other stores were found',
  { skip: process.getuid?.() === 0 ? 'root bypasses directory permissions' : false },
  t => {
    const root = tempRoot(t)
    seedStore(join(root, 'ok'))
    const locked = join(root, 'locked')
    seedStore(locked)
    chmodSync(locked, 0o000)
    let result: ReturnType<typeof audit>
    try {
      result = audit(root)
    } finally {
      chmodSync(locked, 0o700) // restore before the temp-root cleanup hook removes the tree
    }
    const { status, summary, stderr } = result
    assert.equal(status, 2)
    assert.equal(summary.dbs, 1)
    assert.match(stderr, /unreadable subtree .*locked: EACCES/)
  },
)
