/**
 * The merge-train lease boundary is typed (scripts/lib/merge-train-lease-source.mts): `enqueueBranch` takes only an
 * `owner` / `derived` lease source, stores `owner` as `ticket.lease` and `derived` only as `ticket.derivedLease`, and
 * a pre-0a648f0fa ticket holding a derived lease in `lease` (`leaseSource: 'derived'`) is migrated where queue state
 * is read (real `merge-train-queue.mjs status` process + `enqueueBranch` over the same file).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  migrateLegacyDerivedLeases,
  parseLeaseOrigin,
  ticketLeaseSource,
} from '../scripts/lib/merge-train-lease-source.mts'

const QUEUE_LIB = new URL('../scripts/lib/merge-train-queue.mjs', import.meta.url)
const q = await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)
const SHA_A = 'a'.repeat(40)
const SHA_B = 'b'.repeat(40)

function tempQueue(t: { after: (fn: () => void) => void }) {
  const state = mkdtempSync(join(tmpdir(), 'kovo-lease-source-'))
  t.after(() => rmSync(state, { recursive: true, force: true }))
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^_?KOVO_/.test(k))),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  return { state, env, file: join(state, 'merge-train-queue.json') }
}

const legacyTicket = (branch: string, sha: string) => ({
  branch,
  sha,
  stream: branch.replace('agents/', ''),
  state: 'failed',
  status: 'GATE_FAILED',
  reason: 'gate red',
  logPath: null,
  updatedAt: '2026-12-01T00:00:00.000Z',
  lease: { globs: ['src/a.ts'], allowLedgers: false },
  leaseSource: 'derived',
})

describe('typed lease source at the enqueue boundary', () => {
  it('a plain array, a kind-less lease or a separate allowLedgers is refused', t => {
    const { file, env } = tempQueue(t)
    const enqueue = (extra: Record<string, unknown>) => () =>
      q.enqueueBranch({ branch: 'agents/x', sha: SHA_A, stream: 'x', ...extra }, { file, env })
    assert.throws(enqueue({ lease: ['src/a.ts'] }), /lease source/)
    assert.throws(enqueue({ lease: { globs: ['src/a.ts'], allowLedgers: true } }), /kind/)
    assert.throws(
      enqueue({
        lease: { kind: 'owner', globs: ['src/a.ts'], allowLedgers: true },
        allowLedgers: true,
      }),
      /allowLedgers rides the lease source/,
    )
    assert.throws(
      () => ticketLeaseSource({ kind: 'derived', globs: ['a'], allowLedgers: false }),
      /fromSha/,
    )
    assert.throws(() => parseLeaseOrigin({ kind: 'derived' }, 'dag[0]'), /leaseOrigin/)
    assert.deepEqual(parseLeaseOrigin(undefined, 'dag[0]'), { kind: 'owner' })
  })

  it('owner lands in lease; derived only in derivedLease (same head) and never survives a new head', t => {
    const { file, env } = tempQueue(t)
    const ticket = () =>
      q.readQueue(file).entries.find((e: { branch: string }) => e.branch === 'agents/x')
    q.enqueueBranch({ branch: 'agents/x', sha: SHA_A, stream: 'x' }, { file, env })
    const derived = { kind: 'derived', globs: ['src/a.ts'], allowLedgers: false, fromSha: SHA_A }
    q.enqueueBranch({ branch: 'agents/x', sha: SHA_A, stream: 'x', lease: derived }, { file, env })
    assert.equal(ticket().lease, null)
    assert.deepEqual(ticket().derivedLease, {
      sha: SHA_A,
      globs: ['src/a.ts'],
      allowLedgers: false,
    })
    q.enqueueBranch({ branch: 'agents/x', sha: SHA_B, stream: 'x', lease: derived }, { file, env })
    assert.equal(
      ticket().lease,
      null,
      'a derived source on a new head never becomes the owner lease',
    )
    assert.equal(ticket().derivedLease, undefined, 'a new head is re-derived from its own sha')
    const owner = { kind: 'owner', globs: ['src/b.ts'], allowLedgers: true }
    q.enqueueBranch({ branch: 'agents/x', sha: SHA_B, stream: 'x', lease: owner }, { file, env })
    assert.deepEqual(ticket().lease, { globs: ['src/b.ts'], allowLedgers: true })
  })
})

describe('legacy derived-lease migration', () => {
  it('is idempotent and keeps an unreadable legacy record unleased', () => {
    const entries: Array<Record<string, unknown> & { sha: string }> = [
      legacyTicket('agents/x', SHA_A),
      { ...legacyTicket('agents/y', SHA_B), lease: 'garbage' },
      { branch: 'agents/z', sha: SHA_B, lease: { globs: ['src/z.ts'], allowLedgers: true } },
    ]
    assert.equal(migrateLegacyDerivedLeases(entries as never), 2)
    assert.equal(entries[0]?.lease, null)
    assert.deepEqual(entries[0]?.derivedLease, {
      sha: SHA_A,
      globs: ['src/a.ts'],
      allowLedgers: false,
    })
    assert.equal('leaseSource' in (entries[0] ?? {}), false)
    assert.equal(entries[1]?.lease, null)
    assert.equal(entries[1]?.derivedLease, undefined)
    assert.deepEqual(entries[2]?.lease, { globs: ['src/z.ts'], allowLedgers: true })
    const once = JSON.stringify(entries)
    assert.equal(migrateLegacyDerivedLeases(entries as never), 0)
    assert.equal(JSON.stringify(entries), once)
  })

  it('a saved legacy queue reads migrated (real status process) and persists on the next write', t => {
    const { state, file, env } = tempQueue(t)
    mkdirSync(state, { recursive: true })
    const doc = { schema: q.QUEUE_SCHEMA, entries: [legacyTicket('agents/x', SHA_A)] }
    writeFileSync(file, `${JSON.stringify(doc)}\n`)
    const host = { host: hostname(), ssh: 'train', repo: state } // this host is the train host
    writeFileSync(join(state, 'merge-train-host.json'), `${JSON.stringify(host)}\n`)
    const run = spawnSync(process.execPath, [QUEUE_LIB.pathname, 'status'], {
      env,
      encoding: 'utf8',
    })
    assert.equal(run.status, 0, run.stderr)
    const shown = JSON.parse(run.stdout).entries[0]
    assert.equal(shown.lease, null)
    assert.deepEqual(shown.derivedLease, { sha: SHA_A, globs: ['src/a.ts'], allowLedgers: false })
    assert.equal(shown.leaseSource, undefined)
    // A hand re-enqueue of the same head never carries the legacy derived lease into `lease`.
    q.enqueueBranch({ branch: 'agents/x', sha: SHA_A, stream: 'x' }, { file, env })
    const saved = JSON.parse(readFileSync(file, 'utf8')).entries[0]
    assert.equal(saved.lease, null)
    assert.equal(saved.leaseSource, undefined)
    assert.deepEqual(saved.derivedLease, { sha: SHA_A, globs: ['src/a.ts'], allowLedgers: false })
  })
})
