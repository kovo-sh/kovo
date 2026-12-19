/**
 * QA c0fd0d7fd follow-ups for the deferred-repair red-main recheck (kovo-dispatch-red-main-recheck.mts):
 *
 * - P2 host-deps: main alone hitting a host-dependency gap is a host fault, never a green main. The recheck ledgers
 *   it once (HOST_DEPS_MISSING, as the auto-repair path does), never starts the branch check, and the DAG wait
 *   settles the node on HOST_DEPS_REASON (never MERGE_FAILED, never a re-merge).
 * - P2 off-loop: the DAG wait's main-alone probe (`probeMainAloneOffLoop`) runs in an async child, so the
 *   dispatcher's event loop keeps ticking while it runs; the child sits in the DAG abort set for its whole life.
 * Hermetic: temp dirs, a PATH `git` shim (no repo is read), zero network / LLM (<5s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import type { ChildProcess } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { probeMainAloneOffLoop } from '../scripts/lib/kovo-dispatch-main-alone-probe.mts'
import { HOST_DEPS_MISSING } from '../scripts/lib/kovo-dispatch-red-main.mts'
import { recheckDeferredBranch } from '../scripts/lib/kovo-dispatch-red-main-recheck.mts'
import { readDispatchRejections } from '../scripts/lib/merge-queue-silent-failures.mts'
import { HOST_DEPS_REASON } from '../scripts/lib/pre-enqueue-host-deps.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const dagHref = pathToFileURL(join(REPO_ROOT, 'scripts/lib/kovo-dispatch-dag.mjs')).href
const dag = (await import(dagHref)) as Record<string, any>

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-recheck-c0fd0d7fd-'))
  roots.push(d)
  return d
}
const row = {
  stream: 's',
  branch: 'agents/s',
  exit: 1,
  detail: 'repair-deferred-red-main',
  merge: { exit: 1, preEnqueueReason: 'tsc', preEnqueueFailedFiles: [] },
}
const GAP = 'PRE_ENQUEUE_HOST_DEPS_MISSING dir=worker missing=1/1 (just-bash)'

describe('P2: a main-alone host-dependency gap is a ledgered host fault, never a green main', () => {
  it('recheckDeferredBranch ledgers HOST_DEPS_MISSING once and never starts the branch check', async () => {
    const stateDir = tmp()
    let started = 0
    const said: string[] = []
    const v = await recheckDeferredBranch(row, {
      repoRoot: stateDir,
      env: { KOVO_GATE_STATE_DIR: stateDir, KOVO_TMPDIR: join(stateDir, 'kt') },
      say: l => said.push(l),
      job: null,
      postJobPool: null,
      noPreEnqueueCheck: false,
      probeMain: async () => ({ kind: 'fault', main: 'f'.repeat(40), why: GAP, transient: false }),
      abort: { children: new Set() },
      start: async () => (started++, { pre: { ok: true } }) as never,
    })
    assert.deepEqual(v, { kind: 'host-deps', detail: GAP })
    assert.equal(started, 0, 'a host gap never reads as a green main')
    const rows = readDispatchRejections(stateDir, Date.now()).list.filter(
      r => r.record.reason === HOST_DEPS_MISSING,
    )
    assert.equal(rows.length, 1, said.join('\n'))
    assert.match(String(rows[0]?.record.message), /PRE_ENQUEUE_HOST_DEPS_MISSING dir=worker/)
  })

  it('the DAG wait settles a host-deps recheck on HOST_DEPS_REASON: no re-merge, never MERGE_FAILED', async () => {
    let t = 0
    const remerged: string[] = []
    const out = await dag.waitRedMainThenRemerge(row, {
      lockFile: '/nonexistent/main-red.lock',
      waitSec: 60,
      exists: () => false,
      now: () => t,
      sleep: async (ms: number) => void (t += ms),
      pollMs: 15_000,
      recheck: async () => ({ kind: 'host-deps', detail: GAP }),
      remerge: async (b: string) => (remerged.push(b), { exit: 0, line: 'landed' }),
      say: () => {},
    })
    assert.deepEqual(remerged, [])
    assert.equal(out.exit, 1)
    assert.equal(out.detail, HOST_DEPS_REASON)
  })
})

describe('P2: the DAG wait probes main alone off the event loop', () => {
  it('real child: the loop keeps ticking while it runs; it is in the abort set, then unregistered', async () => {
    const dir = tmp()
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    // A slow `git` that never resolves main: the child's probe blocks ~0.6s in spawnSync, then reports a fault.
    writeFileSync(join(bin, 'git'), '#!/bin/sh\nsleep 0.6\nexit 1\n')
    chmodSync(join(bin, 'git'), 0o755)
    const { NODE_TEST_CONTEXT: _ctx, ...base } = process.env
    const env = {
      ...base,
      PATH: `${bin}:${process.env.PATH}`,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_TMPDIR: join(dir, 'kt'),
    }
    const seen: ChildProcess[] = []
    const children = new Set<ChildProcess>()
    const add = children.add.bind(children)
    children.add = (c: ChildProcess) => (seen.push(c), add(c))
    let ticks = 0
    const timer = setInterval(() => (ticks += 1), 20)
    const said: string[] = []
    try {
      const v = await probeMainAloneOffLoop({
        repoRoot: dir,
        env,
        warmBuildInfo: undefined,
        say: l => said.push(l),
        abort: { children },
      })
      assert.equal(v.kind, 'fault', JSON.stringify(v))
      assert.match(v.kind === 'fault' ? v.why : '', /main unresolved/)
    } finally {
      clearInterval(timer)
    }
    assert.ok(ticks >= 10, `the event loop kept running during the probe (ticks=${ticks})`)
    assert.equal(seen.length, 1, 'the probe child joined the DAG abort set')
    assert.equal(children.size, 0, 'and left it once it closed')
  })
})
