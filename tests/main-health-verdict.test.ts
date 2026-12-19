/**
 * The one main-health primitive (scripts/lib/main-health-verdict.mts): single-flight per main sha (concurrent callers
 * share one probe), a closed `green | red { failedTests } | fault { transient }` union, only tree verdicts cached, a
 * throwing probe a transient fault, an unresolved main a fault with no probe at all. The shared production instance
 * resolves main by an async `git` in a real temp dir (no repo: unresolved, fails closed). The lock verdict carries
 * the lock's FULL failing-test list. Hermetic: temp dirs, zero network / LLM (<2s).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  type MainAloneVerdict,
  mainHealthFromLock,
  mainProbeBySha,
  sharedMainHealth,
} from '../scripts/lib/main-health-verdict.mts'

const SHA = 'a'.repeat(40)
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

describe('main-health verdict primitive', () => {
  it('concurrent callers for the same main sha share one probe (single-flight), then the tree verdict is cached', async () => {
    let probes = 0
    let release = () => {}
    const gate = new Promise<void>(r => (release = r))
    const health = mainProbeBySha(
      () => SHA,
      async (): Promise<MainAloneVerdict> => (
        probes++,
        await gate,
        { kind: 'red', main: SHA, why: 'tsc: TS2322' }
      ),
    )
    const pending = [health(), health(), health()]
    await new Promise(r => setImmediate(r))
    release()
    const vs = await Promise.all(pending)
    assert.equal(probes, 1, 'one whole-tree probe per sha however many callers wait')
    for (const v of vs)
      assert.deepEqual(v, { kind: 'red', main: SHA, why: 'tsc: TS2322', failedTests: [] })
    await health()
    assert.equal(probes, 1, 'a red tree verdict is cached per sha')
  })

  it('faults are never cached: transient and host-deps both re-probe; a throwing probe is a transient fault', async () => {
    const script: Array<MainAloneVerdict | Error> = [
      { kind: 'fault', main: SHA, why: 'no scratch worktree' },
      { kind: 'host-deps', main: SHA, detail: 'PRE_ENQUEUE_HOST_DEPS_MISSING dir=worker' },
      new Error('child crashed'),
      { kind: 'green', main: SHA },
    ]
    let probes = 0
    const health = mainProbeBySha(
      () => SHA,
      async () => {
        const next = script[probes++]!
        if (next instanceof Error) throw next
        return next
      },
    )
    assert.deepEqual(await health(), {
      kind: 'fault',
      main: SHA,
      why: 'no scratch worktree',
      transient: true,
    })
    const hostDeps = await health()
    assert.ok(hostDeps.kind === 'fault' && !hostDeps.transient, JSON.stringify(hostDeps))
    const thrown = await health()
    assert.ok(thrown.kind === 'fault' && thrown.transient && /child crashed/.test(thrown.why))
    assert.equal((await health()).kind, 'green')
    assert.equal((await health()).kind, 'green')
    assert.equal(probes, 4, 'only the green verdict was cached')
  })

  it('a new main sha re-probes; an unresolved main is a transient fault without any probe', async () => {
    let sha = SHA
    let probes = 0
    const health = mainProbeBySha(
      () => sha,
      async () => (probes++, { kind: 'green', main: sha }),
    )
    await health()
    sha = 'b'.repeat(40)
    await health()
    assert.equal(probes, 2)
    sha = ''
    const v = await health()
    assert.ok(v.kind === 'fault' && v.transient && /main unresolved/.test(v.why), JSON.stringify(v))
    assert.equal(probes, 2)
  })

  it('shared production instance: an async git resolve in a non-repo dir fails closed, no probe child', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-main-health-'))
    roots.push(dir)
    const abort = { children: new Set<never>() }
    const env = { ...process.env, GIT_CEILING_DIRECTORIES: dir }
    const said: string[] = []
    const v = await sharedMainHealth({
      repoRoot: dir,
      env,
      warmBuildInfo: undefined,
      say: l => said.push(l),
      abort,
    })
    assert.ok(v.kind === 'fault' && v.transient, JSON.stringify(v))
    assert.equal(abort.children.size, 0)
    assert.deepEqual(said, [], 'no probe child ran')
  })

  it('a held lock is a red verdict carrying its FULL failed_tests list (never a render cap)', () => {
    const tests = Array.from({ length: 30 }, (_, i) => `tests/t-${i}.test.ts`)
    const v = mainHealthFromLock(`sha=${SHA}\nreason=ci red\nfailed_tests=${tests.join(',')}\n`)
    assert.deepEqual(v, { kind: 'red', main: SHA, why: 'ci red', failedTests: tests })
  })
})
