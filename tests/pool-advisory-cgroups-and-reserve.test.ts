/**
 * Track B (advisory cgroups + active-gate pre-enqueue refusal):
 *  - the real scripts/lib/gate-priority-lane.sh plans advisory checks into kovo-advisory.slice at CPUWeight 50 and
 *    orders landing (1000) above speculative (250) gate scopes; without systemd it execs in place (graceful fallback);
 *  - a `pre-enqueue-check` (yieldsGateNodes) is never placed on a node holding a live merge-gate lease, while
 *    idle / gate-free nodes and every other class keep admitting;
 *  - pre-enqueue-check bills the merge-gate shard's sustained cores (its fast suites burst like a shard).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { describe, it } from 'node:test'

const url = (p: string) => new URL(`../${p}`, import.meta.url)
const pool = await import(url('scripts/pool-scheduler.mjs').href)
const headroom = await import(url('scripts/lib/pool-headroom.mjs').href)
const reserve = await import(url('scripts/lib/pool-gate-core-reserve.mts').href)
const { laneExecCmd } = await import(url('scripts/lib/gate-priority-lane.mts').href)

const HELPER = url('scripts/lib/gate-priority-lane.sh').pathname
const GB = 1024 * 1024

const lane = (...args: string[]) =>
  spawnSync('bash', [HELPER, ...args], { encoding: 'utf8', env: { ...process.env } })

const node = (name: string) => ({
  name,
  host: name,
  local: false,
  interactive: false,
  online: true,
  hasClaude: true,
  nproc: 64,
  load1: 0,
  memTotalKb: 256 * GB,
  memAvailKb: 240 * GB,
})

describe('advisory cgroup slice and per-lane CPUWeight (real helper)', () => {
  it('advisory -> kovo-advisory.slice CPUWeight=50; landing outweighs speculative', () => {
    const plan = (l: string) => {
      const r = lane('--plan', l)
      assert.equal(r.status, 0, r.stderr)
      return r.stdout.trim()
    }
    assert.match(
      plan('advisory'),
      /slice=kovo-advisory\.slice sliceCPUWeight=50 CPUWeight=50 IOWeight=50$/,
    )
    const weight = (l: string) => Number(/ CPUWeight=(\d+)/.exec(plan(l))?.[1])
    assert.ok(weight('landing') > weight('speculative'), 'landing preempts speculative')
    assert.ok(weight('speculative') > weight('advisory'), 'speculative preempts advisory')
    assert.match(plan('landing'), /slice=kovo-gates\.slice /)
  })

  it('pre-enqueue commands run through the advisory lane; no systemd scope -> in-place exec', () => {
    assert.equal(
      laneExecCmd('advisory', 'node x.mts tree'),
      'bash scripts/lib/gate-priority-lane.sh advisory node x.mts tree',
    )
    // Under node --test the helper never creates a real scope (hermetic), so this is the non-systemd path.
    const r = lane('advisory', 'bash', '-c', 'echo ran:$KOVO_GATE_PRIORITY_SET')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), 'ran:1')
    assert.match(r.stderr, /^GATE_PRIORITY lane=advisory nice=/m)
    assert.match(r.stderr, /^GATE_PRIORITY_CGROUP_UNAVAILABLE lane=advisory reason=/m)
  })
})

describe('active merge-gate nodes refuse pre-enqueue-check', () => {
  const gateFold = { cores: 0, ramGb: 0, jobs: 1, gates: 1, gateCoresLeased: 8, gateCoresLaunch: 0 }

  it('gateBusyRefusal: only yieldsGateNodes profiles, only with live gate cores', () => {
    const check = pool.JOB_PROFILES['pre-enqueue-check']
    assert.deepEqual(reserve.gateBusyRefusal(check, gateFold), { gateCoresReserved: 8 })
    assert.equal(reserve.gateBusyRefusal(check, undefined), null)
    assert.equal(reserve.gateBusyRefusal(check, { ...gateFold, gateCoresLeased: 0 }), null)
    assert.equal(reserve.gateBusyRefusal(pool.JOB_PROFILES['merge-gate'], gateFold), null)
    assert.equal(reserve.gateBusyRefusal(pool.JOB_PROFILES['coding-worker'], gateFold), null)
  })

  it('pickNode spills the check to the idle node, waits when every node runs a gate', () => {
    const prof = pool.resolveProfile('pre-enqueue-check')
    const nodes = [node('kw1'), node('kw2')]
    const spill = headroom.selectNodeForProfile(nodes, prof, { kw1: gateFold })
    assert.deepEqual([spill.action, spill.node], ['place', 'kw2'], JSON.stringify(spill))
    assert.deepEqual(
      spill.rejected.map((r: { node: string; reason: string }) => [r.node, r.reason]),
      [['kw1', reserve.GATE_CORES_RESERVED_REASON]],
    )
    const wait = headroom.selectNodeForProfile(nodes, prof, { kw1: gateFold, kw2: gateFold })
    assert.deepEqual(
      [wait.action, wait.reason, wait.bestNode],
      ['wait', reserve.GATE_CORES_RESERVED_REASON, null],
    )
    const gate = headroom.selectNodeForProfile([node('kw1')], pool.resolveProfile('merge-gate'), {
      kw1: gateFold,
    })
    assert.equal(gate.action, 'place', 'merge gates still stack on gate nodes')
  })

  it('pre-enqueue-check bills the gate shard burst honestly', () => {
    const [check, gate] = ['pre-enqueue-check', 'merge-gate'].map(k => pool.JOB_PROFILES[k])
    assert.deepEqual([check.cores, check.burstCores], [gate.cores, gate.burstCores])
    assert.equal(check.yieldsGateNodes, true)
    assert.equal(gate.yieldsGateNodes, false)
  })
})
