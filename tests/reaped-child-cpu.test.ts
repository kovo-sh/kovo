/**
 * CPU time of ended children (`reapedChildCpuMs`): measured on real processes of the system this runs on, Linux or
 * macOS, and with recorded forms of both systems' answers for what a healthy host never says.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { type Metrology, metrology } from '../scripts/lib/gate-unit-metrology.mts'
import { reapedChildCpuMs } from '../scripts/lib/host-counters.mts'

const BURN_MS = 300
const BURN = `while (process.cpuUsage().user + process.cpuUsage().system < ${BURN_MS * 1000});`
const PARENT = `const r = require('node:child_process').spawnSync(process.execPath, ['-e', ${JSON.stringify(BURN)}])
process.exitCode = r.status ?? 1`

for (const [who, code] of [
  ['a child', BURN],
  ['the child of a child', PARENT],
] as const)
  test(`the CPU time of ${who} is counted`, () => {
    const before = reapedChildCpuMs(metrology())
    assert.equal(spawnSync(process.execPath, ['-e', code]).status, 0)
    const ms = reapedChildCpuMs(metrology()) - before
    // Two readings of whole 10 ms ticks, for user and for system time. A wrong unit is off by a factor of 10 or more.
    assert.ok(ms >= BURN_MS - 40 && ms < BURN_MS * 10, `${ms}ms`)
  })

/** A host that answers with these texts; `null` is a read or a command that fails. */
function host(answers: Readonly<Record<string, string | null>>): Metrology {
  const answer = (name: string) => {
    const text = answers[name]
    if (typeof text !== 'string') throw new Error(`${name} failed`)
    return text
  }
  return {
    existsSync: () => false,
    readFileSync: ((path: string) => answer(path)) as unknown as Metrology['readFileSync'],
    execFileSync: ((bin: string) => answer(bin)) as unknown as Metrology['execFileSync'],
  }
}
const linux = (stat: string | null) =>
  reapedChildCpuMs(host({ '/proc/self/stat': stat }), 'linux')
const mac = (rusage: string | null, hz: string | null = '24000000\n') =>
  reapedChildCpuMs(host({ '/usr/sbin/sysctl': hz, '/usr/bin/perl': rusage }), 'darwin')

const STAT = '7 (a) b (c) S 1 7 7 0 -1 4194304 100 200 0 0 11 12 25 5 20 0 11 0 300 1 2'

test('both answers are read in their own unit', () => {
  assert.equal(linux(STAT), 300)
  assert.equal(mac('480000 4800000 2400000\n'), 300)
  assert.equal(mac('20000000 200000000 100000000\n', '1000000000\n'), 300)
  // No child has ended yet: a real zero.
  assert.equal(mac('480000 0 0\n'), 0)
})

test('an unreadable answer throws, and is never a zero', () => {
  assert.throws(() => linux(null), /stat failed/)
  for (const stat of ['', '7 (a) S 1 7', STAT.replace(' 25 5 ', ' x 5 '), STAT.replace('25', '')])
    assert.throws(() => linux(stat), /unreadable child CPU times/, stat)
  assert.throws(() => mac(null), /perl failed/)
  for (const rusage of ['', '480000 1\n', '480000 1 -2\n', '480000 1e20 1\n', 'odd'])
    assert.throws(() => mac(rusage), /unreadable proc_pid_rusage/, rusage)
  assert.throws(() => mac('0 0 0\n'), /empty CPU answer/)
  assert.throws(() => mac('480000 1 1\n', null), /sysctl failed/)
  for (const hz of ['', 'unknown\n']) assert.throws(() => mac('480000 1 1\n', hz), /hw\.tbfreq/)
  assert.throws(() => mac('480000 1 1\n', '0\n'), /empty CPU answer/)
  assert.throws(() => reapedChildCpuMs(host({}), 'freebsd'), /unsupported_system_freebsd/)
})
