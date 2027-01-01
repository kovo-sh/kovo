/**
 * scripts/lib/file-lock.mts reclaim guard (`<lock>.reclaim`): a guard held by a live holder that never lets go (a
 * frozen / SIGSTOPped holder, a reused PID) must not hang `withFileLockSync` forever. The guard wait is bounded by the
 * lock's own `timeoutMs`: acquire fails closed with `busyCode`; a release returns fn()'s value and leaves its own lock
 * to the `staleMs` reclaim. Real child processes (a hang shows up as the spawn timeout), < 5s.
 *
 * Boot-safe holders (QA 4a53c1e4c): the host-wide post-job lock lives in a reboot-surviving directory with
 * `staleMs`/`timeoutMs` = Infinity, so a holder judged by a bare PID probe wedges every waiter forever once a reboot or
 * crash hands that PID to an unrelated live process. Lock and guard texts carry the holder's boot id + PID start time:
 * a record naming a live PID on another boot, or with another start time, is reclaimed; a matching one is not.
 *
 * macOS tells the two facts through `sysctl` and `ps`. Stand-ins for both at the front of PATH, in a child that takes the
 * macOS side, pin what the real tools answer there; the same cases run against the host's own facts.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { hostname, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { currentBootId, pidStartTime } from '../scripts/lib/file-lock.mts'
import { BOOT_ID_SH } from '../scripts/lib/node-boot-identity.mts'
import { deadPid } from './helpers/lock-reclaim-race.ts'

const MOD = pathToFileURL(join(import.meta.dirname, '..', 'scripts', 'lib', 'file-lock.mts')).href
const OPTS = { staleMs: 60_000, timeoutMs: 300, retryMs: 2, label: 'guard', busyCode: 'GUARD_BUSY' }
/** A guard held by this (live) test process: never reaped as a dead holder's. */
const liveGuard = `${hostname()}\t${process.pid}\tfeedface0000`

function runChild(body: string) {
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})\n${body}`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(r.signal, null, `child hung on the reclaim guard: ${r.stderr}`)
  return r
}

test('a stale lock behind a live-held reclaim guard fails closed with busyCode at the lock budget', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  writeFileSync(`${state}.lock`, `${deadPid()}:deadbeef0000`)
  writeFileSync(`${state}.lock.reclaim`, liveGuard)
  const r = runChild(`
    try { withFileLockSync(${JSON.stringify(state)}, () => 'held', ${JSON.stringify(OPTS)}); console.log('held') }
    catch (err) { console.log(err.code) }`)
  assert.equal(r.stdout.trim(), 'GUARD_BUSY', r.stderr)
  assert.equal(
    existsSync(`${state}.lock`),
    true,
    'the judged lock is never touched without the guard',
  )
})

test('a release whose guard stays live-held returns fn() and leaves the lock to its stale reclaim', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  const guard = `${state}.lock.reclaim`
  const r = runChild(`
    const { writeFileSync } = await import('node:fs')
    const v = withFileLockSync(${JSON.stringify(state)}, () => {
      writeFileSync(${JSON.stringify(guard)}, ${JSON.stringify(liveGuard)})
      return 7
    }, ${JSON.stringify(OPTS)})
    console.log(v)`)
  assert.equal(r.stdout.trim(), '7', r.stderr)
  assert.match(r.stderr, /release guard busy for 300ms; .* left to its 60000ms stale reclaim/)
  assert.equal(existsSync(`${state}.lock`), true)
})

test('a contender for a live lock never needs the reclaim guard, so it cannot block the owner release', t => {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-guard-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const state = join(dir, 'state.json')
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000`)
  // Whoever asks for the guard is told the guard is busy: the error names what the contender waited for.
  writeFileSync(`${state}.lock.reclaim`, liveGuard)
  const r = runChild(`
    try { withFileLockSync(${JSON.stringify(state)}, () => 'held', ${JSON.stringify({ ...OPTS, timeoutMs: 0 })}) }
    catch (err) { console.log(err.code, err.message) }`)
  assert.match(r.stdout, /^GUARD_BUSY guard: lock busy for 0ms/, r.stderr)
})

/** The post-job lock's budget (`staleMs` and `timeoutMs` = Infinity), or the same with a 300ms wait. */
const FOREVER = Number.POSITIVE_INFINITY
const BOUNDED = 300
/** Options source for a child (JSON cannot carry Infinity). */
const optsSrc = (timeoutMs: number) =>
  `{ staleMs: Infinity, timeoutMs: ${timeoutMs}, retryMs: 2, label: 'boot', busyCode: 'BUSY' }`
const BOOT = currentBootId()
const START = pidStartTime(process.pid)
const OTHER_BOOT = '00000000-0000-4000-8000-000000000000'

function acquire(state: string, timeoutMs: number) {
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})
    try { console.log(withFileLockSync(${JSON.stringify(state)}, () => 'held', ${optsSrc(timeoutMs)})) }
    catch (err) { console.log(err.code) }`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  assert.equal(r.signal, null, `child wedged on a recycled-PID holder: ${r.stderr}`)
  return r.stdout.trim()
}

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-boot-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'state.json')
}

test(
  'a lock naming a live PID from another boot is reclaimed under an Infinity budget',
  t => {
    const state = fixture(t)
    writeFileSync(
      `${state}.lock`,
      `${process.pid}:deadbeef0000:${hostname()}:${OTHER_BOOT}:${START}`,
    )
    assert.equal(acquire(state, FOREVER), 'held')
  },
)

test(
  'a lock naming a live PID with another start time (reused PID) is reclaimed',
  t => {
    const state = fixture(t)
    writeFileSync(
      `${state}.lock`,
      `${process.pid}:deadbeef0000:${hostname()}:${BOOT}:${Number(START) + 1}`,
    )
    assert.equal(acquire(state, FOREVER), 'held')
  },
)

test('a reclaim guard naming a live PID from another boot is reaped', t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${hostname()}:${OTHER_BOOT}:${START}`)
  writeFileSync(
    `${state}.lock.reclaim`,
    `${hostname()}\t${process.pid}\tfeedface0000\t${OTHER_BOOT}\t${START}`,
  )
  assert.equal(acquire(state, FOREVER), 'held')
})

test(
  'a lock matching its live holder identity stays held (fails closed with busyCode)',
  t => {
    const state = fixture(t)
    const live = `${process.pid}:deadbeef0000:${hostname()}:${BOOT}:${START}`
    writeFileSync(`${state}.lock`, live)
    assert.equal(acquire(state, BOUNDED), 'BUSY')
    assert.equal(readFileSync(`${state}.lock`, 'utf8'), live)
  },
)

test('a legacy pid:nonce lock of a live PID keeps the PID probe (never taken over)', t => {
  const state = fixture(t)
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000`)
  assert.equal(acquire(state, BOUNDED), 'BUSY')
})

test('withFileLockSync writes its boot identity into the lock text', t => {
  const state = fixture(t)
  const src = `const { withFileLockSync } = await import(${JSON.stringify(MOD)})
    const { readFileSync } = await import('node:fs')
    console.log(withFileLockSync(${JSON.stringify(state)}, () => readFileSync(${JSON.stringify(`${state}.lock`)}, 'utf8'),
      ${optsSrc(BOUNDED)}))`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 4_000,
  })
  const [pid, nonce, host, boot, start] = r.stdout.trim().split(':')
  assert.match(pid ?? '', /^\d+$/, r.stderr)
  assert.match(nonce ?? '', /^[0-9a-f]{12}$/)
  assert.equal(host, hostname())
  assert.equal(boot, BOOT ?? '')
  assert.match(start ?? '', /^\d+$/)
})

// --- the two facts on macOS (stand-ins for its tools) and on this host ------------------------------------------

const MAC_BOOT = '5F0C2D5E-3B7A-4C1D-9E8F-0A1B2C3D4E5F'
const MAC_START = Date.UTC(2026, 11, 3, 9, 5, 7) / 1000
/** What BSD `ps` prints for a fixed locale and zone; any other locale or zone reads as another time. */
const PS = (text = 'Thu Dec  3 09:05:07 2026') =>
  `[ "$LC_ALL $TZ" = 'C UTC' ] && echo '${text}' || echo 'Do  3 Dez 10:05:07 2026'`

/** A PATH whose `sysctl` and `ps` are `tools`; each start is one line of `calls`. */
function standIns(t: { after: (fn: () => void) => void }, tools: { sysctl: string; ps: string }) {
  const dir = mkdtempSync(join(tmpdir(), 'file-lock-mac-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, log] = [join(dir, 'bin'), join(dir, 'calls')]
  mkdirSync(bin)
  writeFileSync(log, '')
  for (const [name, body] of Object.entries(tools)) {
    writeFileSync(join(bin, name), `#!/bin/sh\necho "${name} $*" >> '${log}'\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  return {
    dir,
    state: join(dir, 'state.json'),
    path: `${bin}:${process.env.PATH}`,
    calls: () => readFileSync(log, 'utf8').split('\n').filter(Boolean),
  }
}
const MAC_TOOLS = { sysctl: `echo ${MAC_BOOT}`, ps: PS() }

/** Evaluate `body` (the module is `m`) in a child that runs as `platform`; its console output as JSON. */
function onSystem(platform: string, path: string, body: string): unknown {
  const src = `Object.defineProperty(process, 'platform', { value: ${JSON.stringify(platform)} })
    const m = await import(${JSON.stringify(MOD)})
    ${body}`
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', src], {
    encoding: 'utf8',
    timeout: 10_000,
    env: { ...process.env, PATH: path, LC_ALL: 'de_DE.UTF-8', TZ: 'Europe/Berlin' },
  })
  assert.equal(r.status, 0, `${r.signal} ${r.stderr}`)
  return JSON.parse(r.stdout)
}
const FACTS = `console.log(JSON.stringify([m.currentBootId(), m.pidStartTime(${process.pid})]))`

/** Does a lock that names this live process with these facts hold against a contender on `platform`? */
function holds(platform: string, path: string, state: string, boot: string, start: string) {
  writeFileSync(`${state}.lock`, `${process.pid}:deadbeef0000:${hostname()}:${boot}:${start}`)
  const got = onSystem(
    platform,
    path,
    `let got = 'taken'
     try { m.withFileLockSync(${JSON.stringify(state)}, () => {}, ${optsSrc(50)}) } catch (err) { got = err.code }
     console.log(JSON.stringify(got))`,
  )
  return got === 'BUSY' ? 'alive' : got === 'taken' ? 'dead' : got
}

test('both systems: same process = alive, other start time = dead, other boot = dead', t => {
  const mac = standIns(t, MAC_TOOLS)
  const own = standIns(t, MAC_TOOLS)
  assert.ok(BOOT !== null && START !== null, 'this host tells both facts')
  for (const [platform, path, state, boot, start] of [
    ['darwin', mac.path, mac.state, MAC_BOOT.toLowerCase(), String(MAC_START)],
    [process.platform, process.env.PATH ?? '', own.state, BOOT, START],
  ] as const) {
    const judge = (b: string, s: string) => holds(platform, path, state, b, s)
    assert.equal(judge(boot, start), 'alive', `${platform}: same process`)
    assert.equal(judge(boot, String(Number(start) + 1)), 'dead', `${platform}: other start time`)
    assert.equal(judge(OTHER_BOOT, start), 'dead', `${platform}: other boot`)
    assert.equal(judge('', ''), 'alive', `${platform}: a record without the facts`)
  }
})

test('macOS: the facts are read in a fixed locale and zone, fit a lock text, and agree with the shell reader', t => {
  const mac = standIns(t, MAC_TOOLS)
  assert.deepEqual(onSystem('darwin', mac.path, FACTS), [MAC_BOOT.toLowerCase(), String(MAC_START)])
  // This host may have a /proc boot id, so the shell's read of it is pointed at a missing file.
  const sh = BOOT_ID_SH.replace('/proc/sys', '/nonexistent')
  const shell = spawnSync('sh', ['-c', `echo "${sh}"`], {
    encoding: 'utf8',
    env: { PATH: mac.path },
  })
  assert.equal(shell.stdout.trim(), MAC_BOOT.toLowerCase())
})

test('macOS: a tool that fails or prints nonsense is unknown, and unknown is alive', t => {
  for (const [label, sysctl, ps] of [
    ['missing', 'exit 127', 'exit 127'],
    ['silent', 'exit 0', 'exit 0'],
    ['nonsense', 'echo unknown', PS('yesterday')],
    ['no such date', 'echo 0', PS('Thu Foo 99 09:05:07 2026')],
  ] as const) {
    const mac = standIns(t, { sysctl, ps })
    assert.deepEqual(onSystem('darwin', mac.path, FACTS), [null, null], label)
    assert.equal(holds('darwin', mac.path, mac.state, OTHER_BOOT, '1'), 'alive', label)
  }
  const noPs = standIns(t, { ...MAC_TOOLS, ps: 'exit 127' })
  const boot = MAC_BOOT.toLowerCase()
  assert.equal(holds('darwin', noPs.path, noPs.state, boot, '1'), 'alive', 'only ps missing')
  assert.equal(holds('darwin', noPs.path, noPs.state, OTHER_BOOT, '1'), 'dead', 'the boot decides')
})

test('the Linux side never starts a process for the two facts', t => {
  const tools = standIns(t, MAC_TOOLS)
  const facts = onSystem('linux', tools.path, FACTS)
  if (process.platform === 'linux') assert.deepEqual(facts, [BOOT, START])
  holds('linux', tools.path, tools.state, OTHER_BOOT, '1')
  assert.deepEqual(tools.calls(), [])
})

test('macOS: a waiter does not ask ps at every poll, yet sees a PID that changes hands while it waits', t => {
  // The holder's PID answers as the recorded process until the file `reused` exists, then as a later one.
  const mac = standIns(t, MAC_TOOLS)
  const reused = join(mac.dir, 'reused')
  writeFileSync(
    join(mac.dir, 'bin', 'ps'),
    `#!/bin/sh\necho "ps $*" >> '${join(mac.dir, 'calls')}'\n[ -e '${reused}' ] && { ${PS('Thu Dec  3 09:05:08 2026')}; exit; }\n${PS()}\n`,
  )
  const boot = MAC_BOOT.toLowerCase()
  writeFileSync(`${mac.state}.lock`, `${deadPid()}:deadbeef0000`)
  writeFileSync(
    `${mac.state}.lock.reclaim`,
    `${hostname()}\t${process.pid}\tfeedface0000\t${boot}\t${MAC_START}`,
  )
  // Every poll probes the holder's PID: the 300th one is where the PID changes hands.
  const out = onSystem(
    'darwin',
    mac.path,
    `const { writeFileSync } = await import('node:fs')
     const kill = process.kill.bind(process)
     let polls = 0
     process.kill = (pid, sig) => {
       if (pid === ${process.pid} && ++polls === 300) writeFileSync(${JSON.stringify(reused)}, '')
       return kill(pid, sig)
     }
     const from = performance.now()
     const got = m.withFileLockSync(${JSON.stringify(mac.state)}, () => 'held', ${optsSrc(FOREVER)})
     console.log(JSON.stringify({ got, polls, ms: performance.now() - from }))`,
  ) as { got: string; polls: number; ms: number }
  assert.equal(out.got, 'held', 'the guard of the process that is gone is reaped')
  assert.ok(out.polls >= 300)
  const asked = mac.calls().filter(c => c === `ps -o lstart= -p ${process.pid}`).length
  // One question per 100 ms of waiting, the first one, and the one that confirms the removal.
  assert.ok(asked >= 2 && asked <= out.ms / 100 + 2, `${asked} ps in ${out.ms} ms`)
  assert.equal(mac.calls().filter(c => c.startsWith('sysctl')).length, 1, 'the boot id is read once')
})
