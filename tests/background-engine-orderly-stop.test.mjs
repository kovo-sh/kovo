// Without systemd Kovo's rootless Docker runs as a process in the background. Told to end, dockerd ends all containers at once, and
// Kovo ended dockerd by force 30 seconds later: a power cut for a database that needs longer. Its labs stop first, each in its own
// order, and force comes only when nothing is left to stop or Docker no longer answers.
// Hermetic: a fake computer whose clock moves only while Kovo waits. No Docker, systemd, /proc, real home or real waiting.
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { tryEngineOn } from '../packages/cli/src/runtime/linux-engine.mjs'
import { ensureRunning, linuxPaths, retireEngine } from '../packages/cli/src/runtime/linux.mjs'

const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = '') => ({ code: 1, stdout: '', stderr })
const SECOND = 1_000
const MINUTE = 60 * SECOND
const NOON = new Date(2026, 11, 28, 12, 0).getTime()
const XDG = '/run/user/1000'
const LAB = 'kovo-lab-shop-1a2b'

/**
 * A computer whose engine runs in the background as process 50, with a lab and Kovo in it.
 * @param {object} how `labMs`: how long the lab needs for its orderly stop; `restMs`: how long the other containers need once dockerd
 *   is told to end; `endMs`: how long dockerd itself then needs; `answersMs`: until when Docker answers
 */
function computer(t, { labMs = 0, restMs = 0, endMs = 0, answersMs = Infinity } = {}) {
  const homedir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-background-')))
  t.after(() => rmSync(homedir, { recursive: true, force: true }))
  const p = linuxPaths(homedir, {})
  const programs = [p.docker, p.dockerd, p.dockerdRootless, p.rootlesskit, p.compose, p.buildx]
  const files = new Map([
    ...programs.map(program => [program, '']),
    ...[p.manifest, XDG].map(path => [path, '{}\n']),
    [p.pidfile, '50\n'],
    [p.engineDir, `${XDG}\n`],
  ])
  const pc = { now: 0, p, files, did: [], labels: [], folder: p.dataRoot, pid: 50 }
  const timers = []
  let toldAt = Infinity
  const restRuns = () => pc.pid !== null && pc.now < toldAt + restMs
  const pass = async ms => {
    pc.now += ms
    if (pc.now >= toldAt + restMs + endMs) pc.pid = null
    for (const timer of timers.filter(({ at }) => at <= pc.now)) timer.resolve()
    await new Promise(resolve => setImmediate(resolve))
  }
  const after = ms => new Promise(resolve => timers.push({ at: pc.now + ms, resolve }))
  const read = async path => {
    const pid = /^\/proc\/(\d+)\/cmdline$/.exec(path)?.[1]
    if (pid === '60' && restRuns()) return `${p.bin}/containerd-shim-runc-v2\0-namespace\0moby\0`
    if (pid !== undefined && Number(pid) === pc.pid)
      return `rootlesskit\0${p.dockerdRootless}\0--data-root\0${pc.folder}\0`
    if (files.has(path)) return files.get(path)
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  }
  const docker = args => {
    if (args.includes('--version') || args.includes('version')) return ok('v1\n')
    if (pc.pid === null || toldAt < Infinity || pc.now >= answersMs) return failed('Cannot connect')
    if (args.includes('inspect')) return ok('null\n60\n')
    if (args.includes('ps')) return ok(`c1 kovo\nc2 ${LAB}\n`)
    return ok(args.includes('{{.DockerRootDir}}') ? `${pc.folder}\n` : '29.0.0\n')
  }
  pc.ctx = {
    ...{ homedir, env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: XDG }, interactive: false },
    ...{ log: () => {}, now: () => NOON + pc.now, sleep: pass },
    notice: event => pc.labels.push(event.label),
    beforeRestart: async () => () => {},
    fetch: async url => assert.fail(`no download expected: ${url}`),
    fs: {
      ...{
        readFile: read,
        open: read,
        readlink: read,
        mkdir: async () => {},
        chmod: async () => {},
      },
      access: async path => void (await read(path)),
      readdir: async path => (path === '/proc' ? ['1', '50', '60', '77'] : []),
      writeFile: async (path, text) => void files.set(path, text),
      rename: async (from, to) => {
        files.set(to, files.get(from))
        files.delete(from)
      },
      rmdir: async () => {},
      rm: async path => void files.delete(path),
    },
    exec: async (cmd, args, options) => {
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'uname') return ok('x86_64\n')
      if (cmd === p.labsScript) {
        pc.did.push(`labs ${args[0]} in ${options.env.XDG_RUNTIME_DIR}`)
        await after(labMs)
        files.set(p.labsToStart, 'c2\n')
        files.set(p.stopTimes, '1798000000\nnull\n60\n')
        pc.did.push('the lab has stopped')
        return ok()
      }
      if (cmd === 'kill') {
        pc.did.push(args[0])
        if (args[0] === '-KILL') pc.pid = null
        else toldAt = pc.now
        return ok()
      }
      if (cmd === 'sh' && args[1].startsWith('nohup')) {
        toldAt = Infinity
        Object.assign(pc, { pid: 77, folder: args[args.indexOf('--data-root') + 1] })
        pc.did.push('an engine starts')
        return ok('77\n')
      }
      if (cmd === 'sh' && args[1].startsWith('setsid')) {
        pc.did.push(`${args[2] === p.labsScript} ${args[3]} in ${options.env.XDG_RUNTIME_DIR}`)
        return ok()
      }
      if (cmd === 'sh') return ok('/usr/bin/x\n')
      return [cmd, ...args].includes(p.docker) ? docker(args) : failed()
    },
  }
  return pc
}

const IN_ORDER = [`labs stop in ${XDG}`, 'the lab has stopped', '-TERM']

test('a lab that needs minutes to stop gets them before dockerd is told to end', async t => {
  const pc = computer(t, { labMs: 5 * MINUTE, endMs: 2 * SECOND })
  assert.deepEqual(await retireEngine(pc.ctx), { kind: 'stopped' })
  assert.deepEqual(pc.did, IN_ORDER)
  const [first, late, ...more] = pc.labels
  assert.equal(
    first,
    `waiting for Kovo's Docker to stop since 12:00: it first stops what runs in it, each lab in its own order (still running: ${LAB})`,
  )
  // Docker's own 10 s for the container that sets none, and the 60 s of the other.
  assert.match(late, /\(70 s\)\. To end it by force, run `kill -KILL 50`: .* is lost$/)
  assert.match(more.at(-1), /has stopped; going on$/)
})

test('Kovo itself gets the time it needs too: no force while a container is left', async t => {
  const pc = computer(t, { restMs: 3 * MINUTE, endMs: 5 * SECOND })
  assert.deepEqual(await retireEngine(pc.ctx), { kind: 'stopped' })
  assert.deepEqual(pc.did, IN_ORDER)
  assert.ok(pc.now >= 3 * MINUTE)
  assert.match(pc.labels[0], /the stop of its labs is over/)
})

test('a dockerd that hangs with nothing left to stop is ended after 30 tries', async t => {
  const pc = computer(t, { restMs: MINUTE, endMs: Infinity })
  assert.deepEqual(await retireEngine(pc.ctx), { kind: 'stopped' })
  assert.deepEqual(pc.did, [...IN_ORDER, '-KILL'])
  const tries = (pc.now - MINUTE) / SECOND
  assert.ok(tries >= 29 && tries <= 33, `${tries} s`)
})

test('a Docker that does not answer, from the start or in the middle of the stop, is ended by force in the end', async t => {
  const dead = computer(t, { answersMs: 0, restMs: Infinity })
  assert.deepEqual(await retireEngine(dead.ctx), { kind: 'stopped' })
  assert.deepEqual(dead.did, ['-TERM', '-KILL'])
  assert.match(dead.labels[0], /Docker does not answer.*`kill -KILL 50`/)

  const dies = computer(t, { answersMs: 2 * MINUTE, labMs: Infinity, restMs: Infinity })
  assert.deepEqual(await retireEngine(dies.ctx), { kind: 'stopped' })
  assert.deepEqual(dies.did, [`labs stop in ${XDG}`, '-TERM', '-KILL'])
  assert.ok(dies.now >= 2 * MINUTE + 59 * SECOND)
})

test('one that is only slow to answer at first still gets its orderly stop', async t => {
  const pc = computer(t)
  const { exec } = pc.ctx
  pc.ctx.exec = async (...call) =>
    call[1].includes('{{.DockerRootDir}}') && pc.now < 20 * SECOND ? failed() : exec(...call)
  assert.deepEqual(await retireEngine(pc.ctx), { kind: 'stopped' })
  assert.deepEqual(pc.did, IN_ORDER)
})

test('the engine starts again in another runtime dir: its lab stops in order, and starts again next to what goes on', async t => {
  const pc = computer(t, { labMs: 2 * MINUTE })
  pc.ctx.env.XDG_RUNTIME_DIR = '/run/moved'
  // Docker answers in its own runtime dir only, and Kovo looks there first.
  pc.files.set(pc.p.engineDir, `${XDG}\n`)
  const { exec } = pc.ctx
  let dir = XDG
  pc.ctx.exec = async (cmd, args, options) => {
    const asks = [cmd, ...args].includes(pc.p.docker) && !args.includes('--version')
    if (cmd === 'sh' && args[1].startsWith('nohup')) dir = '/run/moved'
    const host = options?.env?.DOCKER_HOST
    if (asks && args.includes('{{.ServerVersion}}') && dir === XDG) return failed()
    return asks && host !== `unix://${dir}/docker.sock` ? failed() : exec(cmd, args, options)
  }
  await ensureRunning(pc.ctx)
  assert.deepEqual(pc.did, [...IN_ORDER, 'an engine starts', 'true start in /run/moved'])
})

test('a start of the labs that was cut off goes on with the next command, but only in the engine that has them', async t => {
  const pc = computer(t)
  pc.files.set(pc.p.labsToStart, 'c2\n')
  await ensureRunning(pc.ctx)
  assert.deepEqual(pc.did, [`true resume in ${XDG}`])

  // The check of damaged data starts an engine on an empty folder.
  const trial = computer(t)
  trial.files.set(trial.p.labsToStart, 'c2\n')
  assert.equal(
    await tryEngineOn(trial.ctx, { user: 'ana', uid: '1000' }, trial.p.trialData),
    'answers',
  )
  assert.ok(!trial.did.some(what => what.startsWith('true ')), trial.did.join('\n'))
})
