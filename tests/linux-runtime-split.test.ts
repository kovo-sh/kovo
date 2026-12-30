/**
 * The modules behind the Linux runtime's `linux.mjs`, imported directly: `linux-probe.mjs` only looks for an engine,
 * `linux-limits.mjs` says when the engine may stop, `linux-engine-removal.mjs` keeps the programs until the data is gone, and
 * `linux-engine-turn.mjs` lets one command at a time at the engine. Commands and files are fakes over a temp home: no Docker,
 * systemd, network or real home.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

const linux: any = await import('../packages/cli/src/runtime/linux.mjs' as string)
const probe: any = await import('../packages/cli/src/runtime/linux-probe.mjs' as string)
const limits: any = await import('../packages/cli/src/runtime/linux-limits.mjs' as string)
const removal: any = await import('../packages/cli/src/runtime/linux-engine-removal.mjs' as string)
const turn: any = await import('../packages/cli/src/runtime/linux-engine-turn.mjs' as string)
const RUNTIME = resolve(import.meta.dirname, '../packages/cli/src/runtime')

interface ExecResult {
  code: number
  stdout: string
  stderr: string
}
type Exec = (line: string) => ExecResult | undefined
const ok = (stdout = ''): ExecResult => ({ code: 0, stdout, stderr: '' })
const failed = (stderr = ''): ExecResult => ({ code: 1, stdout: '', stderr })
const RUN_DIR = '/run/user/1000'
const PID = '42'

/** A computer whose files are a map (a folder is there while a path in it is); `exec` answers what the lines below do not. */
function computer(t: TestContext, exec: Exec = () => undefined) {
  const home = mkdtempSync(join(tmpdir(), 'kovo-linux-split-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const p = linux.linuxPaths(home, {})
  const files = new Map<string, string>()
  const calls: string[] = []
  const notices: { kind: string }[] = []
  const under = (path: string) =>
    [...files.keys()].filter(f => f === path || f.startsWith(`${path}/`))
  const missing = (path: string) => Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  const ctx = {
    homedir: home,
    env: { PATH: '/usr/bin', XDG_RUNTIME_DIR: RUN_DIR },
    interactive: false,
    log: () => {},
    now: () => 0,
    notice: (event: { kind: string }) => void notices.push(event),
    sleep: async () => {},
    sandboxUse: async (): Promise<object> => ({ project: 'kovo', scans: { kind: 'none' } }),
    beforeRestart: async () => () => {},
    fs: {
      readFile: async (path: string) => files.get(path) ?? Promise.reject(missing(path)),
      access: async (path: string) => {
        if (under(path).length === 0) throw missing(path)
      },
      readdir: async () => [],
      mkdir: async () => {},
      rmdir: async () => {},
      rm: async (path: string) => void under(path).forEach(f => files.delete(f)),
      rename: async (from: string, to: string) => {
        for (const f of under(from)) {
          files.set(to + f.slice(from.length), files.get(f) ?? '')
          files.delete(f)
        }
      },
    },
    exec: async (cmd: string, args: string[]) => {
      const line = [cmd, ...args].join(' ')
      calls.push(line)
      if (line === 'uname -m') return ok('x86_64\n')
      if (cmd === 'id') return ok(args[0] === '-u' ? '1000\n' : 'ana\n')
      if (cmd === 'kill') files.delete(`/proc/${args[1]}/cmdline`)
      return cmd === 'kill' ? ok() : (exec(line) ?? failed())
    },
  }
  /** Kovo's engine is installed and runs in the background. */
  const background = () => {
    files.set(p.manifest, '{}').set(p.pidfile, `${PID}\n`)
    files.set(`/proc/${PID}/cmdline`, `sh\0${p.dockerdRootless}`)
  }
  return { ctx, p, files, calls, notices, background }
}

test('the entry module hands out the very members of its siblings, and none imports it back', () => {
  const { detect, engineThatAnswers, systemDocker } = probe
  const { cleanup, retireEngine } = removal
  const moved = { detect, engineThatAnswers, systemDocker, cleanup, retireEngine }
  for (const [name, value] of Object.entries(moved)) assert.equal(linux[name], value, name)
  const siblings = ['probe', 'limits', 'engine-removal', 'engine-turn'].map(n => `linux-${n}.mjs`)
  for (const file of siblings)
    assert.doesNotMatch(
      readFileSync(join(RUNTIME, file), 'utf8'),
      /^\s*(?:import|export|\}).*\/linux\.mjs/m,
      file,
    )
})

describe('linux-probe', () => {
  const system =
    (lacksCompose = false): Exec =>
    line => {
      if (line === 'docker --version') return ok('Docker version 29.0.0\n')
      if (line.startsWith('docker info'))
        return ok(line.includes('RootDir') ? '/var/lib/docker\n' : '29.0.0\n')
      return line === 'docker compose version' && !lacksCompose ? ok('v2\n') : undefined
    }

  test("the user's own docker answers, and is only asked", async t => {
    const pc = computer(t, system())
    const found = await probe.engineThatAnswers(pc.ctx)
    assert.equal(found.kind, 'answers')
    assert.equal(found.engine.engine, 'docker')
    assert.deepEqual(found.engine.composeArgv(['ps']), ['docker', 'compose', 'ps'])
    assert.ok(!pc.calls.some(line => /^(systemctl|kill|sh) /.test(line)), pc.calls.join('\n'))
  })

  test('a docker without compose still runs docker commands', async t => {
    const pc = computer(t, system(true))
    const found = await probe.engineThatAnswers(pc.ctx)
    assert.equal(found.kind, 'no_compose')
    assert.deepEqual(found.engine.dockerArgv(['ps']), ['docker', 'ps'])
  })

  test('podman under the name docker is no engine', async t => {
    const pc = computer(t, line =>
      line === 'docker --version' ? ok('podman version 5\n') : undefined,
    )
    assert.deepEqual(await probe.probe(pc.ctx, { kind: 'none' }), { kind: 'absent', podman: true })
    assert.deepEqual(await probe.engineThatAnswers(pc.ctx), { kind: 'none' })
  })
})

describe('linux-limits', () => {
  /** What the engine answers to `docker ps`: `<id>|<compose project>|<scan>` lines; null: it does not answer. */
  const running = (t: TestContext, containers: string[] | null) => {
    const pc = computer(t, line => {
      if (!line.startsWith('docker ps')) return undefined
      return containers === null ? failed() : ok(containers.join('\n'))
    })
    pc.background()
    return { ...pc, ask: () => limits.mayStopForLimits(pc.ctx, probe.systemDocker(), 'memory') }
  }
  const own = { kind: 'background', pid: PID }

  test('an engine Kovo did not install never stops', async t => {
    const pc = running(t, [])
    pc.files.clear()
    assert.deepEqual(await pc.ask(), { kind: 'not_ours' })
    assert.equal(await limits.stopIdleEngine(pc.ctx, probe.systemDocker()), false)
  })

  test("an idle engine may stop; under Kovo's own containers the user is told first", async t => {
    const idle = running(t, [])
    assert.deepEqual(await idle.ask(), { kind: 'may_stop', own })
    assert.deepEqual(idle.notices, [])
    const busy = running(t, ['a|kovo|', 'b||run-1'])
    assert.deepEqual(await busy.ask(), { kind: 'may_stop', own })
    assert.deepEqual(busy.notices, [{ kind: 'engine_restarting', names: 'memory' }])
  })

  test("the user's containers, an unfinished scan and a silent engine each keep it running", async t => {
    for (const container of ['a||', 'a|shop|'])
      assert.deepEqual(await running(t, [container]).ask(), { kind: 'other_containers' })
    assert.deepEqual(await running(t, null).ask(), { kind: 'did_not_stop' })
    const pc = running(t, ['a|kovo|'])
    const scans = { kind: 'unfinished', ids: ['run-1'] }
    pc.ctx.sandboxUse = async () => ({ project: 'kovo', scans })
    assert.deepEqual(await pc.ask(), { kind: 'scans', scans })
    assert.deepEqual(pc.notices, [])
    assert.ok(!pc.calls.some(line => line.startsWith('kill')))
  })

  test('only an engine without containers is stopped', async t => {
    const busy = running(t, ['a|kovo|'])
    assert.equal(await limits.stopIdleEngine(busy.ctx, probe.systemDocker()), false)
    assert.ok(!busy.calls.some(line => line.startsWith('kill')))
    const idle = running(t, [])
    assert.equal(await limits.stopIdleEngine(idle.ctx, probe.systemDocker()), true)
    assert.ok(idle.calls.includes(`kill -TERM ${PID}`))
  })

  test('an idle engine runs on while the user has to answer first', async t => {
    const idle = running(t, [])
    const question = new Error('whose lab is it?')
    idle.ctx.beforeRestart = async () => {
      throw question
    }
    await assert.rejects(limits.stopIdleEngine(idle.ctx, probe.systemDocker()), question)
    assert.ok(!idle.calls.some(line => line.startsWith('kill')))
  })
})

describe('linux-engine-removal', () => {
  test('retiring stops the engine and keeps its programs and data', async t => {
    const pc = computer(t)
    pc.background()
    pc.files.set(join(pc.p.dataRoot, 'layer'), 'x')
    assert.deepEqual(await removal.retireEngine(pc.ctx), { kind: 'stopped' })
    assert.ok(pc.calls.includes(`kill -TERM ${PID}`))
    assert.deepEqual(
      [...pc.files.keys()].sort(),
      [join(pc.p.dataRoot, 'layer'), pc.p.manifest].sort(),
    )
  })

  test('data that cannot be deleted blocks the removal, and the programs stay for the next try', async t => {
    const pc = computer(t, line => (line.includes('rm -rf') ? failed('disk error') : undefined))
    pc.files
      .set(pc.p.manifest, '{}')
      .set(pc.p.rootlesskit, '')
      .set(join(pc.p.dataRoot, 'layer'), 'x')
    const result = await removal.cleanup(pc.ctx, { purge: false })
    assert.equal(result.kind, 'blocked')
    assert.match(
      result.reason,
      /^Kovo could not remove its sandbox: could not delete .*: disk error$/,
    )
    assert.ok(pc.files.has(pc.p.manifest) && pc.files.has(pc.p.rootlesskit))
  })

  test('without data the programs go', async t => {
    const pc = computer(t)
    pc.files.set(pc.p.manifest, '{}').set(pc.p.docker, '')
    const result = await removal.cleanup(pc.ctx, { purge: false })
    assert.deepEqual([result.kind, result.removed], ['cleaned', [pc.p.root]])
    assert.equal(pc.files.size, 0)
  })
})

test('linux-engine-turn: a second command waits until the first one ends its turn', async t => {
  const { ctx } = computer(t)
  const order: string[] = []
  const endFirst = await turn.engineTurn(ctx)
  let polls = 0
  ctx.sleep = async () => {
    if (++polls < 3) return
    if (polls === 3) order.push('first ends')
    endFirst()
  }
  const endSecond = await turn.engineTurn(ctx)
  order.push('second starts')
  endSecond()
  assert.deepEqual(order, ['first ends', 'second starts'])
})
