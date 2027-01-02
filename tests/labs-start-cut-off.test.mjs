// @linux-only: the real script that starts the labs runs on Linux only
// The script that starts the labs again after Kovo's Docker has started. Whatever cuts it off, a container leaves its list only when it
// runs, so the next start still finds the others. The script runs for real, against a fake docker program in a temp folder.
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { linuxPaths } from '../packages/cli/src/runtime/linux-host.mjs'
import { labsScript } from '../packages/cli/src/runtime/linux-lab-shutdown.mjs'
import { FAKE_DOCKER } from './helpers/fake-lab-docker.mjs'
import { spawnAsync, startForTest, THE_TEST_RUNS } from './helpers/spawn-async.ts'

const onLinux = { skip: process.platform === 'linux' ? false : 'the script runs on Linux only' }
const LAB = 'kovo-lab-shop-1a2b'

/**
 * A stopped engine with the lab's containers a, b and c to start. `$DIR/hang-<id>`: the start of that container does not get done;
 * `$DIR/broken-<id>`: it fails; `$DIR/dead`: Docker does not answer.
 */
function engine(t, listed = ['a', 'b', 'c']) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-cut-off-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const p = linuxPaths(dir, {})
  for (const folder of [p.bin, p.run]) mkdirSync(folder, { recursive: true })
  writeFileSync(join(dir, 'docker.cjs'), FAKE_DOCKER, { mode: 0o755 })
  const docker = `#!/bin/sh
[ ! -e '${dir}/dead' ] || exit 1
if [ "$1 $2" = 'ps -aq' ]; then
  case $4 in id=gone) ;; *) echo "\${4#id=}" ;; esac
  exit
fi
if [ "$1" = start ]; then
  shift
  for id in "$@"; do
    [ "$id" != gone ] && [ ! -e "${dir}/broken-$id" ] || { echo "cannot start $id" >&2; exit 1; }
    while [ -e "${dir}/hang-$id" ]; do
      ${THE_TEST_RUNS} || exit 1
      : >'${dir}/hangs'; sleep 0.02
    done
    '${dir}/docker.cjs' start "$id"
  done
  exit
fi
exec '${dir}/docker.cjs' "$@"
`
  writeFileSync(p.docker, docker, { mode: 0o755 })
  writeFileSync(p.labsScript, labsScript(p), { mode: 0o755 })
  const file = join(dir, 'containers.json')
  const container = id => ({
    ...{ id, project: LAB, restart: 'unless-stopped', running: false, byHand: true },
  })
  writeFileSync(file, JSON.stringify(['a', 'b', 'c'].map(container)))
  writeFileSync(p.labsToStart, `${listed.join('\n')}\n`)
  const options = {
    cwd: dir,
    env: { PATH: '/usr/bin:/bin', XDG_RUNTIME_DIR: dir, FAKE_DOCKER: dir },
  }
  const mark = name => join(dir, name)
  return {
    set: name => writeFileSync(mark(name), ''),
    clear: name => rmSync(mark(name)),
    run: verb => spawnAsync(t, p.labsScript, [verb], { ...options, signal: t.signal }),
    /** The script runs until the start of a container hangs. */
    async hanging(verb) {
      const { child } = startForTest(t, p.labsScript, [verb], options)
      const ended = new Promise(resolve => child.once('exit', resolve))
      for (let i = 0; i < 500 && !existsSync(mark('hangs')); i++) await delay(10)
      assert.ok(existsSync(mark('hangs')))
      return { ended, kill: () => (process.kill(-child.pid, 'SIGKILL'), ended) }
    },
    running: () =>
      JSON.parse(readFileSync(file, 'utf8'))
        .filter(c => c.running)
        .map(c => c.id),
    toStart: () =>
      existsSync(p.labsToStart) ? readFileSync(p.labsToStart, 'utf8').trim().split('\n') : [],
  }
}

test(
  'a start that is killed half-way leaves the rest on the list, and the next start brings all back',
  onLinux,
  async t => {
    const pc = engine(t)
    pc.set('hang-b')
    await (await pc.hanging('start')).kill()
    assert.deepEqual([pc.running(), pc.toStart()], [['a'], ['b', 'c']])
    pc.clear('hang-b')
    await pc.run('start')
    assert.deepEqual([pc.running(), pc.toStart()], [['a', 'b', 'c'], []])
  },
)

test('an engine that ends while its labs start leaves them on the list', onLinux, async t => {
  const pc = engine(t)
  pc.set('dead')
  await pc.run('start')
  assert.deepEqual(pc.toStart(), ['a', 'b', 'c'])
})

test(
  'a stop during a start waits for one container only, and what had not started yet is not forgotten',
  onLinux,
  async t => {
    const pc = engine(t)
    pc.set('hang-b')
    const start = await pc.hanging('start')
    const stop = pc.run('stop')
    await delay(300)
    pc.clear('hang-b')
    assert.equal(await start.ended, 0)
    assert.equal((await stop).status, 0)
    assert.deepEqual(pc.running(), [], 'the lab has stopped')
    assert.deepEqual(pc.toStart().sort(), ['a', 'b', 'c'])
    await pc.run('start')
    assert.deepEqual(pc.running(), ['a', 'b', 'c'])
  },
)

test(
  'a container that is gone leaves the list, and one that cannot start is tried again with the next start only',
  onLinux,
  async t => {
    const pc = engine(t, ['a', 'gone', 'b', 'c'])
    pc.set('broken-b')
    await pc.run('start')
    assert.deepEqual([pc.running(), pc.toStart()], [['a', 'c'], ['b']])
    pc.clear('broken-b')
    // Every Kovo command goes on with a start that was cut off. This one was not.
    await pc.run('resume')
    assert.deepEqual(pc.running(), ['a', 'c'])
    await pc.run('start')
    assert.deepEqual([pc.running(), pc.toStart()], [['a', 'b', 'c'], []])
  },
)
