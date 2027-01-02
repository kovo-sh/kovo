/**
 * `node --test` typed in a coding session (session-node-test.mts): the real `kovo-dispatch.mjs worker-exec` with a stand-in
 * for Claude Code, which runs each command as Claude Code does: in a bash of its own, after the file `CLAUDE_ENV_FILE` names.
 * The machine is that of tests-only-fanout-rig.ts, behind the real coordinator (session-tests-broker.mts).
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { serveSessionTests } from '../scripts/lib/session-tests-broker.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { IDLE_PROBE } from './helpers/pool-probe-fixture.ts'
import { startForTest } from './helpers/spawn-async.ts'
import { fanoutRig, MAC } from './helpers/tests-only-fanout-rig.ts'

const DISPATCH = fileURLToPath(new URL('../scripts/kovo-dispatch.mjs', import.meta.url))
const STREAM = 'hand-tests'
const OURS = 'session-tests: '

const CLAUDE = `#!/usr/bin/env node
const { spawnSync } = require('node:child_process')
const { readFileSync, writeFileSync } = require('node:fs')
const shell = 'shopt -s expand_aliases; [ -z "$CLAUDE_ENV_FILE" ] || source "$CLAUDE_ENV_FILE"; eval "$1"'
const ran = JSON.parse(readFileSync(__dirname + '/commands.json', 'utf8')).map(command => {
  const r = spawnSync('bash', ['-c', shell + ' 2>&1', 'bash', command], { encoding: 'utf8' })
  return { command, status: r.status, output: r.stdout }
})
writeFileSync(__dirname + '/ran.json', JSON.stringify(ran))
const result = { type: 'result', subtype: 'success', is_error: false, result: 'done', session_id: 's' }
console.log(JSON.stringify(result))
`

const PRELOAD = 'tests/helpers/no-forced-disk-writes-preload.mjs'
const passes = (name: string) => `require('node:test').test('${name}', () => {})\n`
const FILES: Readonly<Record<string, string>> = {
  'tests/ok.test.cjs': passes('fine'),
  'tests/red.test.cjs': `require('node:test').test('bad', () => { throw new Error('broken here') })\n`,
  'tests/docker.test.cjs': `// KOVO_REQUIRE_DOCKER_TESTS\n${passes('boxed')}`,
  'tests/nested.test.cjs': `
const { NODE_TEST_CONTEXT, ...env } = process.env
require('node:test').test('nested', () => {
  const o = { encoding: 'utf8', env }
  const r = require('node:child_process').spawnSync('bash', ['-c', 'node --test tests/ok.test.cjs'], o)
  require('node:assert').match(r.stdout, /pass 1/)
  require('node:assert').doesNotMatch(r.stdout, /${OURS}/)
})
`,
  // A real `fsyncSync` refuses this descriptor.
  'tests/forced.test.mjs': `
import { fsyncSync } from 'node:fs'
import { test } from 'node:test'
test('asks the disk for nothing', () => fsyncSync(-1))
`,
  [PRELOAD]: readFileSync(new URL(`../${PRELOAD}`, import.meta.url), 'utf8'),
  'script.cjs': `console.log(process.argv0, process.argv.slice(2), process.env.KOVO_SESSION_ENV)\n`,
  'scripts/wt-new.sh': '[ "$1" = --reuse ] && shift\nexec git worktree add -q -b "$1" "$2" "$3"\n',
}

interface Ran {
  readonly command: string
  readonly status: number | null
  readonly output: string
}

/** `repo`: an existing repository that has the files it needs. */
function session(t: TestContext, given?: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-session-node-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const [repo, bin, wt] = [given ?? join(root, 'repo'), join(root, 'claude-bin'), join(root, 'wt')]
  mkdirSync(bin)
  writeFileSync(join(bin, 'claude'), CLAUDE, { mode: 0o755 })
  writeFileSync(join(root, 'outside.test.cjs'), passes('outside'))
  const env = hermeticHostEnv(root, { KOVO_DISPATCH_CLAUDE_BIN: join(bin, 'claude') })
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, env, encoding: 'utf8' }).trim()
  if (given === undefined) {
    for (const dir of ['tests/helpers', 'scripts']) mkdirSync(join(repo, dir), { recursive: true })
    for (const [rel, text] of Object.entries(FILES)) writeFileSync(join(repo, rel), text)
    git('init', '-q', '-b', 'main')
    git('add', '.')
    git('commit', '-q', '-m', 'base')
  }
  const start = (commands: readonly string[], mode = 'implement') => {
    writeFileSync(join(bin, 'commands.json'), JSON.stringify(commands))
    const argv = ['--stream', STREAM, '--mode', mode, '--model', 'opus']
    argv.push('--base', git('rev-parse', 'HEAD'), '--prompt-b64', 'eA==')
    if (mode === 'implement') argv.push('--local-worktree', wt)
    const job = startForTest(t, process.execPath, [DISPATCH, 'worker-exec', ...argv], {
      cwd: repo,
      env,
    })
    const ended = new Promise<void>(done => job.child.once('close', () => done()))
    return {
      child: job.child,
      output: job.output,
      ran: async (): Promise<Ran[]> => {
        await ended
        const path = join(bin, 'ran.json')
        assert.ok(existsSync(path), job.output())
        return JSON.parse(readFileSync(path, 'utf8')) as Ran[]
      },
    }
  }
  return { root, start }
}

/** Without times, pids and addresses. */
const steady = (s: string) => s.replace(/ws:\S+/g, 'ws').replace(/\d+(\.\d+)?/g, 'N')

describe('node --test in a coding session', { concurrency: 3 }, () => {
  test('a plain run asks for a machine, which proves files of it', async t => {
    const files = Array.from({ length: 8 }, (_, i) => `tests/h${i}.test.ts`)
    const rig = fanoutRig(t, { files, probes: { local: IDLE_PROBE } })
    writeFileSync(rig.scriptPath, '{}')
    writeFileSync(rig.runsLog, '')
    // What starts here ends once the machine has the rest.
    const held = `
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
test('held', async () => {
  for (let i = 0; !readFileSync(${JSON.stringify(rig.runsLog)}, 'utf8').includes('${MAC}'); i++) {
    if (i === 500) throw new Error('no machine came')
    await new Promise(r => setTimeout(r, 20))
  }
})
`
    const wtNew = { 'scripts/wt-new.sh': FILES['scripts/wt-new.sh'] ?? '' }
    rig.change({ ...wtNew, ...Object.fromEntries(files.map(f => [f, held])) })
    const job = session(t, rig.local).start([`node --test ${files.join(' ')}`])
    const log = join(rig.dir, `batch-x-${process.pid}-${STREAM}.log`)
    job.child.stderr?.on('data', (text: string) => {
      if (existsSync(rig.dir)) appendFileSync(log, text)
    })
    const at = { streams: [STREAM], jobLogDir: rig.dir, repo: rig.local, env: rig.env }
    t.after(serveSessionTests({ ...at, hostOf: () => null, say: () => {} }))
    const [run] = await job.ran()
    assert.equal(run?.status, 0, run?.output)
    assert.match(run.output, new RegExp(`^ok tests/h7\\.test\\.ts \\(${MAC}\\)$`, 'm'))
    assert.match(run.output, new RegExp(`8 file\\(s\\), 0 failed; ran 4 here, 4 on ${MAC}\\n$`))
  })

  test('the exit code is that of node, a failing case is shown in full, a nested run is the real one', async t => {
    const [green, red, flag, nested] = await session(t)
      .start([
        'node --test tests/ok.test.cjs',
        'node --test tests/ok.test.cjs tests/red.test.cjs',
        'time node --test --test-concurrency=2 ./tests/ok.test.cjs',
        'node --test tests/nested.test.cjs',
      ])
      .ran()
    assert.equal(green?.status, 0, green?.output)
    assert.match(green.output, /session-tests: 1 file\(s\), 0 failed; ran 1 here/)
    assert.equal(red?.status, 1)
    assert.match(red.output, /== FAILED tests\/red\.test\.cjs\n[^]*broken here/)
    assert.equal(flag?.status, 0, flag?.output)
    assert.ok(flag.output.includes(OURS), flag.output)
    assert.equal(nested?.status, 0, nested?.output)
    assert.ok(nested.output.includes(OURS), nested.output)
  })

  test('a .test.mjs file forces nothing onto the disk, in a plain run and in any other one', async t => {
    const pattern = 'node --test --test-name-pattern=asks tests/forced.test.mjs'
    const [plain, other, real] = await session(t)
      .start(['node --test tests/forced.test.mjs', pattern, `KOVO_SESSION_TESTS=off ${pattern}`])
      .ran()
    assert.equal(plain?.status, 0, plain?.output)
    assert.ok(plain.output.includes(OURS), plain.output)
    assert.equal(other?.status, 0, other?.output)
    assert.match(other.output, /pass 1/)
    assert.ok(!other.output.includes(OURS), other.output)
    assert.equal(real?.status, 1, 'control: the real one is asked')
  })

  test('every other command runs unchanged', async t => {
    const s = session(t)
    const commands = [
      'node --test --test-name-pattern=fine tests/ok.test.cjs',
      'node --test --test-reporter=tap tests/ok.test.cjs tests/red.test.cjs',
      'node --test --experimental-test-coverage tests/ok.test.cjs',
      'node --inspect=127.0.0.1:0 --test tests/ok.test.cjs',
      // Ended from outside while it waits for a change; what it prints then depends on the moment.
      'node --watch --test tests/ok.test.cjs > w & ' +
        'for i in $(seq 400); do grep -qs duration_ms w && break; sleep 0.05; done; ' +
        'kill $!; wait $!; head -n 8 w',
      `node --test ${join(s.root, 'outside.test.cjs')}`,
      'node --test tests/ok.test.cjs tests/docker.test.cjs',
      "node --test 'tests/o*.test.cjs'",
      'node --test tests/none.test.cjs',
      'cd tests && node --test ok.test.cjs',
      'SEED=7 node --test tests/ok.test.cjs',
      'export SEED=7; node --test tests/ok.test.cjs',
      'KOVO_SESSION_TESTS=off node --test tests/ok.test.cjs',
      'node script.cjs --test tests/ok.test.cjs',
      'node script.cjs "a  b" ""',
      'echo "console.log(1)" | node -',
      // It is the process the shell started, so a signal meets node itself.
      `node -e 'require("fs").writeFileSync("pid", String(process.pid))' & wait; [ "$(cat pid)" = $! ] && echo same`,
    ]
    // `\node` is no alias: the real one.
    const real = commands.map(c => c.replace(/\bnode (?=-|script)/, '\\node '))
    const ran = await s.start([...commands, ...real]).ran()
    for (const [i, command] of commands.entries()) {
      const [got, want] = [ran[i], ran[i + commands.length]]
      assert.ok(got && want && want.command !== command)
      assert.ok(!got.output.includes(OURS), `${command}\n${got.output}`)
      assert.equal(got.status, want.status, `${command}\n${got.output}`)
      assert.equal(steady(got.output), steady(want.output), command)
    }
    assert.equal(ran[commands.length - 1]?.output, 'same\n')
  })

  test('a job that is no coding session has the real node', async t => {
    const commands = ['echo "[$CLAUDE_ENV_FILE]"; type -t node', 'node --test tests/ok.test.cjs']
    const [shell, run] = await session(t).start(commands, 'review').ran()
    assert.equal(shell?.output, '[]\nfile\n')
    assert.match(run?.output ?? '', /pass 1/)
    assert.ok(!run?.output.includes(OURS), run?.output)
  })
})
