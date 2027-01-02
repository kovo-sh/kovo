/**
 * `kovo down --json` says the same as without `--json` however it ends, and `kovo logs --json` never loses the newest lines
 * of a long log. Fake Docker answers over a temp home; the long log comes from a real process.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'
import { runCli } from '../packages/cli/src/cli.mjs'

/** A Kovo home with a stack and, per app, the record of a lab. */
function stackHome(t, labs = []) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-down-logs-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const home = join(root, '.kovo')
  mkdirSync(join(home, 'labs'), { recursive: true })
  writeFileSync(join(home, 'docker-compose.yml'), 'services: {}\n')
  const record = { projectId: 'project-1', origin: 'http://web:3000', hostPorts: [] }
  for (const lab of labs) writeFileSync(join(home, 'labs', `${lab}.json`), JSON.stringify(record))
  return { root, home }
}

async function run({ root, home }, argv, more) {
  let stdout = ''
  let stderr = ''
  const code = await runCli(argv, {
    ...{ homedir: root, cwd: root, platform: 'linux', sleep: async () => {} },
    env: { KOVO_HOME: home, KOVO_DOCKER_SOCK: '/run/d.sock', KOVO_DISABLE_UPDATE_CHECK: '1' },
    stdout: s => (stdout += s),
    stderr: s => (stderr += s),
    ...more,
  })
  return { code, stdout, stderr }
}

const LAB = i => `kovo-lab-app-${String(i).padStart(2, '0')}-0123abcd`

/** Docker with these labs running; `stuck` does not stop. */
const dockerWith = (labs, stuck) => async (_program, args) => {
  const cmd = args.join(' ')
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' })
  if (cmd.startsWith('ps --filter label=com.docker.compose.project --format'))
    return ok(labs.join('\n'))
  if (cmd.startsWith('ps -q --filter')) {
    const lab = labs.find(name => cmd.endsWith(`compose.project=${name}`))
    return ok(lab === undefined ? '' : `id-${lab}\n`)
  }
  if (args[0] === 'stop' && args[1] === `id-${stuck}`)
    return { code: 1, stdout: '', stderr: 'cannot stop it' }
  return ok()
}

for (const [what, count, stuck] of [
  ['one lab stays', 2, LAB(1)],
  ['one of many labs stays', 30, LAB(17)],
  ['every lab stops', 2, null],
])
  test(`down --volumes --json lists all that it did: ${what}`, async t => {
    const labs = Array.from({ length: count }, (_, i) => LAB(i))
    const runner = dockerWith(labs, stuck)
    const text = await run(stackHome(t, labs), ['down', '--volumes'], { runner })
    const json = await run(stackHome(t, labs), ['down', '--volumes', '--json'], { runner })
    assert.equal(json.code, text.code)
    assert.equal(json.code, stuck === null ? 0 : 1)
    const envelope = JSON.parse(json.stdout)
    assert.equal(envelope.data.volumesRemoved, true)
    const said = text.stderr.split('\n').filter(line => line.startsWith('[kovo] '))
    assert.equal(said.length, count + 1, text.stderr)
    for (const line of said)
      assert.ok(envelope.data.message.includes(line.slice('[kovo] '.length)), line)
  })

const NO_SHELL = process.platform === 'win32' ? 'the Docker stand-in is a shell script' : false

/** The answer of `logs --json <argv>` when Docker prints what the `script` prints. */
async function logsOf(t, script, argv) {
  const at = stackHome(t)
  const bin = join(at.root, 'bin')
  mkdirSync(bin)
  writeFileSync(join(bin, 'log.cjs'), script)
  const shim = `#!/bin/sh\ncase "$*" in *" logs "*) exec "${process.execPath}" "${join(bin, 'log.cjs')}";; esac\n`
  writeFileSync(join(bin, 'docker'), shim)
  chmodSync(join(bin, 'docker'), 0o755)
  const env = {
    ...{ KOVO_HOME: at.home, KOVO_DOCKER_SOCK: '/run/d.sock' },
    PATH: `${bin}${delimiter}${process.env.PATH}`,
  }
  return run(at, ['logs', '--json', ...argv], { env })
}

test(
  'logs --json holds the newest line of a log longer than the usual capture of 16 MiB',
  { skip: NO_SHELL },
  async t => {
    const script = `const line = 'kovo-1  | ' + 'x'.repeat(1014) + '\\n'
for (let i = 0; i < 17 * 1024; i++) require('node:fs').writeSync(1, line)
require('node:fs').writeSync(1, 'kovo-1  | the newest line\\n')`
    const { code, stdout } = await logsOf(t, script, ['--tail', '1000000'])
    assert.equal(code, 0, stdout.slice(0, 500))
    const { lines } = JSON.parse(stdout).data
    assert.ok(lines.at(-1) === 'kovo-1  | the newest line', 'the newest line is the last one')
    assert.equal(lines.length, 17 * 1024 + 1)
  },
)

test(
  'logs --json answers when Docker prints more than one text can hold (512 MiB)',
  { skip: NO_SHELL },
  async t => {
    const flood = `const line = Buffer.alloc(2 ** 20, 'x'); line[line.length - 1] = 10
for (let i = 0; i < 600; i++) require('node:fs').writeSync(1, line)
require('node:fs').writeSync(1, 'kovo-1  | the newest line\\n')`
    const { code, stdout } = await logsOf(t, flood, ['--tail', '1', '--service', 'kovo'])
    assert.equal(code, 0, stdout.slice(0, 500))
    assert.deepEqual(JSON.parse(stdout).data.lines, ['kovo-1  | the newest line'])
  },
)
