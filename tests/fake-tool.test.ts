/**
 * `tests/helpers/fake-tool.ts`: a fake tool that is a link to a checked-in script acts like a script of its own.
 */
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fakeBashTool, fakeNodeTool, fakeTool, linkFakeTool } from './helpers/fake-tool.ts'

const SCRIPTS = join(import.meta.dirname, 'helpers', 'fake-tools')

/** A folder with a space in its name, as a user's may have. */
function folder(t: TestContext): string {
  const root = mkdtempSync(join(tmpdir(), 'fake-tool-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'my tools')
  mkdirSync(dir)
  return dir
}

function run(command: string, args: readonly string[] = [], options: SpawnSyncOptions = {}) {
  const r = spawnSync(command, args, { ...options, encoding: 'utf8' })
  assert.equal(r.error, undefined)
  return { status: r.status, signal: r.signal, stdout: r.stdout, stderr: r.stderr }
}
const ended = (status: number, stdout: string) => ({ status, signal: null, stdout, stderr: '' })

test('a shell tool gets its arguments and stdin, and ends with its own exit code', t => {
  const tool = join(folder(t), 'tool')
  fakeTool(tool, `printf '<%s>' "$#" "$@"\ncat\nexit 7\n`)
  assert.deepEqual(run(tool, ['a b', '', '*'], { input: 'in\n' }), ended(7, '<3><a b><><*>in\n'))
})

test('`$0` is the path of the tool, also when it is found through PATH', t => {
  const dir = folder(t)
  const tool = join(dir, 'fake-tool-on-path')
  fakeTool(tool, `printf '%s\\n' "$0" "\${0%/*}"\n`)
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH ?? ''}` }
  for (const command of [tool, 'fake-tool-on-path'])
    assert.deepEqual(run(command, [], { env }), ended(0, `${tool}\n${dir}\n`))
})

test('`kill -9 $$` ends the tool itself, and `exec` puts a program in its place', t => {
  const tool = join(folder(t), 'tool')
  fakeTool(tool, `[ "$1" = die ] && kill -9 $$\nexec printf '%s' "$@"\n`)
  assert.deepEqual(run(tool, ['die']), { status: null, signal: 'SIGKILL', stdout: '', stderr: '' })
  assert.deepEqual(run(tool, ['a b']), ended(0, 'a b'))
})

test('a Bash tool is run by Bash, with its arguments, stdin, `$0` and process id as in a script of its own', t => {
  const dir = folder(t)
  const tool = join(dir, 'fake-bash-tool')
  fakeBashTool(
    tool,
    `set -eu
[[ "$1" == a* ]] && args=("\${@:2}")
set -- "$1" 30s "\${args[@]}"
printf '<%s>' "$#" "$@" "\${!#}" "$0" "$PPID"
bash -c '[[ "$PPID" == "$1" ]]' child "$$"
cat
exit 7
`,
  )
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH ?? ''}` }
  const said = `<4><a b><30s><><*><*><${tool}><${process.pid}>in\n`
  for (const command of [tool, 'fake-bash-tool'])
    assert.deepEqual(run(command, ['a b', '', '*'], { env, input: 'in\n' }), ended(7, said))
})

test('`set -e`, `trap`, `kill -9 $$` and `exec` act in a Bash tool as in a script of its own', t => {
  const tool = join(folder(t), 'tool')
  fakeBashTool(
    tool,
    `set -e
[[ "$1" != die ]] || kill -9 $$
[[ "$1" != exec ]] || exec printf '%s' "\${@:2}"
trap 'printf "trap %s" "$?"' EXIT
(exit "$1")
echo 'not reached'
`,
  )
  assert.deepEqual(run(tool, ['die']), { status: null, signal: 'SIGKILL', stdout: '', stderr: '' })
  assert.deepEqual(run(tool, ['exec', 'a b']), ended(0, 'a b'))
  assert.deepEqual(run(tool, ['5']), ended(5, 'trap 5'))
})

test('a Node tool gets its arguments and stdin, finds itself, and ends with its own exit code', t => {
  const dir = folder(t)
  const tool = join(dir, 'fake-node-tool')
  fakeNodeTool(
    tool,
    `const { readFileSync } = require('node:fs')
process.stdout.write(JSON.stringify([process.argv.slice(1), __dirname, readFileSync(0, 'utf8')]))
process.exitCode = 7
`,
  )
  const env = { ...process.env, PATH: `${dir}:${process.env.PATH ?? ''}` }
  const { status, stdout } = run('fake-node-tool', ['a b', ''], { env, input: 'in' })
  assert.deepEqual([status, JSON.parse(stdout)], [7, [[tool, 'a b', ''], dir, 'in']])
})

test('a tool written again is replaced, whatever its kind, and no checked-in script changes', t => {
  const texts = () => readdirSync(SCRIPTS).map(f => [f, readFileSync(join(SCRIPTS, f), 'utf8')])
  const before = texts()
  const tool = join(folder(t), 'tool')
  fakeTool(tool, 'echo one\n')
  assert.equal(run(tool).stdout, 'one\n')
  fakeTool(tool, 'echo two\n')
  assert.equal(run(tool).stdout, 'two\n')
  fakeBashTool(tool, '[[ -n x ]] && echo bash\n')
  assert.equal(run(tool).stdout, 'bash\n')
  fakeNodeTool(tool, `console.log('three')\n`)
  assert.equal(run(tool).stdout, 'three\n')
  linkFakeTool(tool, 'wsl.sh')
  assert.equal(run(tool, ['-d', 'x', '--exec', 'printf', '<%s>', 'a b']).stdout, '<a b>')
  assert.deepEqual(texts(), before)
})

test('a script without its executable bit is named, and the tool stays as it was', t => {
  const tool = join(folder(t), 'tool')
  fakeTool(tool, 'echo one\n')
  assert.throws(
    () => linkFakeTool(tool, '../fake-tool.ts'),
    /fake-tool\.ts lost its executable bit/,
  )
  assert.equal(run(tool).stdout, 'one\n')
})
