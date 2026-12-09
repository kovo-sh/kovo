import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
  type CodingSwarmToolHandlers,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

test('accepts a jq pipe on either heredoc boundary', () => {
  const script = "console.log('status')\n"
  for (const command of [
    `kovo-run <<'EOF'\n${script}EOF | jq '.status'`,
    `kovo-run <<'EOF' | jq '.status'\n${script}EOF`,
  ]) {
    const parsed = parseCodingSwarmCommand(command, undefined)
    assert.equal(parsed.kind, 'builtin')
    assert.equal(parsed.stdin, script)
    assert.equal(parsed.pipeTail, "jq '.status'")
  }
})

test('accepts a single rg filter and preserves the builtin arguments', () => {
  const parsed = parseCodingSwarmCommand('kovo-board list | rg foo', undefined)
  assert.equal(parsed.kind, 'builtin')
  assert.deepEqual(parsed.argv, ['list'])
  assert.equal(parsed.pipeTail, 'rg foo')
})

for (const command of [
  'kovo-run ...; rm -rf /',
  'kovo-run ... && id',
  'kovo-run ... || id',
  'kovo-run ... > /tmp/x',
  'kovo-run>/tmp/x',
  'kovo-run 2>&1',
  'kovo-run $(id)',
  'kovo-run$(id)',
  'kovo-run "$(id)"',
  'kovo-run "`id`"',
  'kovo-run --hypothesis <(id)',
  'kovo-run |& rg foo',
  'kovo-run | rg foo > /tmp/x',
  'kovo-run | rg "$(id)"',
  'kovo-run | rg foo; id',
  'kovo-run | rg foo | jq .',
  'kovo-run | rg --pre=helper foo',
  'kovo-run | rg -iz foo',
  'kovo-run | jq -f filter.jq',
  'kovo-run | jq . input.json',
  'kovo-run | tee output.txt',
  "kovo-run <<'EOF'\nconsole.log(1)\nEOF | jq .\nid",
]) {
  test(`rejects ${JSON.stringify(command)} with exit 2`, () => {
    const parsed = parseCodingSwarmCommand(command, undefined)
    assert.equal(parsed.kind, 'error')
    assert.equal(parsed.exit, 2)
  })
}

const bashCall = (command: string, h: CodingSwarmToolHandlers) =>
  dispatchCodingSwarmToolCall(
    {
      id: 'test',
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
    h,
  )

test('dispatches the builtin first and passes its exact output to the sandbox filter', async () => {
  const input = "single ' quote, $(printf expanded), \\c, and NUL:\0\nlast line"
  const output = await bashCall("kovo-run <<'EOF'\nscript\nEOF | rg -F 'literal; | >'", {
    async kovoRun(argv, stdin) {
      assert.deepEqual(argv, [])
      assert.equal(stdin, 'script\n')
      return { exitCode: 0, text: input }
    },
    kovoBoard: () => assert.fail('unexpected board call'),
    async shell(command, argv, stdin) {
      assert.deepEqual(argv, ['rg'])
      assert.equal(stdin, undefined)
      const shim = 'rg() { [[ "$*" == "--no-config -F -- literal; | >" ]] || return 42; cat; }'
      const child = spawnSync('bash', ['-c', `${shim}\n${command}`], {
        encoding: 'utf8',
        timeout: 1_000,
      })
      assert.ifError(child.error)
      assert.equal(child.stderr, '')
      return { exitCode: child.status!, text: child.stdout }
    },
    counter: () => {},
  })
  assert.deepEqual(output, { exitCode: 0, text: input })
})

test('preserves builtin errors without invoking the filter', async () => {
  const failure = { exitCode: 2, text: 'builtin usage error' }
  assert.deepEqual(
    await bashCall('kovo-board list | rg foo', {
      kovoRun: async () => assert.fail('unexpected run call'),
      kovoBoard: () => failure,
      shell: async () => assert.fail('unexpected filter call'),
      counter: () => {},
    }),
    failure,
  )
})

test('the bash schema advertises the container analysis tools and live HTTP route', () => {
  const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
  assert.ok(bash)
  const toolsLine = bash.function.description
    .split('\n')
    .find(line => line.startsWith('Available container tools'))
  assert.ok(toolsLine)
  for (const tool of [
    'rg',
    'jq',
    'python3',
    'ast-grep (sg)',
    'opengrep',
    '/opt/kovo-worker/analyzers/call-graph.ts',
  ]) {
    assert.ok(toolsLine.includes(tool), `missing ${tool}`)
  }
  assert.match(toolsLine, /curl and wget are absent in the --network none container/)
  assert.match(toolsLine, /Use kovo-run for all live HTTP/)
})
