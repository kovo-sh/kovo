import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  CODING_SWARM_TOOLS,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

const RELAYED = [
  "kovo-run <<'EOF' | jq '.status'\nconsole.log(1)\nEOF",
  'kovo-board list | rg foo',
  'kovo-run ...; rm -rf /',
  'kovo-run ... && id',
  'kovo-run ... || id',
  'kovo-run ... > /tmp/x',
  'kovo-run>/tmp/x',
  'kovo-run 2>/tmp/x',
  'kovo-run 2>&1 >/tmp/x',
  'kovo-run $(id)',
  'kovo-run$(id)',
  'kovo-run "$(id)"',
  'kovo-run "`id`"',
  'kovo-run --hypothesis <(id)',
  'kovo-run |& rg foo',
  'kovo-run | rg foo | jq .',
  'kovo-run | jq -f filter.jq',
  'kovo-run | tee output.txt',
]
for (const command of RELAYED) {
  test(`${JSON.stringify(command)} is a relay call the sandbox bash runs verbatim`, () => {
    const parsed = parseCodingSwarmCommand(command, undefined, 'execute')
    assert.equal(parsed.kind, 'relay', JSON.stringify(parsed))
    if (parsed.kind !== 'relay') return
    assert.equal(parsed.command, command)
    assert.ok(['kovo-run', 'kovo-board'].includes(parsed.steps[0].builtin))
  })
}

test('a pipe on the closing delimiter line never closes the heredoc (bash grammar): usage error', () => {
  const parsed = parseCodingSwarmCommand("kovo-run <<'EOF'\nx\nEOF | jq .", undefined, 'execute')
  assert.deepEqual(parsed, {
    kind: 'error',
    exit: 2,
    message: 'bash: unterminated heredoc (missing closing EOF line)',
  })
})

test('a piped builtin reaches the shell handler verbatim (never a host-side filter)', async () => {
  const command = "kovo-run <<'EOF' | rg -F 'literal; | >'\nscript\nEOF"
  const seen: unknown[] = []
  const out = await dispatchCodingSwarmToolCall(
    {
      id: 'test',
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
    {
      kovoRun: async () => assert.fail('the shell, not the tool call, invokes the builtin'),
      kovoBoard: () => assert.fail('unexpected board call'),
      shell: async (cmd, _argv, stdin, hostBuiltins) => {
        seen.push([cmd, stdin, hostBuiltins])
        return { exitCode: 0, text: 'filtered' }
      },
      counter: () => {},
    },
  )
  assert.deepEqual(out, { exitCode: 0, text: 'filtered' })
  assert.deepEqual(seen, [[command, undefined, 'relayed']])
})

test('the bash schema advertises the container analysis tools and live HTTP route', () => {
  const bash = CODING_SWARM_TOOLS.find(tool => tool.function.name === 'bash')
  assert.ok(bash)
  const toolsLine = bash.function.description
    .split('\n')
    .find(line => line.startsWith('Available container tools'))
  assert.ok(toolsLine)
  for (const tool of ['rg', 'jq', 'python3', 'ast-grep (sg)', 'opengrep']) {
    assert.ok(toolsLine.includes(tool), `missing ${tool}`)
  }
  assert.doesNotMatch(bash.function.description, /\/opt\/kovo-worker\/analyzers\/\S*\.ts/)
  assert.match(toolsLine, /curl and wget are absent in the --network none container/)
  assert.match(toolsLine, /Use kovo-run for all live HTTP/)
})

test('every advertised container tool is executed by the worker image final-stage smoke check', () => {
  const dockerfile = readFileSync(new URL('../worker/Dockerfile', import.meta.url), 'utf8')
  const finalStage = dockerfile.slice(dockerfile.lastIndexOf('\nFROM '))
  const smoke = finalStage.split(/\n(?=RUN )/).find(run => run.includes('opengrep --version'))
  assert.ok(smoke, 'final-stage smoke RUN not found')
  const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description
  const listed = /Available container tools: ([^.]+)\./.exec(bash)?.[1]
  assert.ok(listed, 'advertised container tool list not found')
  // `ast-grep (sg)` advertises the `sg` executable; every entry must be a bare executable name.
  const advertised = listed.split(', ').map(t => /\((\w+)\)$/.exec(t)?.[1] ?? t)
  assert.ok(
    advertised.every(t => /^[\w-]+$/.test(t)),
    advertised.join(','),
  )
  assert.ok(advertised.length >= 5, advertised.join(','))
  for (const tool of advertised)
    assert.match(
      smoke,
      new RegExp(`(^|[\\s&])${tool} --version >/dev/null`),
      `${tool} is not version-checked`,
    )
})
