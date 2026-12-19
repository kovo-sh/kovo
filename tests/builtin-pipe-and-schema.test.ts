import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  CODING_SWARM_HOST_BUILTINS,
  type CodingSwarmHostBuiltin,
  isCodingSwarmHostBuiltin,
  parseCodingSwarmCommand,
} from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  CODING_SWARM_TOOLS,
  type CodingSwarmToolHandlers,
  dispatchCodingSwarmBuiltin,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { KOVO_BOARD_USAGE } from '../src/server/engine/coding-swarm/worker-activity.ts'

const bashDescription = (): string =>
  CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function.description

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
  assert.match(toolsLine, /live HTTP goes through kovo-run/)
})

test('CodingSwarmHostBuiltin is closed: the guard admits exactly the served host builtins', () => {
  const served: readonly CodingSwarmHostBuiltin[] = ['kovo-run', 'kovo-board']
  assert.deepEqual([...CODING_SWARM_HOST_BUILTINS].sort(), [...served].sort())
  for (const name of served) assert.equal(isCodingSwarmHostBuiltin(name), true, name)
  // Retired transcript names, shell words and near-misses never narrow to a dispatchable builtin.
  for (const name of ['kovo-http', 'kovo-prove', 'bash', '', 'kovo-run ', 'KOVO-RUN', 'kovo'])
    assert.equal(isCodingSwarmHostBuiltin(name), false, JSON.stringify(name))
})

test('an execute parse carries the closed union; a transcript parse still reads retired names', () => {
  const executed = parseCodingSwarmCommand('kovo-board note hi', undefined, 'execute')
  assert.equal(executed.kind, 'builtin')
  if (executed.kind !== 'builtin') return
  const head: CodingSwarmHostBuiltin = executed.builtin // compile-time pin: no open string
  assert.equal(head, 'kovo-board')
  assert.equal(parseCodingSwarmCommand('kovo-http GET /', undefined, 'execute').kind, 'shell')
  const stored = parseCodingSwarmCommand('kovo-http GET /', undefined)
  assert.deepEqual(stored.kind === 'builtin' ? stored.builtin : stored.kind, 'kovo-http')
})

test('dispatchCodingSwarmBuiltin is exhaustive: a name outside the union is a contract violation', () => {
  const h: CodingSwarmToolHandlers = {
    kovoRun: async () => assert.fail('no kovo-run'),
    kovoBoard: () => assert.fail('no kovo-board'),
    shell: async () => assert.fail('never a shell fallback'),
    counter: () => {},
  }
  // @ts-expect-error a retired builtin name is not a CodingSwarmHostBuiltin
  assert.throws(() => dispatchCodingSwarmBuiltin('kovo-http', [], undefined, h), /host builtin/)
})

test('the bash schema states the runToolCallBatch contract once, as fact (no coaching)', () => {
  const lines = bashDescription().split('\n')
  const contract =
    'Several bash calls in one turn run concurrently; results return in call order. A kovo-run --prove call ' +
    'or a compound command invoking a host builtin runs alone, in call order.'
  assert.equal(lines.filter(line => line === contract).length, 1)
  for (const coaching of [
    /\bemit\b/i,
    /must not depend/,
    /in the next turn/,
    /\bUse kovo-run\b/,
    /read the spill/,
  ])
    assert.doesNotMatch(bashDescription(), coaching)
})

test('KOVO_BOARD_USAGE is factual command usage rendered once in the bash schema', () => {
  const forms = KOVO_BOARD_USAGE.split(' | ')
  assert.deepEqual(
    forms.map(f => f.split(' ').slice(0, 2).join(' ')),
    ['kovo-board note', 'kovo-board fact', 'kovo-board lead'],
  )
  assert.equal(
    bashDescription()
      .split('\n')
      .filter(l => l === `  ${KOVO_BOARD_USAGE}`).length,
    1,
  )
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
