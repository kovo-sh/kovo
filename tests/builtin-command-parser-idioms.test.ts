/**
 * Worker `bash` idioms around the host builtins: one plain builtin call (literal `kovo-board` prose, inert `cd` /
 * `set` / wrapper prefixes, `2>&1` / `2>/dev/null` words) is dispatched directly; every other command line that
 * invokes a builtin is a `relay` call the sandbox bash runs verbatim; a `kovo-run` argv reaches the one kovo-run
 * grammar verbatim through the shared builtin table (the same for a direct call and a relay frame).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { parseKovoRunCommand } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  type CodingSwarmSessionHandlers,
  type CodingSwarmToolOutput,
  dispatchCodingSwarmBuiltin,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

const parse = (command: string, stdin?: string) =>
  parseCodingSwarmCommand(command, stdin, 'execute')

/** The relay steps of a parse (fails the test when the call is not a `relay`). */
function relaySteps(command: string): (readonly [string, ...string[]])[] {
  const p = parse(command)
  if (p.kind !== 'relay') return assert.fail(`${command} => ${JSON.stringify(p)}`)
  assert.equal(p.command, command, 'the sandbox bash runs the command line verbatim')
  return p.steps.map(s => [s.builtin, ...s.argv] as const)
}

describe('kovo-board note|fact|lead tail is literal prose', () => {
  const cases: ReadonlyArray<readonly [string, readonly string[]]> = [
    ['kovo-board note a (b)', ['note', 'a', '(b)']],
    ['kovo-board note a -> b', ['note', 'a', '->', 'b']],
    [
      "kovo-board fact orders it's open (GET /orders/:id) -> 200 #12 R&D <x>",
      ['fact', 'orders', "it's", 'open', '(GET', '/orders/:id)', '->', '200', '#12', 'R&D', '<x>'],
    ],
    ['kovo-board note "needs $(owner) check" `x`', ['note', 'needs $(owner) check', '`x`']],
    [
      'kovo-board lead billing id (numeric) > guess',
      ['lead', 'billing', 'id', '(numeric)', '>', 'guess'],
    ],
    ['timeout 5 kovo-board note x (y)', ['note', 'x', '(y)']],
  ]
  for (const [command, argv] of cases) {
    it(command, () => {
      assert.deepEqual(parse(command), {
        kind: 'builtin',
        builtin: 'kovo-board',
        argv,
        stdin: undefined,
      })
    })
  }

  it('the prose ends at a list operator: the whole line is a relay call', () => {
    assert.deepEqual(relaySteps('kovo-board note a (b) -> c && kovo-run --prove x'), [
      ['kovo-board', 'note', 'a', '(b)', '->', 'c'],
      ['kovo-run', '--prove', 'x'],
    ])
  })

  it('a heredoc after the verb still supplies the board text', () => {
    assert.deepEqual(parse("kovo-board fact <<'EOF'\nit's (x)\nEOF"), {
      kind: 'builtin',
      builtin: 'kovo-board',
      argv: ['fact'],
      stdin: "it's (x)\n",
    })
  })

  it('prose never relaxes kovo-run or the board area word: real shell syntax goes to bash', () => {
    assert.equal(parse('kovo-run --hypothesis (x)').kind, 'relay')
    assert.equal(parse('kovo-board lead (a) b').kind, 'relay')
    assert.equal(parse('kovo-run --hypothesis "open').kind, 'error')
    assert.deepEqual(parse("echo it's (x)"), {
      kind: 'shell',
      command: "echo it's (x)",
      lineArgv: null,
    })
  })
})

describe('inert prefixes keep one builtin call direct', () => {
  it('a trailing `;` is a terminator', () => {
    assert.deepEqual(parse('kovo-run --help;'), {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--help'],
      stdin: undefined,
    })
  })

  it('peels leading `cd` / option-only `set` and `time -p` / `command` / `nohup` prefixes', () => {
    for (const command of [
      'cd /repo; set -euo pipefail; kovo-run --help',
      'set -o pipefail && time -p kovo-run --help',
      'command kovo-run --help',
      'nohup kovo-run --help',
    ]) {
      assert.deepEqual(
        parse(command),
        { kind: 'builtin', builtin: 'kovo-run', argv: ['--help'], stdin: undefined },
        command,
      )
    }
    assert.equal(parse('command -v kovo-run').kind, 'shell')
  })

  it('`2>&1` / `2>/dev/null` words are inert on a direct call (also on a heredoc opening line)', () => {
    const probe = '/kovo-scratch/probe.js'
    for (const command of [`kovo-run ${probe} 2>&1`, `kovo-run ${probe} 2>/dev/null`]) {
      assert.deepEqual(
        parse(command),
        { kind: 'builtin', builtin: 'kovo-run', argv: [probe], stdin: undefined },
        command,
      )
    }
    assert.deepEqual(parse("kovo-run --prove t <<'EOF' 2>&1\nreturn 1\nEOF"), {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--prove', 't'],
      stdin: 'return 1\n',
    })
  })
})

describe('compound builtin commands are relay calls the sandbox bash runs', () => {
  const probe = '/kovo-scratch/p.js'

  it('lists, pipes, redirections and substitutions keep every builtin invocation as a step', () => {
    assert.deepEqual(relaySteps('kovo-board note x; kovo-run --help && kovo-board fact y;'), [
      ['kovo-board', 'note', 'x'],
      ['kovo-run', '--help'],
      ['kovo-board', 'fact', 'y'],
    ])
    assert.deepEqual(relaySteps(`kovo-run ${probe} 2>&1 | head -n 20; kovo-board list | tail -5`), [
      ['kovo-run', probe],
      ['kovo-board', 'list'],
    ])
    assert.deepEqual(relaySteps(`cat x | kovo-run ${probe}`), [['kovo-run', probe]])
    assert.deepEqual(relaySteps('kovo-run --prove=tenancy --from r1 | jq .confirmed'), [
      ['kovo-run', '--prove=tenancy', '--from', 'r1'],
    ])
  })

  it('formerly refused shapes reach real bash instead of an exit=2 cage', () => {
    for (const command of [
      'kovo-board fact x; ls',
      'kovo-run --help; kovo-run $(id)',
      'kovo-board note x || kovo-run --help',
      'kovo-run --help &',
      'kovo-run --prove x\nkovo-run --prove y',
      `kovo-run ${probe} > /kovo-scratch/out.txt 2>&1`,
      `kovo-run ${probe} 2>&1 | jq . | head -5`,
      `kovo-run ${probe} |& head -n 5; kovo-board list`,
      "kovo-run --prove t <<'EOF' | jq .confirmed && kovo-board list\nreturn 1\nEOF",
    ])
      assert.ok(relaySteps(command).length > 0, command)
  })

  it('the stdin argument is not a parse error on a relay call (the shell handler owns it)', () => {
    assert.equal(parse('kovo-board note x && kovo-run --help', 'script').kind, 'relay')
  })
})

describe('kovo-run --prove argv (shared builtin table, no --compact dual path)', () => {
  const handlers = (reply: string, seen: string[][]): CodingSwarmSessionHandlers => ({
    kovoRun: async argv => {
      seen.push(argv)
      return { exitCode: 1, text: reply }
    },
    kovoBoard: () => assert.fail('no board call'),
    kovoGraph: () => assert.fail('no graph call'),
    shell: async () => assert.fail('a direct kovo-run call never reaches the shell'),
    endTask: summary => ({ exitCode: 0, text: summary }),
    counter: () => {},
  })
  const bash = (command: string, h: CodingSwarmSessionHandlers): Promise<CodingSwarmToolOutput> =>
    dispatchCodingSwarmToolCall(
      {
        id: 'c1',
        type: 'function',
        function: { name: 'bash', arguments: JSON.stringify({ command }) },
      },
      h,
    )

  it('a prove argv reaches the kovo-run grammar verbatim on a direct call and a relay frame', async () => {
    const command = "kovo-run --prove tenancy --compact --mode m <<'EOF'\nreturn 1\nEOF"
    assert.deepEqual(parse(command), {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--prove', 'tenancy', '--compact', '--mode', 'm'],
      stdin: 'return 1\n',
    })
    const seen: string[][] = []
    const reply = 'REJECTED [kernel_open] x tenancy/m r1'
    assert.deepEqual(await bash(command, handlers(reply, seen)), { exitCode: 1, text: reply })
    const relayed = await dispatchCodingSwarmBuiltin(
      'kovo-run',
      ['--prove', 'a', '--compact'],
      undefined,
      handlers(reply, seen),
      { kind: 'relayed' },
    )
    assert.deepEqual(relayed, { exitCode: 1, text: reply })
    assert.deepEqual(seen, [
      ['--prove', 'tenancy', '--compact', '--mode', 'm'],
      ['--prove', 'a', '--compact'],
    ])
    // The one grammar refuses the retired `--compact` flag fail-closed (a prove usage error, exit 2 at the worker).
    assert.match(
      String(parseKovoRunCommand(['--prove', 'a', '--compact'])),
      /unknown flag '--compact'/,
    )
  })

  it('explore runs keep the flag for the kovo-run grammar to reject', async () => {
    const seen: string[][] = []
    await bash('kovo-run --compact', handlers('usage', seen))
    assert.deepEqual(seen, [['--compact']])
  })
})
