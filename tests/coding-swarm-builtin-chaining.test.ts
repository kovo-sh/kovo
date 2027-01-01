/**
 * Swarm builtin lexer pins:
 *   - prose parentheses and `->` inside a quoted `kovo-board note|fact|lead` argument are literal words;
 *   - a compound line invoking host builtins (`kovo-board note "..." && kovo-run --prove ...`) is one `relay` call the
 *     shell handler runs verbatim in the sandbox bash (its shims reach the host builtins); it and every prove run alone;
 *   - `KOVO_BOARD_USAGE` is the one copy of the `kovo-board` forms: schema line and usage error both render it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
// kovo-board-command is imported FIRST on purpose: the reverse import (tool-surface -> kovo-board-command) must not cycle.
import {
  KOVO_BOARD_USAGE,
  runKovoBoardCommand,
} from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { boardLeadHost, factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import {
  CODING_SWARM_TOOLS,
  codingSwarmCallScheduling,
  dispatchCodingSwarmToolCall,
  shellTimeoutMsOf,
  type CodingSwarmSessionHandlers,
  type CodingSwarmToolOutput,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

import {
  DEFAULT_SHELL_TIMEOUT_MS,
  MAX_SHELL_TIMEOUT_MS,
} from '../src/server/core/budgets/run-safety-budgets-shell.ts'

const parse = (command: string, stdin?: string) =>
  parseCodingSwarmCommand(command, stdin, 'execute')

const bashCall = (command: string) => ({
  id: 'c1',
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

describe('prose inside quoted kovo-board arguments is literal', () => {
  const cases: ReadonlyArray<readonly [string, readonly string[]]> = [
    [
      'kovo-board note "orders (GET /orders/:id) -> 200 for tenant b"',
      ['note', 'orders (GET /orders/:id) -> 200 for tenant b'],
    ],
    [
      "kovo-board fact 'write (PATCH) -> 403 (expected)'",
      ['fact', 'write (PATCH) -> 403 (expected)'],
    ],
    [
      'kovo-board lead billing "invoice id (numeric) -> try sibling"',
      ['lead', 'billing', 'invoice id (numeric) -> try sibling'],
    ],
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

  it('unquoted parentheses and `->` in board text are literal prose too (no shell reads board text)', () => {
    for (const command of ['kovo-board note a (b)', 'kovo-board note a -> b'])
      assert.equal(parse(command).kind, 'builtin', command)
  })
})

describe('compound builtin command lines are relay calls', () => {
  it('a board note followed by a prove keeps both visible steps; the line runs verbatim', () => {
    const command =
      'kovo-board note "about to prove (orders) -> b" && kovo-run --prove cross_tenant_read'
    assert.deepEqual(parse(command), {
      kind: 'relay',
      command,
      steps: [
        { builtin: 'kovo-board', argv: ['note', 'about to prove (orders) -> b'], stdin: undefined },
        { builtin: 'kovo-run', argv: ['--prove', 'cross_tenant_read'], stdin: undefined },
      ],
      lineArgv: [
        ...['kovo-board', 'note', 'about to prove (orders) -> b', '&&'],
        ...['kovo-run', '--prove', 'cross_tenant_read'],
      ],
    })
  })

  it('heredocs, non-builtin steps, substitutions and `||` are bash syntax, never an exit=2 cage', () => {
    for (const command of [
      "cd /repo && kovo-run <<'EOF' && kovo-board fact done && kovo-board note x\nconsole.log(1)\nEOF",
      'kovo-board note "x" && ls && kovo-run --prove a',
      'id && kovo-run --prove a',
      'kovo-board note x && kovo-run $(id)',
      'kovo-board note x && kovo-run > /tmp/out',
      'kovo-board note x && (kovo-run --prove a)',
      'kovo-board note x || kovo-run --prove a',
      'kovo-board note x; ls',
      'kovo-board note x && kovo-run --prove a | rg ok | wc -l',
    ]) {
      const p = parse(command)
      assert.equal(p.kind, 'relay', `${command} => ${JSON.stringify(p)}`)
    }
  })

  it('a compound line without any host builtin is ordinary shell', () => {
    assert.deepEqual(parse('rg -n x src && sed -n "1,5p" f'), {
      kind: 'shell',
      command: 'rg -n x src && sed -n "1,5p" f',
      lineArgv: ['rg', '-n', 'x', 'src', '&&', 'sed', '-n', '1,5p', 'f'],
    })
  })
})

describe('relay dispatch and scheduling', () => {
  function handlers(): { h: CodingSwarmSessionHandlers; shells: unknown[][] } {
    const shells: unknown[][] = []
    const h: CodingSwarmSessionHandlers = {
      kovoRun: async argv => ({ exitCode: 0, text: `kovo-run ${argv.join(' ')}` }),
      kovoBoard: argv => ({ exitCode: 0, text: `kovo-board ${argv.join(' ')}` }),
      kovoGraph: argv => ({ exitCode: 0, text: `kovo-graph ${argv.join(' ')}` }),
      shell: async (command, argv, stdin, hostBuiltins) => {
        shells.push([command, argv, stdin, hostBuiltins])
        return { exitCode: 0, text: 'shell ran' } satisfies CodingSwarmToolOutput
      },
      endTask: summary => ({ exitCode: 0, text: summary }),
      counter: () => undefined,
    }
    return { h, shells }
  }

  it('a relay call reaches the shell handler verbatim, flagged `relayed`; plain shell is `none`', async () => {
    const { h, shells } = handlers()
    const relay = 'kovo-board note x && kovo-run --prove a | jq .confirmed'
    assert.deepEqual(await dispatchCodingSwarmToolCall(bashCall(relay), h), {
      exitCode: 0,
      text: 'shell ran',
    })
    await dispatchCodingSwarmToolCall(bashCall('ls -la'), h)
    assert.deepEqual(shells, [
      [
        relay,
        ['kovo-board', 'note', 'x', '&&', 'kovo-run', '--prove', 'a', '|', 'jq', '.confirmed'],
        undefined,
        'relayed',
      ],
      ['ls -la', ['ls', '-la'], undefined, 'none'],
    ])
  })

  it('one plain builtin call is served directly, never through the shell', async () => {
    const { h, shells } = handlers()
    assert.deepEqual(await dispatchCodingSwarmToolCall(bashCall('kovo-board note x'), h), {
      exitCode: 0,
      text: 'kovo-board note x',
    })
    assert.deepEqual(shells, [])
  })

  it('a relay call and a prove run alone; a direct explore and plain shell may overlap', () => {
    for (const command of [
      'kovo-board note x && kovo-run --prove a',
      'kovo-board note x && kovo-board fact y',
      'kovo-run /kovo-scratch/a.js | head -n 2',
      "kovo-run --prove a <<'EOF'\nreturn 1\nEOF",
    ])
      assert.equal(codingSwarmCallScheduling(bashCall(command)), 'ordered', command)
    for (const command of [
      "kovo-run <<'EOF'\nreturn 1\nEOF",
      'kovo-board list',
      'rg -n x src | head',
    ])
      assert.equal(codingSwarmCallScheduling(bashCall(command)), 'concurrent', command)
  })
})

describe('a relayed kovo-run (explore or inline kovo.probe) gets the registered shell deadline (pmr-0a18f7a0b6cc)', () => {
  async function timeoutClassOf(command: string): Promise<unknown> {
    let seen: unknown = 'not_relayed'
    const h: CodingSwarmSessionHandlers = {
      kovoRun: async () => ({ exitCode: 0, text: '' }),
      kovoBoard: () => ({ exitCode: 0, text: '' }),
      kovoGraph: () => ({ exitCode: 0, text: '' }),
      shell: async (_command, _argv, _stdin, _hostBuiltins, timeout) => {
        seen = timeout
        return { exitCode: 0, text: '' }
      },
      endTask: summary => ({ exitCode: 0, text: summary }),
      counter: () => undefined,
    }
    await dispatchCodingSwarmToolCall(bashCall(command), h)
    return seen
  }
  const prove = "await kovo.probe(() => kovo.users.anon.fetch('/x'))"

  it('heredoc / -e scripts calling kovo.probe in a compound command match the --prove form', async () => {
    for (const command of [
      `kovo-run <<'EOF' | jq .confirmed\n${prove}\nEOF`,
      `cd /repo && kovo-run <<'EOF' && echo done\n${prove}\nEOF`,
      `kovo-run -e "${prove}" | head -n 5`,
      'kovo-run --prove a | jq .confirmed',
    ]) {
      assert.equal(await timeoutClassOf(command), 'relayed_kovo_run', command)
      assert.equal(codingSwarmCallScheduling(bashCall(command)), 'ordered', command)
    }
  })

  it('a relayed explore kovo-run | jq gets the registered shell ceiling (clamped to the deadline)', async () => {
    for (const command of [
      "kovo-run <<'EOF' | jq .\nconsole.log(1)\nEOF",
      'kovo-run -e "console.log(1)" | head -n 5',
    ]) {
      const timeout = await timeoutClassOf(command)
      assert.equal(timeout, 'relayed_kovo_run', command)
      const now = 1_000_000
      assert.equal(shellTimeoutMsOf('relayed_kovo_run', undefined, now), MAX_SHELL_TIMEOUT_MS)
      assert.equal(shellTimeoutMsOf('relayed_kovo_run', now + 70_000, now), 70_000)
    }
  })

  it('a relay of kovo-board steps only and a plain shell keep the default deadline', async () => {
    for (const command of ['kovo-board list | head -n 5', 'ls | wc -l']) {
      assert.equal(await timeoutClassOf(command), 'default', command)
      assert.equal(shellTimeoutMsOf('default', undefined, 0), DEFAULT_SHELL_TIMEOUT_MS)
    }
  })
})

describe('KOVO_BOARD_USAGE is the single kovo-board usage copy', () => {
  it('the bash schema line and the usage error both render it', () => {
    const description = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function
      .description
    assert.equal(description.split('\n').filter(line => line === `  ${KOVO_BOARD_USAGE}`).length, 1)
    const r = runKovoBoardCommand(
      new SwarmBoard(() => undefined),
      'w1',
      ['list'],
      undefined,
      new SourceRouteSink(),
      boardLeadHost(),
    )
    assert.deepEqual(r, { exitCode: 2, text: `usage: ${KOVO_BOARD_USAGE}` })
  })

  it('names exactly the verbs the board command accepts, the retired note left out', () => {
    const verbs = [...KOVO_BOARD_USAGE.matchAll(/kovo-board (\w+)/g)].map(m => m[1])
    assert.deepEqual(verbs, [
      'fact',
      'lead',
      'leads',
      'open',
      'claim',
      'release',
      'attach',
      'acquit',
      'route',
    ])
    const { board } = factBoundBoard()
    for (const argv of [
      ['fact', '--basis', 'source_only', 'b'],
      ['lead', 'orders', '--route', 'GET /orders', 'c'],
    ])
      assert.equal(
        runKovoBoardCommand(board, 'w1', argv, undefined, new SourceRouteSink(), boardLeadHost())
          .exitCode,
        0,
        argv.join(' '),
      )
  })
})
