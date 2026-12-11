/**
 * Swarm builtin lexer pins:
 *   - prose parentheses and `->` inside a quoted `kovo-board note|fact|lead` argument are literal words;
 *   - a sequential `&&` list of host builtins only (`kovo-board note "..." && kovo-run --prove ...`) parses as one
 *     `builtin_chain` the host runs step by step, stopping at the first non-zero exit;
 *   - a chain with any non-builtin command, a substitution, or the ambiguous `stdin` argument is refused (exit 2);
 *   - `KOVO_BOARD_USAGE` is the one copy of the `kovo-board` forms: schema line and usage error both render it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
// worker-activity is imported FIRST on purpose: the reverse import (tool-surface -> worker-activity) must not cycle.
import {
  KOVO_BOARD_USAGE,
  runKovoBoardCommand,
} from '../src/server/engine/coding-swarm/worker-activity.ts'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import {
  CODING_SWARM_TOOLS,
  codingSwarmCallScheduling,
  dispatchCodingSwarmToolCall,
  type CodingSwarmToolHandlers,
  type CodingSwarmToolOutput,
} from '../src/server/engine/coding-swarm/tool-surface.ts'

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

describe('sequential && chains of pure host builtins', () => {
  it('splits a board note followed by a prove into ordered steps', () => {
    assert.deepEqual(
      parse('kovo-board note "about to prove (orders) -> b" && kovo-run --prove cross_tenant_read'),
      {
        kind: 'builtin_chain',
        steps: [
          {
            builtin: 'kovo-board',
            argv: ['note', 'about to prove (orders) -> b'],
            stdin: undefined,
          },
          { builtin: 'kovo-run', argv: ['--prove', 'cross_tenant_read'], stdin: undefined },
        ],
      },
    )
  })

  it('peels leading `cd`, keeps per-step heredocs, and accepts three steps', () => {
    const p = parse(
      "cd /repo && kovo-run <<'EOF' && kovo-board fact done && kovo-board note x\nconsole.log(1)\nEOF",
    )
    assert.equal(p.kind, 'builtin_chain', JSON.stringify(p))
    if (p.kind !== 'builtin_chain') return
    assert.deepEqual(
      p.steps.map(s => [s.builtin, s.argv, s.stdin]),
      [
        ['kovo-run', [], 'console.log(1)\n'],
        ['kovo-board', ['fact', 'done'], undefined],
        ['kovo-board', ['note', 'x'], undefined],
      ],
    )
  })

  const refused = [
    'kovo-board note "x" && rm -rf /',
    'kovo-board note "x" && ls && kovo-run --prove a',
    'id && kovo-run --prove a',
    'kovo-board note x && kovo-run $(id)',
    'kovo-board note x && kovo-run > /tmp/out',
    'kovo-board note x && (kovo-run --prove a)',
    'kovo-board note x && kovo-run "`id`"',
    'kovo-board note x || kovo-run --prove a',
    'kovo-board note x; ls',
    'kovo-board note x && kovo-run --prove a | rg ok | wc -l',
    'kovo-board note x &&',
  ]
  for (const command of refused) {
    it(`refuses ${JSON.stringify(command)}`, () => {
      const p = parse(command)
      assert.equal(p.kind, 'error', JSON.stringify(p))
      if (p.kind === 'error') assert.equal(p.exit, 2)
    })
  }

  it('refuses the ambiguous `stdin` argument on a chain', () => {
    const p = parse('kovo-board note x && kovo-run', 'console.log(1)')
    assert.equal(p.kind, 'error')
    if (p.kind === 'error') assert.match(p.message, /stdin/)
  })

  it('a chain without any host builtin is ordinary shell', () => {
    assert.deepEqual(parse('rg -n x src && sed -n "1,5p" f'), {
      kind: 'shell',
      command: 'rg -n x src && sed -n "1,5p" f',
    })
  })
})

describe('chain execution and scheduling', () => {
  function handlers(exits: Record<string, number>): {
    h: CodingSwarmToolHandlers
    calls: string[]
  } {
    const calls: string[] = []
    const out = (name: string, argv: readonly string[]): CodingSwarmToolOutput => {
      calls.push(`${name} ${argv.join(' ')}`)
      return { exitCode: exits[name] ?? 0, text: `${name} ok\n` }
    }
    const h: CodingSwarmToolHandlers = {
      kovoRun: async argv => out('kovo-run', argv),
      kovoBoard: argv => out('kovo-board', argv),
      shell: async () => assert.fail('a builtin chain never reaches the shell'),
      pipeBuiltin: async () => assert.fail('a builtin chain is never piped'),
      counter: () => undefined,
    }
    return { h, calls }
  }

  it('runs every step in order when each exits 0', async () => {
    const { h, calls } = handlers({})
    const r = await dispatchCodingSwarmToolCall(
      bashCall('kovo-board note x && kovo-run --prove a'),
      h,
    )
    assert.deepEqual(r, { exitCode: 0, text: 'kovo-board ok\nkovo-run ok' })
    assert.deepEqual(calls, ['kovo-board note x', 'kovo-run --prove a'])
  })

  it('stops at the first non-zero exit (&& semantics)', async () => {
    const { h, calls } = handlers({ 'kovo-run': 3 })
    const r = await dispatchCodingSwarmToolCall(
      bashCall('kovo-run --prove a && kovo-board note done'),
      h,
    )
    assert.deepEqual(r, { exitCode: 3, text: 'kovo-run ok' })
    assert.deepEqual(calls, ['kovo-run --prove a'])
  })

  it('a chain holding a prove runs alone; a board-only chain may overlap', () => {
    assert.equal(
      codingSwarmCallScheduling(bashCall('kovo-board note x && kovo-run --prove a')),
      'ordered',
    )
    assert.equal(
      codingSwarmCallScheduling(bashCall('kovo-board note x && kovo-board fact y')),
      'concurrent',
    )
  })

  it('each chain step runs through its own filter; a piped chain is ordered; pipefail stops the chain', async () => {
    const piped: string[] = []
    const { h, calls } = handlers({ 'kovo-run': 4 })
    h.pipeBuiltin = async (output, argv) => {
      piped.push(`${argv.join(' ')} <- ${output.trim()}`)
      return { exitCode: 0, text: `[${argv[0]}] ${output}` }
    }
    const command =
      'kovo-board list | tail -n 1; kovo-run /kovo-scratch/a.js | head -n 2; kovo-board list'
    assert.equal(codingSwarmCallScheduling(bashCall(command)), 'ordered')
    const r = await dispatchCodingSwarmToolCall(bashCall(command), h)
    assert.deepEqual(calls, ['kovo-board list', 'kovo-run /kovo-scratch/a.js'])
    assert.deepEqual(piped, ['tail -n 1 <- kovo-board ok', 'head -n 2 <- kovo-run ok'])
    assert.equal(r.exitCode, 4)
    assert.equal(
      r.text,
      '[tail] kovo-board ok\n[head] kovo-run ok\n' +
        '[pipefail] kovo-run exited 4; its full output is in last-run.out',
    )
  })
})

describe('KOVO_BOARD_USAGE is the single kovo-board usage copy', () => {
  it('the bash schema line and the usage error both render it', () => {
    const description = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')!.function
      .description
    assert.equal(description.split('\n').filter(line => line === `  ${KOVO_BOARD_USAGE}`).length, 1)
    const r = runKovoBoardCommand(new SwarmBoard(() => undefined), 'w1', ['list'], undefined)
    assert.deepEqual(r, { exitCode: 2, text: `usage: ${KOVO_BOARD_USAGE}` })
  })

  it('names exactly the verbs the board command accepts, note included', () => {
    const verbs = [...KOVO_BOARD_USAGE.matchAll(/kovo-board (\w+)/g)].map(m => m[1])
    assert.deepEqual(verbs, ['note', 'fact', 'lead'])
    const { board } = factBoundBoard()
    for (const argv of [
      ['note', 'a'],
      ['fact', 'b'],
      ['lead', 'orders', 'c'],
    ])
      assert.equal(runKovoBoardCommand(board, 'w1', argv, undefined).exitCode, 0, argv.join(' '))
  })
})
