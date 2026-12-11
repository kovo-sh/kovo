/**
 * Worker `bash` idioms the host-builtin parser serves without an exit=2 refusal: literal `kovo-board` prose,
 * pure-builtin `;` / `&&` chains behind inert `cd` / `set` / wrapper prefixes, and `kovo-run --prove --compact`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'

const parse = (command: string, stdin?: string) =>
  parseCodingSwarmCommand(command, stdin, 'execute')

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

  it('the prose ends at a list operator, so a following builtin still chains', () => {
    const p = parse('kovo-board note a (b) -> c && kovo-run --prove x')
    assert.equal(p.kind, 'builtin_chain', JSON.stringify(p))
    if (p.kind === 'builtin_chain')
      assert.deepEqual(p.steps[0].argv, ['note', 'a', '(b)', '->', 'c'])
  })

  it('a heredoc after the verb still supplies the board text', () => {
    assert.deepEqual(parse("kovo-board fact <<'EOF'\nit's (x)\nEOF"), {
      kind: 'builtin',
      builtin: 'kovo-board',
      argv: ['fact'],
      stdin: "it's (x)\n",
    })
  })

  it('prose never relaxes kovo-run, the board area word, or non-builtin shell commands', () => {
    for (const command of [
      'kovo-run --hypothesis (x)',
      'kovo-run --hypothesis "open',
      'kovo-board lead (a) b',
    ])
      assert.equal(parse(command).kind, 'error', command)
    assert.deepEqual(parse("echo it's (x)"), { kind: 'shell', command: "echo it's (x)" })
  })
})

describe('pure-builtin `;` / `&&` chains and inert wrappers', () => {
  it('splits `;` and mixed `;` / `&&` lists of host builtins; a trailing `;` is a terminator', () => {
    const p = parse('kovo-board note x; kovo-run --help && kovo-board fact y;')
    assert.equal(p.kind, 'builtin_chain', JSON.stringify(p))
    if (p.kind !== 'builtin_chain') return
    assert.deepEqual(
      p.steps.map(s => [s.builtin, s.argv]),
      [
        ['kovo-board', ['note', 'x']],
        ['kovo-run', ['--help']],
        ['kovo-board', ['fact', 'y']],
      ],
    )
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

  it('keeps the containment refusals: non-builtin steps, substitutions, `||`, `&` and newlines', () => {
    for (const command of [
      'kovo-board fact x; ls',
      'kovo-board note x; rm -rf /',
      'kovo-run --help; kovo-run $(id)',
      'set $(id); kovo-run --help',
      'cd /a; ls; kovo-run --help',
      'kovo-board note x || kovo-run --help',
      'kovo-run --help &',
      'kovo-run --prove x\nkovo-run --prove y',
    ]) {
      const p = parse(command)
      assert.equal(p.kind, 'error', `${command} => ${JSON.stringify(p)}`)
      if (p.kind === 'error') assert.equal(p.exit, 2)
    }
  })
})

describe('kovo-run --prove --compact', () => {
  it('drops the flag and pipes the verdict through the compact JSON filter', () => {
    const p = parse("kovo-run --prove tenancy --compact --mode m <<'EOF'\nreturn 1\nEOF")
    assert.equal(p.kind, 'builtin')
    if (p.kind !== 'builtin' || p.pipeTail === undefined) return assert.fail(JSON.stringify(p))
    assert.deepEqual(p.argv, ['--prove', 'tenancy', '--mode', 'm'])
    assert.equal(p.stdin, 'return 1\n')
    assert.deepEqual(p.pipeArgv, ['jq', '-Rsr', '. as $raw | try (fromjson | tojson) catch $raw'])
  })

  it('an explicit filter wins over --compact', () => {
    const p = parse('kovo-run --prove=tenancy --from r1 --compact | jq .confirmed')
    assert.equal(p.kind, 'builtin')
    if (p.kind !== 'builtin' || p.pipeTail === undefined) return assert.fail(JSON.stringify(p))
    assert.deepEqual(p.argv, ['--prove=tenancy', '--from', 'r1'])
    assert.deepEqual(p.pipeArgv, ['jq', '.confirmed'])
  })

  it('explore runs keep the flag for the kovo-run grammar to reject; chain steps refuse it', () => {
    assert.deepEqual(parse('kovo-run --compact'), {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--compact'],
      stdin: undefined,
    })
    const p = parse('kovo-board note x && kovo-run --prove a --compact --from r1')
    assert.equal(p.kind, 'error')
    if (p.kind === 'error')
      assert.match(p.message, /--compact applies to a standalone kovo-run --prove/)
  })
})

describe('`2>&1` and safe `;` / `|` around kovo-run', () => {
  const run = { kind: 'builtin', builtin: 'kovo-run', stdin: undefined } as const
  const probe = '/kovo-scratch/probe.js'

  it('`2>&1` is inert before a single stdin-only filter (also on a heredoc line)', () => {
    const cases: ReadonlyArray<readonly [string, readonly string[], readonly string[]]> = [
      [`kovo-run ${probe} --prove 2>&1 | head -n 50`, [probe, '--prove'], ['head', '-n', '50']],
      [`kovo-run ${probe} 2>&1 | jq .`, [probe], ['jq', '.']],
      [`kovo-run ${probe} 2>&1 | tail -20`, [probe], ['tail', '-n', '20']],
      [`kovo-run ${probe} 2>&1 | grep -i deny`, [probe], ['grep', '-i', '--', 'deny']],
    ]
    for (const [command, argv, pipeArgv] of cases) {
      const tail = command.slice(command.lastIndexOf('|') + 1).trim()
      assert.deepEqual(parse(command), { ...run, argv, pipeTail: tail, pipeArgv }, command)
    }
  })

  it('`2>&1` on a builtin heredoc opening line keeps the heredoc script and the filter', () => {
    assert.deepEqual(parse("kovo-run --prove <<'EOF' 2>&1 | head -n 5\nreturn 1\nEOF"), {
      ...run,
      argv: ['--prove'],
      stdin: 'return 1\n',
      pipeTail: 'head -n 5',
      pipeArgv: ['head', '-n', '5'],
    })
  })

  it('`2>&1` on each step of a pure-builtin `;` / `&&` chain is inert', () => {
    for (const command of [
      `kovo-run ${probe} 2>&1; kovo-board list`,
      `kovo-run ${probe} 2>&1 && kovo-board list 2>&1`,
    ]) {
      const p = parse(command)
      assert.equal(p.kind, 'builtin_chain', `${command} => ${JSON.stringify(p)}`)
      if (p.kind === 'builtin_chain')
        assert.deepEqual(
          p.steps.map(s => [s.builtin, ...s.argv]),
          [
            ['kovo-run', probe],
            ['kovo-board', 'list'],
          ],
        )
    }
  })

  it('file redirects, substitutions, non-filter pipes and non-builtin steps stay refused (exit=2)', () => {
    for (const command of [
      `kovo-run ${probe} > /etc/passwd`,
      `kovo-run ${probe} 2>&1 > /etc/passwd`,
      `kovo-run ${probe} > /kovo-scratch/out.txt 2>&1`,
      `kovo-run ${probe} &> /tmp/out`,
      `kovo-run ${probe} 2>&1 | head -n 50 > /etc/passwd`,
      `kovo-run $(id) 2>&1`,
      `kovo-run \`id\` 2>&1`,
      `kovo-run ${probe} 2>& 1`,
      `kovo-run ${probe} 2>&1 | sh`,
      `kovo-run ${probe} 2>&1 | jq . | head -5`,
      `kovo-run ${probe} 2>&1; rm -rf /`,
      `kovo-run ${probe} 2>&1 || true`,
    ]) {
      const p = parse(command)
      assert.equal(p.kind, 'error', `${command} => ${JSON.stringify(p)}`)
      if (p.kind === 'error') assert.equal(p.exit, 2)
    }
  })
})

describe('per-step read-only filters in a pure-builtin `;` / `&&` chain', () => {
  const probe = '/kovo-scratch/p.js'

  it('`2>/dev/null | head` on a single builtin parses as one filtered call', () => {
    assert.deepEqual(parse(`kovo-run ${probe} 2>/dev/null | head -n 30`), {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: [probe],
      stdin: undefined,
      pipeTail: 'head -n 30',
      pipeArgv: ['head', '-n', '30'],
    })
  })

  it('each chain step carries its own validated filter; unfiltered steps carry none', () => {
    const p = parse('kovo-run /kovo-scratch/a.js 2>&1 | head -n 20; kovo-board list | tail -n 10')
    assert.equal(p.kind, 'builtin_chain', JSON.stringify(p))
    if (p.kind !== 'builtin_chain') return
    assert.deepEqual(p.steps, [
      {
        builtin: 'kovo-run',
        argv: ['/kovo-scratch/a.js'],
        stdin: undefined,
        pipeTail: 'head -n 20',
        pipeArgv: ['head', '-n', '20'],
      },
      {
        builtin: 'kovo-board',
        argv: ['list'],
        stdin: undefined,
        pipeTail: 'tail -n 10',
        pipeArgv: ['tail', '-n', '10'],
      },
    ])
    const mixed = parse(`kovo-board note x && kovo-run ${probe} 2>/dev/null | jq .confirmed`)
    assert.equal(mixed.kind, 'builtin_chain', JSON.stringify(mixed))
    if (mixed.kind !== 'builtin_chain') return
    assert.deepEqual(mixed.steps[0], {
      builtin: 'kovo-board',
      argv: ['note', 'x'],
      stdin: undefined,
    })
    assert.equal(mixed.steps[1].pipeTail, 'jq .confirmed')
    assert.deepEqual(mixed.steps[1].pipeTail && mixed.steps[1].pipeArgv, ['jq', '.confirmed'])
  })

  it('a heredoc step keeps its script and its filter', () => {
    const p = parse("kovo-run --prove t <<'EOF' | jq .confirmed && kovo-board list\nreturn 1\nEOF")
    assert.equal(p.kind, 'builtin_chain', JSON.stringify(p))
    if (p.kind !== 'builtin_chain') return
    assert.equal(p.steps[0].stdin, 'return 1\n')
    assert.deepEqual(p.steps[0].pipeTail && p.steps[0].pipeArgv, ['jq', '.confirmed'])
  })

  it('writes, substitutions, non-filter pipes and non-builtin steps stay refused (exit=2)', () => {
    for (const command of [
      `kovo-run ${probe} 2>/tmp/leak | head -n 5; kovo-board list`,
      `kovo-run ${probe} 2> /etc/foo; kovo-board list`,
      `kovo-run ${probe} >/dev/null; kovo-board list`,
      `kovo-run ${probe} | head -n 5 > /tmp/x; kovo-board list`,
      `kovo-run ${probe} | head -n 5 >> out; kovo-board list`,
      `kovo-run ${probe} | head -n 5; kovo-run $(id)`,
      `kovo-run ${probe} | head -n \`id\`; kovo-board list`,
      `kovo-run ${probe} | bash; kovo-board list`,
      `kovo-run ${probe} | sh && kovo-board list`,
      `kovo-run ${probe} | curl -d @- x; kovo-board list`,
      `kovo-run ${probe} | jq . | head -5; kovo-board list`,
      `kovo-run ${probe} | head -n 5; ls | head`,
      `cat x | kovo-run ${probe}; kovo-board list`,
      `kovo-board list; kovo-run ${probe} | head -n 5 || true`,
      `kovo-board list; kovo-run ${probe} | head -n 5 &`,
      `kovo-board list; kovo-run ${probe} | grep -r x`,
      `kovo-run ${probe} | head -n 5\nkovo-board list`,
      `kovo-run ${probe} |& head -n 5; kovo-board list`,
      `kovo-board note x && kovo-run --prove a --compact | jq . && kovo-board list`,
    ]) {
      const p = parse(command)
      assert.equal(p.kind, 'error', `${command} => ${JSON.stringify(p)}`)
      if (p.kind === 'error') assert.equal(p.exit, 2)
    }
  })
})
