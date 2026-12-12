/**
 * Host-builtin ergonomics: inert shell forms (`2>&1`, leading `cd <dir> &&`, markdown backticks in double-quoted
 * `kovo-board` text) keep one builtin call direct while pipes, real chaining and substitution are `relay` calls the
 * sandbox bash runs; an audit worker may run the zero-egress `--help` / `--prove --dry-run`; and every
 * `--prove` CLI usage error is one JSON document.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import {
  isZeroEgressKovoRun,
  parseKovoRunArgv,
  proveGuardAnchorOf,
  proveScriptSourceOf,
} from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { kovoRunRefusal } from '../src/server/engine/coding-swarm/root-session.ts'

const parse = (command: string) => parseCodingSwarmCommand(command, undefined, 'execute')

const builtinOf = (command: string) => {
  const p = parse(command)
  assert.equal(p.kind, 'builtin', `${command}: ${p.kind === 'error' ? p.message : p.kind}`)
  return p as Extract<typeof p, { kind: 'builtin' }>
}

describe('inert shell forms on host builtins', () => {
  it('drops a standalone 2>&1 word (after a heredoc opener, at the end)', () => {
    assert.deepEqual(builtinOf('kovo-run --help 2>&1').argv, ['--help'])
    const heredoc = builtinOf("kovo-run <<'EOF' 2>&1\nconsole.log(1)\nEOF")
    assert.equal(heredoc.stdin, 'console.log(1)\n')
  })

  it('peels leading `cd <dir> &&` segments', () => {
    assert.deepEqual(builtinOf('cd /repos/app && kovo-run --prove bola --dry-run').argv, [
      '--prove',
      'bola',
      '--dry-run',
    ])
    assert.deepEqual(builtinOf("cd /a && cd b && kovo-board note 'x'").argv, ['note', 'x'])
  })

  it('keeps markdown backticks and parentheses inside double-quoted kovo-board text literal', () => {
    assert.deepEqual(
      builtinOf('kovo-board note "guard `requireOwner()` (src/a.ts:4) is skipped"').argv,
      ['note', 'guard `requireOwner()` (src/a.ts:4) is skipped'],
    )
    assert.deepEqual(builtinOf('kovo-run --hypothesis "owner (tenant) check"').argv, [
      '--hypothesis',
      'owner (tenant) check',
    ])
  })
})

describe('unsafe forms are relay calls the sandbox bash runs (never host-side)', () => {
  const relayed = [
    'kovo-run "`id`"',
    'kovo-board list | rg "`id`"',
    'kovo-run 2>/tmp/x',
    'kovo-run 2>&1 >/tmp/x',
    "kovo-run '2'>&1",
    'kovo-run 2>&12',
    'cd $(id) && kovo-run',
    'cd /a b && kovo-run',
    'cd /a || kovo-run',
    'cd /a && kovo-run && id',
    'kovo-run | head -n 5 /etc/passwd',
    'kovo-run | head -n +5',
    'kovo-run | head -n toString',
    'kovo-run | head -n constructor',
    'kovo-run | tail -f',
    'kovo-run | tail -n 5 -f',
    'kovo-run | sed 1,5p',
    "kovo-run | sed -n '1w /tmp/x'",
    "kovo-run | sed -n '1e id'",
    "kovo-run | sed -n '/x/p'",
    "kovo-run | sed -n '1,5p' /etc/passwd",
    "kovo-run | sed -i -n '1p'",
    'kovo-run | head -5 | tail -1',
  ]
  for (const command of relayed) {
    it(JSON.stringify(command), () => {
      const p = parse(command)
      assert.equal(p.kind, 'relay', command)
      if (p.kind === 'relay') assert.equal(p.command, command)
    })
  }

  it('a non-builtin command after cd stays a shell command', () => {
    assert.deepEqual(parse('cd /a && ls 2>&1'), { kind: 'shell', command: 'cd /a && ls 2>&1' })
  })
})

describe('audit-mode zero-egress kovo-run', () => {
  const audit = { kind: 'child', mode: 'audit', brief: '' } as const
  const run = (argv: readonly string[]) => {
    const counters: string[] = []
    const out = kovoRunRefusal(audit, n => void counters.push(n), argv)
    return { out, counters }
  }

  it('admits --help and --prove <oracle> --dry-run, counting them', () => {
    for (const argv of [
      ['--help'],
      ['--oracle', 'bola', '--help'],
      ['--prove', 'bola', '--dry-run'],
    ]) {
      const { out, counters } = run(argv)
      assert.equal(out, null, argv.join(' '))
      assert.deepEqual(counters, ['worker.audit_kovo_run_zero_egress'])
    }
  })

  it('still refuses explore and non-dry-run prove before any broker exchange', () => {
    for (const argv of [
      [],
      ['--prove', 'bola'],
      ['--dry-run'],
      ['--prove', 'bola', '--dry-run=1'],
    ]) {
      const { out, counters } = run(argv)
      assert.equal(out?.exitCode, 2, argv.join(' '))
      assert.match(out!.text, /audit-mode worker has no target egress/)
      assert.deepEqual(counters, ['worker.audit_kovo_run_refused'])
    }
  })

  it('isZeroEgressKovoRun is exactly help or a well-formed prove dry-run', () => {
    assert.equal(isZeroEgressKovoRun(['--prove=bola', '--dry-run', '--mode', 'read']), true)
    assert.equal(isZeroEgressKovoRun(['--prove', 'bola', '--op', 'getUser']), false)
    assert.equal(isZeroEgressKovoRun(['--prove', 'bola', '--dry-run', '--json']), true) // --json: prove no-op
    assert.equal(isZeroEgressKovoRun(['--prove', 'bola', '--dry-run', '--bogus']), false)
  })
})

describe('--prove CLI usage errors are structured JSON', () => {
  const json = (text: unknown) => JSON.parse(text as string) as Record<string, unknown>

  it('argv errors on a --prove <oracle> line', () => {
    for (const [argv, why] of [
      [['--prove', 'bola', '--json', '--json'], /--json given twice/],
      [['--prove=bola', '--bogus'], /unknown flag '--bogus'/],
      [['--mode', '--x', '--prove', 'bola'], /--mode needs a value/],
      [['--prove', 'bola', '--args', '[1]'], /must be one JSON object/],
    ] as const) {
      const out = json(parseKovoRunArgv(argv))
      assert.equal(out.confirmed, false)
      assert.equal(out.oracle, 'bola')
      assert.match(out.usageError as string, why)
      assert.equal(out.hint, 'Run: kovo-run --help')
    }
  })

  it('script-source and guard-anchor errors', () => {
    const args = parseKovoRunArgv(['--prove', 'bola', '--from', 'r9'])
    assert.equal(typeof args, 'object')
    const a = args as Exclude<typeof args, string>
    const missing = proveScriptSourceOf(a, undefined, new Map())
    assert.ok('usage' in missing)
    assert.match(json(missing.usage).usageError as string, /unknown or evicted explore script 'r9'/)
    const { from: _from, ...scriptless } = a
    const noScript = proveScriptSourceOf(scriptless, undefined, new Map())
    assert.ok('usage' in noScript)
    assert.equal(json(noScript.usage).oracle, 'bola')
    const anchored = proveGuardAnchorOf({ ...a, guardAnchor: 'src/a.ts' })
    assert.match(json(anchored).usageError as string, /--guard-anchor must be <relPath:line>/)
  })

  it('non-prove and malformed --prove lines keep the one-line text form', () => {
    for (const argv of [['--dry-run'], ['--prove', '--mode', 'x'], ['--bogus']]) {
      const out = parseKovoRunArgv(argv) as string
      assert.ok(!out.includes('\n') && out.startsWith('kovo-run: '), out)
      assert.ok(out.endsWith('Run: kovo-run --help'))
    }
  })
})
