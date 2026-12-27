/**
 * C40-W0-D: coding swarm `bash` host-builtin parser — heredoc extraction before argv splitting, fail-closed refusal of
 * unsafe pipes and chained host builtins, and conflicting heredoc + `stdin`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'

const SCRIPT = [
  '// the owner\'s record isn\'t visible to "other" tenants',
  'const r = await kovo.user("alice").fetch(`/api/items/${id}`)',
  "console.log('done')",
].join('\n')

describe('heredoc extraction', () => {
  for (const marker of ["<<'EOF'", '<<"EOF"', '<<EOF', "<< 'EOF'"]) {
    it(`kovo-run ${marker} keeps apostrophes/quotes in the body out of argv splitting`, () => {
      const p = parseCodingSwarmCommand(
        `kovo-run --hypothesis "cross-tenant read" ${marker}\n${SCRIPT}\nEOF`,
        undefined,
      )
      assert.equal(p.kind, 'builtin')
      if (p.kind !== 'builtin') return
      assert.equal(p.builtin, 'kovo-run')
      assert.deepEqual(p.argv, ['--hypothesis', 'cross-tenant read'])
      assert.equal(p.stdin, `${SCRIPT}\n`)
    })
  }

  it('<<- strips leading tabs from body and terminator; trailing newline after the terminator is fine', () => {
    const p = parseCodingSwarmCommand(
      "kovo-run --prove tenancy <<-'END'\n\tline one\n\tEND\n",
      undefined,
    )
    assert.deepEqual(p, {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--prove', 'tenancy'],
      stdin: 'line one\n',
    })
  })

  it('unterminated heredoc on a host builtin fails closed with exit 2', () => {
    const p = parseCodingSwarmCommand("kovo-run <<'EOF'\nconsole.log(1)\n", undefined)
    assert.equal(p.kind, 'error')
    if (p.kind === 'error') {
      assert.equal(p.exit, 2)
      assert.match(p.message, /unterminated heredoc/)
    }
  })

  it('kovo-board heredoc supplies the board text', () => {
    const p = parseCodingSwarmCommand(
      "kovo-board fact <<'EOF'\nthe tenant id isn't checked\nEOF",
      undefined,
    )
    assert.deepEqual(p, {
      kind: 'builtin',
      builtin: 'kovo-board',
      argv: ['fact'],
      stdin: "the tenant id isn't checked\n",
    })
  })

  it('more than one heredoc on a host builtin is refused', () => {
    const p = parseCodingSwarmCommand('kovo-run <<A <<B\na\nA\nb\nB', undefined)
    assert.equal(p.kind, 'error')
  })
})

describe('compound builtin commands are relay calls the sandbox bash runs verbatim', () => {
  const cases = [
    'kovo-run --prove tenancy | jq . | rg foo',
    'cd $(id) && kovo-run',
    'cd /repos && ls && kovo-run',
    'kovo-run || true',
    'kovo-board fact x; ls',
    'kovo-run &',
    'kovo-run --prove x\nkovo-run --prove y',
    "kovo-run <<'EOF' | tee out.txt\nconsole.log(1)\nEOF",
    "kovo-run <<'EOF'\nconsole.log(1)\nEOF\nkovo-board fact done",
    'echo hi | kovo-run',
  ]
  for (const cmd of cases) {
    it(JSON.stringify(cmd), () => {
      const p = parseCodingSwarmCommand(cmd, undefined)
      assert.equal(p.kind, 'relay', JSON.stringify(p))
      if (p.kind === 'relay') assert.equal(p.command, cmd)
    })
  }

  it('operators inside quotes are treated as literal arguments', () => {
    const p = parseCodingSwarmCommand('kovo-run --hypothesis "a | b && c; d"', undefined)
    assert.equal(p.kind, 'builtin')
    if (p.kind === 'builtin') assert.deepEqual(p.argv, ['--hypothesis', 'a | b && c; d'])
  })

  it('operators inside a heredoc body are not chaining', () => {
    const p = parseCodingSwarmCommand(
      "kovo-run <<'EOF'\nif (a && b || c) { x(); y() }\nEOF",
      undefined,
    )
    assert.equal(p.kind, 'builtin')
  })
})

describe('stdin handling', () => {
  it('heredoc + non-empty stdin is a conflict (exit 2)', () => {
    const p = parseCodingSwarmCommand("kovo-run <<'EOF'\na\nEOF", 'b')
    assert.equal(p.kind, 'error')
    if (p.kind === 'error') {
      assert.equal(p.exit, 2)
      assert.match(p.message, /both a heredoc and the "stdin" argument/)
    }
  })

  it('empty stdin is treated as absent next to a heredoc', () => {
    const p = parseCodingSwarmCommand("kovo-run <<'EOF'\na\nEOF", '')
    assert.equal(p.kind === 'builtin' && p.stdin, 'a\n')
  })

  it('stdin argument flows through when there is no heredoc', () => {
    const p = parseCodingSwarmCommand('kovo-run --prove tenancy --op op_1', 'console.log(1)')
    assert.deepEqual(p, {
      kind: 'builtin',
      builtin: 'kovo-run',
      argv: ['--prove', 'tenancy', '--op', 'op_1'],
      stdin: 'console.log(1)',
    })
  })
})

describe('plain parsing', () => {
  it('kovo-run explore without stdin', () => {
    assert.deepEqual(
      parseCodingSwarmCommand('  kovo-run --hypothesis \'it\'"s fine"  ', undefined),
      {
        kind: 'builtin',
        builtin: 'kovo-run',
        argv: ['--hypothesis', 'its fine'],
        stdin: undefined,
      },
    )
  })

  it('kovo-board lead with quoted text', () => {
    const p = parseCodingSwarmCommand(
      'kovo-board lead /api/orders "owner check missing"',
      undefined,
    )
    assert.deepEqual(p, {
      kind: 'builtin',
      builtin: 'kovo-board',
      argv: ['lead', '/api/orders', 'owner check missing'],
      stdin: undefined,
    })
  })

  it('recognizes retired commands in transcripts and routes them to the shell during execution', () => {
    for (const command of ['kovo-http', 'kovo-prove']) {
      assert.deepEqual(parseCodingSwarmCommand(command, undefined), {
        kind: 'builtin',
        builtin: command,
        argv: [],
        stdin: undefined,
      })
      assert.equal(parseCodingSwarmCommand(`${command} | rg foo`, undefined).kind, 'relay')
      assert.deepEqual(parseCodingSwarmCommand(command, undefined, 'execute'), {
        kind: 'shell',
        command,
        lineArgv: [command],
      })
    }
  })

  it('non-builtin commands (including pipelines and heredocs) pass through to the shell untouched', () => {
    const cases: readonly (readonly [string, readonly string[] | null])[] = [
      ['rg -n foo src | head -5', ['rg', '-n', 'foo', 'src', '|', 'head', '-5']],
      ["cat > /tmp/x.js <<'EOF'\nit's\nEOF", ['cat', '>', '/tmp/x.js']],
      ["ls src # don't recurse", ['ls', 'src']],
      ["echo 'unbalanced", null],
      ['cat <<EOF', ['cat', '<<EOF']],
    ]
    for (const [command, lineArgv] of cases)
      assert.deepEqual(parseCodingSwarmCommand(command, undefined), {
        kind: 'shell',
        command,
        lineArgv,
      })
  })

  it('empty command and unbalanced quotes on a builtin fail closed', () => {
    assert.equal(parseCodingSwarmCommand('   ', undefined).kind, 'error')
    const p = parseCodingSwarmCommand('kovo-run --hypothesis "open', undefined)
    assert.equal(p.kind === 'error' && p.message, 'bash: unbalanced quotes')
  })
})
