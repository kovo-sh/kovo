/**
 * Reflex #19 (< 5s, $0): a multi-line `kovo-run` call (a quoted or unquoted heredoc, or an indented closing
 * delimiter) parses as ONE directly dispatched host builtin with the script on stdin. Any extra shell syntax outside
 * the heredoc (`;`, newline, `&&`, `$(cat <<'EOF' ...)`, a redirection) makes the call a `relay`: the sandbox bash
 * runs the command line verbatim and its `kovo-run` shim reaches the host builtin. Non-builtin commands are never
 * rewritten.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'

const SCRIPT =
  "const r = await kovo.http('alice', { url: '/api/a' }) // it's a probe; x | y && z\nkovo.log(r.status)"
const BODY = `${SCRIPT}\n`
const PROVE = 'kovo-run --prove tenancy_canary --op "GET /api/a"'
const ARGV = ['--prove', 'tenancy_canary', '--op', 'GET /api/a']

const parse = (command: string) => parseCodingSwarmCommand(command, undefined, 'execute')

function assertBuiltin(command: string): void {
  assert.deepEqual(
    parse(command),
    { kind: 'builtin', builtin: 'kovo-run', argv: ARGV, stdin: BODY },
    JSON.stringify(command),
  )
}

/** The call is a relay whose first visible builtin step is the prove (its argv prefix is `ARGV`). */
function assertRelayed(command: string): void {
  const p = parse(command)
  assert.equal(p.kind, 'relay', `${JSON.stringify(command)} => ${JSON.stringify(p)}`)
  if (p.kind !== 'relay') return
  assert.equal(p.command, command)
  assert.equal(p.steps[0].builtin, 'kovo-run')
  assert.deepEqual(p.steps[0].argv.slice(0, ARGV.length), ARGV)
}

describe('a multi-line kovo-run heredoc is one directly dispatched builtin', () => {
  it('quoted, double-quoted, unquoted and tab-stripped heredocs', () => {
    assertBuiltin(`${PROVE} <<'EOF'\n${SCRIPT}\nEOF`)
    assertBuiltin(`${PROVE} <<"EOF"\n${SCRIPT}\nEOF\n`)
    assertBuiltin(`${PROVE} <<EOF\n${SCRIPT}\nEOF`)
    assertBuiltin(`${PROVE} <<-'EOF'\n\t${SCRIPT.replace('\n', '\n\t')}\n\tEOF`)
    assertBuiltin(`kovo-run --prove tenancy_canary \\\n  --op "GET /api/a" <<'JS'\n${SCRIPT}\nJS`)
  })

  it('an indented closing delimiter closes a builtin heredoc', () => {
    assertBuiltin(`${PROVE} <<'EOF'\n${SCRIPT}\n  EOF`)
  })

  it('a second heredoc or a heredoc next to the stdin argument is a usage error', () => {
    const twice = parse(`${PROVE} <<'A' <<'B'\na\nA\nb\nB`)
    assert.equal(
      twice.kind === 'error' && twice.message,
      'bash: kovo-run accepts at most one heredoc',
    )
    const both = parseCodingSwarmCommand(`${PROVE} <<'EOF'\n${SCRIPT}\nEOF`, 'x', 'execute')
    assert.equal(both.kind, 'error')
  })
})

describe('shell syntax outside the heredoc goes to the sandbox bash through the relay', () => {
  it('a `;` / newline / `&&` shell command after the heredoc', () => {
    assertRelayed(`${PROVE} <<'EOF'; echo extra\n${SCRIPT}\nEOF`)
    assertRelayed(`${PROVE} <<'EOF'\n${SCRIPT}\nEOF\necho extra`)
    assertRelayed(`${PROVE} <<'EOF' && echo extra\n${SCRIPT}\nEOF`)
    assertRelayed(`${PROVE} <<'EOF' | jq .confirmed\n${SCRIPT}\nEOF`)
  })

  it('a "$(cat <<\'EOF\' ... EOF)" script argument is real bash (never lifted host-side)', () => {
    assertRelayed(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)"`)
    assertRelayed(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" | jq .confirmed`)
    assertRelayed(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" > /kovo-scratch/out`)
  })

  it('non-builtin commands are never rewritten (the real shell parses them)', () => {
    const shell = `node -e "$(cat <<'EOF'\nconsole.log(1)\nEOF\n)"`
    assert.deepEqual(parse(shell), {
      kind: 'shell',
      command: shell,
      lineArgv: ['node', '-e', "$(cat <<'EOF'\nconsole.log(1)\nEOF\n)"],
    })
    const python = `python3 - <<'EOF'\nprint(1)\n  EOF\nEOF`
    assert.deepEqual(parse(python), {
      kind: 'shell',
      command: python,
      lineArgv: ['python3', '-'],
    })
  })
})
