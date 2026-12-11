/**
 * Reflex #19 (< 5s, $0): a multi-line `kovo-run` call — a quoted or unquoted heredoc, an indented closing delimiter, or
 * the script riding a `"$(cat <<'EOF' ... EOF)"` argument — parses as ONE host builtin with the script on stdin,
 * while any extra shell command chained outside the heredoc stays refused (`exit=2`) and non-builtin commands are
 * never rewritten.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'
import { liftCatHeredocArgument } from '../src/server/engine/coding-swarm/builtin-heredoc-lift.ts'

const SCRIPT =
  "const r = await kovo.http('alice', { url: '/api/a' }) // it's a probe; x | y && z\nkovo.log(r.status)"
const BODY = `${SCRIPT}\n`
const PROVE = 'kovo-run --prove tenancy_canary --op "GET /api/a"'
const ARGV = ['--prove', 'tenancy_canary', '--op', 'GET /api/a']

const parse = (command: string) => parseCodingSwarmCommand(command, undefined, 'execute')

function assertBuiltin(command: string, stdin = BODY, pipeTail?: string): void {
  const p = parse(command)
  assert.equal(p.kind, 'builtin', `${JSON.stringify(command)} => ${JSON.stringify(p)}`)
  if (p.kind !== 'builtin') return
  assert.equal(p.builtin, 'kovo-run')
  assert.deepEqual(p.argv, ARGV)
  assert.equal(p.stdin, stdin)
  assert.equal(p.pipeTail, pipeTail)
}

function assertRefused(command: string, cause: RegExp): void {
  const p = parse(command)
  assert.equal(p.kind, 'error', `${JSON.stringify(command)} => ${JSON.stringify(p)}`)
  if (p.kind === 'error') assert.match(p.message, cause)
}

describe('a multi-line kovo-run heredoc is one safe builtin command', () => {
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

  it('a "$(cat <<\'EOF\' ... EOF)" script argument is the builtin heredoc', () => {
    assertBuiltin(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)"`)
    assertBuiltin(`${PROVE} "$(cat <<EOF\n${SCRIPT}\nEOF)"`)
    assertBuiltin(`${PROVE} $(cat <<'EOF'\n${SCRIPT}\n  EOF\n)`)
    assertBuiltin(
      `${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" | jq .confirmed`,
      BODY,
      'jq .confirmed',
    )
    assert.equal(
      liftCatHeredocArgument(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" | jq .`),
      `${PROVE} <<'EOF' | jq .\n${SCRIPT}\nEOF`,
    )
  })
})

describe('extra commands outside the heredoc stay strictly refused', () => {
  const notBuiltin = /refused: `echo extra` is not a host builtin/
  it('a `;` / newline / `&&` shell command after the heredoc', () => {
    assertRefused(`${PROVE} <<'EOF'; echo extra\n${SCRIPT}\nEOF`, notBuiltin)
    assertRefused(`${PROVE} <<'EOF'\n${SCRIPT}\nEOF\necho extra`, /refused: /)
    assertRefused(`${PROVE} <<'EOF' && echo extra\n${SCRIPT}\nEOF`, notBuiltin)
  })

  it('a lifted "$(cat ...)" script keeps every chaining / substitution guard', () => {
    assertRefused(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)"; echo extra`, notBuiltin)
    assertRefused(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" $(id)`, /substitution/)
    assertRefused(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" > /tmp/out`, /redirection/)
    assertRefused(
      `${PROVE} "$(cat <<'EOF'\n${SCRIPT}\nEOF\n)" <<'X'\nmore\nX`,
      /at most one heredoc/,
    )
    // Not the exact lifted shape: `cat` with more operands, or an unterminated body, is never rewritten.
    assert.equal(liftCatHeredocArgument(`${PROVE} "$(cat /etc/hosts <<'EOF'\nx\nEOF\n)"`), null)
    assert.equal(liftCatHeredocArgument(`${PROVE} "$(cat <<'EOF'\nx\n)"`), null)
    assertRefused(`${PROVE} "$(cat <<'EOF'\n${SCRIPT}\n)"`, /refused: /)
  })

  it('non-builtin commands are never rewritten (the real shell parses them)', () => {
    const shell = `node -e "$(cat <<'EOF'\nconsole.log(1)\nEOF\n)"`
    assert.deepEqual(parse(shell), { kind: 'shell', command: shell })
    const python = `python3 - <<'EOF'\nprint(1)\n  EOF\nEOF`
    assert.deepEqual(parse(python), { kind: 'shell', command: python })
  })
})
