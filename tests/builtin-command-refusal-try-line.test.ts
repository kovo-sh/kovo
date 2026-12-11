/**
 * A refused compound `bash` call naming a host builtin gets a cause-specific first line and ONE runnable `try:` line
 * rebuilt from the caller's own segments (heredoc bodies excised), then the supported grammar. The parser's refusal
 * set is unchanged: every case below still parses to `exit=2`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseCodingSwarmCommand } from '../src/server/engine/coding-swarm/builtin-command-parser.ts'

function refusal(command: string): readonly [cause: string, tryLine: string, supported: string] {
  const p = parseCodingSwarmCommand(command, undefined, 'execute')
  if (p.kind !== 'error') return assert.fail(`${JSON.stringify(command)} => ${JSON.stringify(p)}`)
  assert.equal(p.exit, 2)
  const [cause, tryLine, supported, ...rest] = p.message.split('\n')
  assert.equal(rest.length, 0, p.message)
  return [cause!, tryLine!, supported!]
}

describe('host builtin refusals name the cause and one runnable line', () => {
  const cases: readonly (readonly [command: string, cause: RegExp, tryLine: string])[] = [
    [
      'kovo-run --prove x\nkovo-run --prove y',
      /refused: newline-separated commands/,
      'try: kovo-run --prove x && kovo-run --prove y',
    ],
    [
      "kovo-run <<'EOF'\nconsole.log(1)\nEOF\nkovo-board fact done",
      /refused: newline-separated commands/,
      "try: kovo-run <<'EOF' && kovo-board fact done (keep the heredoc body and its closing line after this line)",
    ],
    ['cd /a\nkovo-run --help', /refused: newline-separated/, 'try: kovo-run --help'],
    [
      'kovo-board note found it; echo done',
      /refused: `echo done` is not a host builtin/,
      'try: kovo-board note found it   (then run `echo done` as a separate bash call)',
    ],
    ['kovo-run --help || true', /refused: a `\|\|` fallback/, 'try: kovo-run --help'],
    ['kovo-run --help &', /refused: a background `&`/, 'try: kovo-run --help'],
    [
      'kovo-board note x && kovo-run --prove t | jq .confirmed',
      /refused: a pipe inside a command list/,
      'try: `kovo-board note x` and `kovo-run --prove t | jq .confirmed` as separate bash calls',
    ],
    [
      'kovo-run --prove t | jq . | rg foo',
      /refused: more than one pipe stage after kovo-run/,
      'try: kovo-run --prove t | jq .',
    ],
    [
      "kovo-run --prove t <<'EOF' | tee out.txt\nreturn 1\nEOF",
      /refused: `tee out\.txt` is not a stdin-only filter/,
      "try: kovo-run --prove t <<'EOF' (keep the heredoc body and its closing line after this line)   " +
        "(its full output returns in this tool result; narrow it with one filter: | rg -n '<pattern>')",
    ],
    [
      'cat script.js | kovo-run --prove t',
      /refused: `cat script\.js` is piped INTO kovo-run/,
      'try: kovo-run --prove t <<\'EOF\'   (then the script / text lines, then EOF; or pass it in the "stdin" argument)',
    ],
  ]
  for (const [command, cause, tryLine] of cases) {
    it(JSON.stringify(command), () => {
      const [first, second, supported] = refusal(command)
      assert.match(
        first,
        /^bash: kovo-(?:run|board) is a host builtin \(served by the host, never a shell\); /,
      )
      assert.match(first, cause)
      assert.equal(second, tryLine)
      assert.match(
        supported,
        /jq, rg, grep, wc, head, tail.*2>&1.*2>\/dev\/null.*separate bash call/,
      )
    })
  }

  it('redirection / substitution and quoted backticks name the offending segment', () => {
    assert.match(
      refusal('kovo-run --prove t > /tmp/out.json')[0],
      /redirection .* in `kovo-run --prove t > \/tmp\/out\.json`/,
    )
    assert.match(refusal('kovo-run --hypothesis "a `b`"')[1], /single quotes/)
  })
})
