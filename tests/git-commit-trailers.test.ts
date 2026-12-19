import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { parseCommitTrailerLog } from '../scripts/lib/git-commit-trailers.mts'

const A = 'a'.repeat(40)
const B = 'b'.repeat(40)
const CO_AUTHOR = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'
/** `git log -z --format=%H%n%b` shape: NUL-terminated `<sha>\n<body>` records (tformat adds a trailing newline). */
const rec = (sha: string, body: string) => `${sha}\n${body}\n\0`

describe('git commit trailer log parser', () => {
  test('a trailer paragraph before a separate Co-Authored-By paragraph is still read', () => {
    const log =
      rec(A, `Fixes: x\nAuthor-model: claude-opus-5-5\n\n${CO_AUTHOR}`) + rec(B, 'prose only')
    assert.deepEqual(parseCommitTrailerLog(log, 'Author-model'), [
      { sha: A, values: ['claude-opus-5-5'] },
      { sha: B, values: [] },
    ])
  })

  test('body-prose mentions never count; multiple trailers are all reported', () => {
    const log =
      rec(A, 'We will add Author-model: claude-opus-5-5 later.') +
      rec(B, `Author-model: claude-opus-5-5\n\nAuthor-model: other-model\n${CO_AUTHOR}`)
    assert.deepEqual(
      parseCommitTrailerLog(log, 'author-model')?.map(c => c.values),
      [[], ['claude-opus-5-5', 'other-model']],
    )
  })

  test('an empty-bodied commit parses with no values; a record without a sha fails closed', () => {
    assert.deepEqual(parseCommitTrailerLog(`${A}\n\n\0`, 'Author-model'), [{ sha: A, values: [] }])
    assert.equal(parseCommitTrailerLog('', 'Author-model')?.length, 0)
    assert.equal(parseCommitTrailerLog('Author-model: claude-opus-5-5\n\0', 'Author-model'), null)
  })
})
