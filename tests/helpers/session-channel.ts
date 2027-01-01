/** The test requests of a session in `wt` (session-tests-run.mts), and a test that answers them as the machine would. */
import assert from 'node:assert/strict'
import { appendFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import {
  type AnswerLine,
  answerPath,
  openSessionTests,
  parseSessionTestsNotice,
  type SessionTestsRequest,
} from '../../scripts/lib/session-tests-run.mts'
import { ensureInfoExcludes, SESSION_TESTS_DIR } from '../../scripts/lib/worker-inbox.mts'

export function sessionChannel(t: Pick<TestContext, 'after'>, wt: string) {
  ensureInfoExcludes(wt)
  const requests: SessionTestsRequest[] = []
  const channel = openSessionTests({
    ...{ stream: 's', node: 'local', worktree: wt },
    announce: line => {
      const n = parseSessionTestsNotice(line)
      if (n?.state === 'asked') requests.push(n.request)
    },
  })
  t.after(() => channel.close())
  return {
    /** Every request so far. */
    requests,
    /** Answer the first request. */
    answer: (...lines: AnswerLine[]) => {
      const [asked] = requests
      assert.ok(asked, 'nobody asked')
      const text = lines.map(l => `${JSON.stringify(l)}\n`).join('')
      appendFileSync(answerPath(wt, asked.id), text)
    },
    /** What the session left in the channel. */
    left: () => readdirSync(join(wt, SESSION_TESTS_DIR)),
  }
}
