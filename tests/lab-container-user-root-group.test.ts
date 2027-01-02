/**
 * The default lab container user when Kovo itself runs in group 0: root is uid 0 alone, so a non-root uid keeps its uid
 * (it owns the bind-mounted handshake dir) and the sandbox rule admits the result.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { resolveLabContainerUser } from '../src/server/lab-proxy.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const HARDENED = [
  ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true'],
  ...['--log-driver', 'none'],
]

function invokedAs(t: TestContext, uid: number, gid: number): void {
  const posix = process as NodeJS.Process & Required<Pick<NodeJS.Process, 'getuid' | 'getgid'>>
  t.mock.method(posix, 'getuid', () => uid)
  t.mock.method(posix, 'getgid', () => gid)
}

for (const [uid, gid, user] of [
  [1000, 0, '1000:65534'],
  [1000, 1000, '1000:1000'],
  [0, 0, '65534:65534'],
  [0, 1000, '65534:65534'],
] as const)
  test(`Kovo running as ${uid}:${gid} runs lab containers as ${user}`, t => {
    invokedAs(t, uid, gid)
    assert.equal(resolveLabContainerUser({}), user)
    const argv = ['run', '--rm', '--network', 'none', '--user', user, ...HARDENED, 'app-a:1']
    assertSandboxRuleArgv(argv, 'lab')
  })

test('an explicit KOVO_LAB_USER naming uid or gid 0 is refused, not rewritten', t => {
  invokedAs(t, 1000, 0)
  for (const KOVO_LAB_USER of ['1000:0', '0:1000', '0:0'])
    assert.throws(() => resolveLabContainerUser({ KOVO_LAB_USER }), /non-root user/)
})
