/**
 * The `sandbox` of a fake engine whose Docker has no lab left to start: nothing in this home says that Kovo's own engine or VM
 * starts one, so no command runs there and nobody waits for one.
 */
import assert from 'node:assert/strict'
import { dirname } from 'node:path'

/** `home`: the Kovo home of the test. */
export const idleSandbox = (home: string) => ({
  homedir: dirname(home),
  env: {},
  runner: async (cmd: string, args: string[]) =>
    assert.fail(`no command runs in the sandbox: ${[cmd, ...args].join(' ')}`),
  now: () => assert.fail('nobody waits'),
  sleep: async () => assert.fail('nobody waits'),
  err: (line: string) => assert.fail(`nobody waits: ${line}`),
})
