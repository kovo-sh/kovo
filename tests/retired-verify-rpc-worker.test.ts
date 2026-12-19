/**
 * The worker verify-RPC client stack (`kovo_verify` SDK, `rpc-contract.ts`, the `kovo-cli`/`kovo-http`/`kovo-prove`
 * in-container CLIs, and their canonical oracle examples) is retired: the image ships no verify-RPC client, the
 * host bundle copies none of it, and the session shell never sees verify-RPC or examples env.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { SHELL_ENV_ALLOWLIST, buildShellEnv } from '../worker/shell-exec.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const RETIRED_ENV_KEYS = [
  'KOVO_RPC_SOCKET',
  'KOVO_RPC_TOKEN_FILE',
  'KOVO_RPC_CONTEXT_FILE',
  'KOVO_EXAMPLES',
]

describe('retired worker verify-RPC client stack', () => {
  test('SDK, RPC contract mirrors, in-container CLI, and examples are gone from the tree', () => {
    for (const rel of [
      'worker/kovo_verify',
      'worker/rpc-contract.ts',
      'worker/bin/kovo-cli.ts',
      'worker/examples',
      'src/shared/worker-rpc.ts',
    ]) {
      assert.equal(existsSync(join(REPO_ROOT, rel)), false, `${rel} must stay deleted`)
    }
  })

  test('worker image installs no verify-RPC CLI, examples, or SDK version stamp', () => {
    const dockerfile = readFileSync(join(REPO_ROOT, 'worker/Dockerfile'), 'utf8')
    assert.doesNotMatch(
      dockerfile,
      /kovo-cli|kovo-examples|kovo-rpc|KOVO_WORKER_SDK_VERSION|KOVO_EXAMPLES/,
    )
    const dockerignore = readFileSync(join(REPO_ROOT, 'worker/.dockerignore'), 'utf8')
    assert.doesNotMatch(dockerignore, /kovo-cli|examples/)
  })

  test('host image copies no worker verify SDK or RPC contract', () => {
    const dockerfile = readFileSync(join(REPO_ROOT, 'Dockerfile'), 'utf8')
    assert.doesNotMatch(dockerfile, /worker\/kovo_verify|worker\/rpc-contract/)
    assert.match(dockerfile, /worker\/protocol\.ts/)
  })

  test('session shell env never carries verify-RPC or examples keys', () => {
    for (const key of RETIRED_ENV_KEYS) {
      assert.equal(SHELL_ENV_ALLOWLIST.includes(key), false, key)
      assert.throws(
        () => buildShellEnv('/tmp/kovo-scratch', { [key]: '/x' }),
        /not in the shell env allowlist/,
        key,
      )
    }
    const env = buildShellEnv('/tmp/kovo-scratch', undefined, {
      KOVO_RPC_SOCKET: '/kovo-rpc/verify.sock',
    })
    for (const key of RETIRED_ENV_KEYS) assert.equal(key in env, false, key)
  })
})
