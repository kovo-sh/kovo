/**
 * Remote arena cells run as `ssh <node> -- <argv>`; ssh space-joins the argv and the remote shell re-splits it. The
 * real `scripts/lib/arena-remote-argv.ts` output, fed through a real `sh -c` (the remote shell's re-split), must
 * reach the process as the exact original argv (spaces, quotes, globs, `$`, `;` intact).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { test } from 'node:test'
import { sshArgv } from '../scripts/lib/arena-remote-argv.ts'

test('every remote bench argv element survives the remote shell re-split verbatim', () => {
  const argv = [
    'printf',
    '%s\\n',
    '--profile-filter',
    'OpenRouter DeepSeek V4.1 Flash',
    '--playback-cassettes',
    "/runs/it's here/*.har",
    '--repo-dir',
    '/src/app a; echo pwned $HOME `id`',
    '',
  ]
  const [bin, node, sep, remote, ...rest] = sshArgv('node-a', argv)
  assert.deepEqual([bin, node, sep, rest], ['ssh', 'node-a', '--', []])
  const r = spawnSync('sh', ['-c', remote!], { encoding: 'utf8' })
  assert.equal(r.status, 0, r.stderr)
  assert.deepEqual(r.stdout.split('\n').slice(0, -1), argv.slice(2))
})
