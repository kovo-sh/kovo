/**
 * `kovo up` in a `su` / `sudo -u` / cron login: compose fails because rootless dockerd's systemd cgroup driver has no
 * user slice. The error is plain, names the literal user, and offers the kvm-group VM route first when it applies.
 */
import assert from 'node:assert/strict'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
const stack: any = await import(pathToFileURL(join(PKG_DIR, 'src/stack.mjs')).href)
const session: any = await import(
  pathToFileURL(join(PKG_DIR, 'src/runtime/linux-session.mjs')).href
)

/** The admin command is built for this host: sudo is installed, no desktop. */
const host = (code: string | null) => ({
  fs: kvmFs(code),
  env: {},
  exec: async (_cmd: string, args: string[]) => ({
    code: args.at(-1) === 'sudo' ? 0 : 1,
    stdout: '',
    stderr: '',
  }),
})

const kvmFs = (code: string | null) => ({
  async readFile(path: string) {
    throw Object.assign(new Error(`ENOENT ${path}`), { code: 'ENOENT' })
  },
  async open() {
    if (code !== null) throw Object.assign(new Error(code), { code })
    return { close: async () => {} }
  },
})

test('no user session with /dev/kvm denied: plain message, the kvm-group route to the Kovo VM first', async () => {
  const kvm = await session.kvmGroupRoute(host('EACCES'), 'kovo')
  assert.equal(kvm.kind, 'kvm_group')
  const err = stack.noUserSessionError('kovo', kvm)
  assert.equal(err.name, 'CliError')
  assert.match(err.message, /no systemd user session .*`su`/)
  assert.doesNotMatch(err.message, /cgroup\/user\.slice/, 'no raw compose text')
  assert.match(
    err.hint,
    /^Use the Kovo VM .*`sudo usermod -aG kvm kovo` once.*`su - kovo`.*`kovo setup --runtime vm --json`\. Or log in as kovo/,
  )
})

test('no user session without a denied /dev/kvm: only the direct-login route', async () => {
  for (const code of ['ENOENT', null]) {
    const kvm = await session.kvmGroupRoute(host(code), 'kovo')
    assert.deepEqual(kvm, { kind: 'none' })
    const err = stack.noUserSessionError('kovo', kvm)
    assert.equal(
      err.hint,
      'Log in as kovo directly (SSH or the desktop session), then run `kovo setup --json`.',
    )
  }
})
