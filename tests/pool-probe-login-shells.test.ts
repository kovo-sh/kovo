/**
 * ssh hands the pool probe to the user's login shell, so its text must say the same in sh, bash and zsh. zsh (the macOS
 * default) ends a script at a glob without a match; `bash -O failglob` does so too and stands in where zsh is missing.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { parseRemoteProbe, probeRemote, type SshExec } from '../scripts/lib/pool-node-probe.mts'

const SHELLS = [['sh'], ['bash'], ['bash', '-O', 'failglob'], ['dash'], ['zsh']].filter(
  ([bin]) => spawnSync(bin!, ['-c', ':']).status === 0,
)
const MAC: Readonly<Record<string, string>> = {
  uname: 'case "$1" in -m) echo arm64;; *) echo Darwin;; esac',
  sysctl: `case "$2" in vm.loadavg) echo '{ 2.31 2.10 1.98 }';; hw.ncpu) echo 10;; hw.memsize) echo 17179869184;; *) exit 1;; esac`,
  vm_stat: `cat <<'E'
Mach Virtual Memory Statistics: (page size of 16384 bytes)
Pages free:                               12345.
Pages inactive:                          301325.
Pages speculative:                          966.
Pages purgeable:                           4480.
E`,
  ps: `echo '    1     0     1 Ss   12-03:04:05 /sbin/launchd'`,
  df: `printf 'Filesystem 1024-blocks Used Available Capacity Mounted\\n/dev/disk3s5 4 2 250000000 45%% /\\n'`,
}

/** The probe of a node whose home is `home` and whose login shell is `shell`. */
async function probe(
  t: TestContext,
  shell: readonly string[],
  home: string,
  shims: Readonly<Record<string, string>>,
) {
  const bin = mkdtempSync(join(tmpdir(), 'kovo-probe-bin-'))
  t.after(() => rmSync(bin, { recursive: true, force: true }))
  for (const [name, body] of Object.entries(shims)) {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  const env = { HOME: home, PATH: `${bin}:${process.env.PATH}` }
  let line = ''
  const exec: SshExec = async (_host, script) => {
    const r = spawnSync(shell[0]!, [...shell.slice(1), '-c', script], { encoding: 'utf8', env })
    line = r.stdout
    return { code: r.status, stdout: r.stdout, ...(r.status === 0 ? {} : { error: r.stderr }) }
  }
  const node = await probeRemote({ name: 'n', host: 'n' } as never, { exec })
  assert.ok(node.online, `${shell.join(' ')}: ${JSON.stringify(node)}`)
  return { node, fields: parseRemoteProbe(line) }
}

/** A home with a space in it and one lock per entry: a live process, a dead one, no number. */
function home(t: TestContext, locks: Readonly<Record<string, string>>): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo probe home-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  for (const [app, pid] of Object.entries(locks)) {
    const lock = join(dir, '.cache/kovo/node-locks', `${app}.lock`)
    mkdirSync(lock, { recursive: true })
    writeFileSync(join(lock, 'pid'), pid)
  }
  return dir
}

for (const shell of SHELLS) {
  const name = shell.join(' ')
  test(`${name}: a Mac without scan locks is online`, async t => {
    const { fields } = await probe(t, shell, home(t, {}), MAC)
    assert.deepEqual([fields?.nproc, fields?.scanLocks], [10, 0])
  })

  test(`${name}: live quiet locks are counted, dead, unreadable and plain scan locks are not`, async t => {
    const gone = spawnSync('sh', ['-c', 'echo $$'], { encoding: 'utf8' }).stdout.trim()
    const live = `${process.pid}\n`
    const at = home(t, {
      'a.quiet': live,
      'b.quiet': live,
      'dead.quiet': `${gone}\n`,
      'odd.quiet': 'x1\n',
      'empty.quiet': '',
      plain: live,
    })
    assert.equal((await probe(t, shell, at, MAC)).fields?.scanLocks, 2)
  })

  test(`${name}: a Linux node keeps its container count`, async t => {
    if (process.platform !== 'linux') return t.skip('reads /proc and cgroups')
    const at = home(t, {})
    const [{ node }, { node: inSh }] = [
      await probe(t, shell, at, {}),
      await probe(t, ['sh'], at, {}),
    ]
    const known = (n: object) =>
      (n as { activeContainers?: number | null }).activeContainers != null
    assert.equal(known(node), known(inSh))
  })
}
