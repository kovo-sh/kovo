/**
 * A post-job command that needs something only some pool nodes have (`requiredCap`): the pick asks for it, and a node
 * advertises `podman` only when its probe found the binary. A landing suite that drives rootless Podman went to a node
 * without it and failed with `spawn podman ENOENT`, which the train read as the branch's fault.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  KVM_DEVICE,
  type NodeCapability,
  REMOTE_KVM_PROBE_SH,
  localKvmAvailable,
  nodeCapabilities,
  partitionByCapability,
} from '../scripts/lib/pool-capabilities.mts'
import { parseRemoteProbe, probeRemote } from '../scripts/lib/pool-node-probe.mts'
import { runOffloadedPostJobCommand } from '../scripts/lib/post-job-remote-offload.mts'

/** Probes this host as a pool node: ssh runs the real script in `shell` here. Which exit code is right is the probe's rule. */
async function probeHere(shell: string, home: string, before = '') {
  const node = await probeRemote({ name: 'n1', host: 'n1' } as never, {
    exec: async (_host, script) => {
      const env = { PATH: process.env.PATH, HOME: home }
      const r = spawnSync(shell, ['-c', `${before}${script}`], { encoding: 'utf8', env })
      return { code: r.status, stdout: r.stdout, error: `exit ${r.status}: ${r.stderr}` }
    },
  })
  assert.ok(node.online, JSON.stringify(node))
  return node
}

test('the remote probe advertises podman only where the binary resolves', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-podman-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  // This host may or may not have podman, so the lookup itself is scripted.
  const probe = (found: boolean) => {
    const lookup = `command() { [ "$2" = podman ] && return ${found ? 0 : 1}; builtin command "$@"; }`
    return probeHere('bash', dir, `${lookup}; `)
  }
  const [has, lacks] = [await probe(true), await probe(false)]
  assert.deepEqual([has.hasPodman, lacks.hasPodman], [true, false])
  const nodes = [
    { ...lacks, name: 'a' },
    { ...has, name: 'b' },
  ]
  assert.ok(nodeCapabilities(nodes[1]!).includes('podman'))
  const { capable, rejected } = partitionByCapability(nodes, 'podman')
  assert.deepEqual(
    capable.map(n => n.name),
    ['b'],
  )
  assert.deepEqual(rejected, [{ node: 'a', reason: 'requires_podman' }])
})

test('a node has kvm where the QEMU of its own CPU resolves, and a Mac never has it', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-kvm-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const device = join(dir, 'kvm')
  writeFileSync(device, '')
  const [x86, arm] = ['qemu-system-x86_64', 'qemu-system-aarch64'] as const
  const hosts = [
    { platform: 'linux', arch: 'x64', uname: 'Linux x86_64', qemu: x86, kvm: true },
    { platform: 'linux', arch: 'x64', uname: 'Linux x86_64', qemu: arm, kvm: false },
    { platform: 'linux', arch: 'arm64', uname: 'Linux aarch64', qemu: arm, kvm: true },
    { platform: 'linux', arch: 'arm64', uname: 'Linux aarch64', qemu: x86, kvm: false },
    { platform: 'linux', arch: 'riscv64', uname: 'Linux riscv64', qemu: arm, kvm: false },
    { platform: 'darwin', arch: 'arm64', uname: 'Darwin arm64', qemu: arm, kvm: false },
  ] as const
  for (const { platform, arch, uname, qemu, kvm } of hosts) {
    const exec = (path: string) => path === `/bin/${qemu}`
    const local = { platform, arch, exec, rw: (path: string) => path === KVM_DEVICE }
    assert.equal(localKvmAvailable({ PATH: '/bin' }, local), kvm, `${uname} with ${qemu}`)
    assert.equal(localKvmAvailable({ PATH: '/bin' }, { ...local, rw: () => false }), false)

    const [system, machine] = uname.split(' ')
    const edge =
      `uname() { [ "$1" = -s ] && echo ${system} || echo ${machine}; }; ` +
      `command() { [ "$2" = ${qemu} ]; }; `
    const script = REMOTE_KVM_PROBE_SH.replaceAll(KVM_DEVICE, device)
    const r = spawnSync('sh', ['-c', `${edge}${script}; echo "$k"`], { encoding: 'utf8' })
    assert.equal(r.stdout, kvm ? '1\n' : '0\n', `${uname} with ${qemu}: ${r.stderr}`)
  }
})

test('a probe line too short to carry the podman field advertises none', () => {
  assert.equal(parseRemoteProbe('0.1 0.1 8 100 50 1 1 1 0')?.hasPodman, false)
})

test('the pick names the required capability, and no node with it is no placement, never a local run', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-required-cap-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cwd = join(dir, 'repo')
  mkdirSync(cwd)
  for (const args of [
    ['init', '-q'],
    ['-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-q', '--allow-empty', '-m', 'base'],
  ])
    assert.equal(spawnSync('git', args, { cwd }).status, 0)
  const registry = JSON.stringify({
    nodes: [
      { name: 'local', disabled: true },
      { name: 'w1', host: 'w1' },
    ],
  })
  const pickFor = (requiredCap: NodeCapability | null) => {
    const picks: (readonly string[])[] = []
    const out = runOffloadedPostJobCommand({
      label: 'required-cap',
      cwd,
      argv: ['true'],
      writes: [],
      jobKind: 'merge-train-check',
      requiredCap,
      wait: null,
      timeoutMs: 1_000,
      env: { PATH: process.env.PATH, HOME: dir, KOVO_STATE_DIR: dir, KOVO_COMPUTE_POOL: registry },
      runLocal: () => assert.fail('ran on the merge host'),
      scheduler: args => {
        picks.push(args)
        const stdout = JSON.stringify({ action: 'refuse', reason: `requires_${requiredCap}` })
        return { status: 3, stdout, stderr: '' }
      },
      say: () => {},
    })
    assert.equal(picks.length, 1)
    return { args: picks[0]!, out }
  }
  const { args, out } = pickFor('podman')
  assert.equal(args[args.indexOf('--require-cap') + 1], 'podman')
  assert.deepEqual([out.where, out.where === 'unplaced' && out.cause], ['unplaced', 'routing'])
  assert.ok(!pickFor(null).args.includes('--require-cap'))
})

test('the remote probe counts only quiet locks whose process is alive', async t => {
  const home = mkdtempSync(join(tmpdir(), 'kovo-scan-locks-'))
  t.after(() => rmSync(home, { recursive: true, force: true }))
  const locks = async () => (await probeHere('sh', home)).scanLocks
  const lock = (app: string, pid: string) => {
    const dir = join(home, '.cache/kovo/node-locks', `${app}.lock`)
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, 'pid'), pid)
  }
  assert.equal(await locks(), 0, 'no lock directory')
  const gone = spawnSync('true').pid
  lock('dead.quiet', `${gone}\n`)
  lock('empty.quiet', '')
  lock('junk.quiet', '1; exit 1\n')
  assert.equal(await locks(), 0)
  lock('plain', `${process.pid}\n`)
  assert.equal(await locks(), 0, 'a scan that did not ask for quiet')
  lock('live.quiet', `${process.pid}\n`)
  assert.equal(await locks(), 1)
})
