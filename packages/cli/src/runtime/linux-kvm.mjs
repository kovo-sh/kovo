// Can this Linux user run Kovo's hardware-accelerated VM, and if not, why and what an admin can do about it. Kovo works on
// Docker without it, so every step named here is optional. Effects go through the injected `ctx`.
import { userInfo } from 'node:os'
import { idNamespace } from './linux-container.mjs'
import { distroIds, linuxPaths, readOrNull, run, shQuote } from './linux-host.mjs'
import { startedSinceChange } from './linux-restart.mjs'
import { terminalRunner } from './linux-root-runner.mjs'
import { insideWsl2 } from './wsl-guest.mjs'

/**
 * @typedef {Pick<import('./linux.mjs').RuntimeCtx, 'exec' | 'env'> & { fs: {
 *   readFile(path: string, enc: 'utf8'): Promise<string>,
 *   open(path: string, flags: string): Promise<{ close(): Promise<void> }>,
 *   stat(path: string): Promise<{ ctimeMs: number }>,
 * } }} KvmCtx
 * @typedef {{ kind: 'in_kernel' } | { kind: 'not_loaded' } | { kind: 'not_installed' } | { kind: 'files_gone' }} KvmModule
 *   `in_kernel`: loaded or built in; `files_gone`: the running kernel has no module list on disk (a system update can
 *   remove it), so nothing can be loaded or told about its package
 */

const KVM_DEVICE = '/dev/kvm'
/** The KVM module behind each processor flag of /proc/cpuinfo (Intel, AMD). */
const KVM_MODULES = Object.freeze({ vmx: 'kvm_intel', svm: 'kvm_amd' })
/** SUSE's docs: minimal images ship `kernel-default-base`, and `kernel-default` has the full set of modules. */
const SUSE_IDS = Object.freeze(['opensuse', 'suse', 'sles'])
const SUSE_FULL_KERNEL = 'kernel-default'
const DOCKER_INSTEAD = 'There is nothing to do: Kovo uses Docker instead.'
const USE_VM = 'then run `kovo setup --runtime vm --json`'

/**
 * Can this user open /dev/kvm read-write, exactly what QEMU will do?
 * @param {{ open(path: string, flags: string): Promise<{ close(): Promise<void> }> }} fs
 * @returns {Promise<{ kind: 'usable' } | { kind: 'absent' } | { kind: 'denied' } | { kind: 'error', detail: string }>}
 */
export async function kvmAccess(fs) {
  try {
    const handle = await fs.open(KVM_DEVICE, 'r+')
    await handle.close()
    return { kind: 'usable' }
  } catch (error) {
    const code = /** @type {any} */ (error)?.code
    if (code === 'ENOENT') return { kind: 'absent' }
    if (code === 'EACCES' || code === 'EPERM') return { kind: 'denied' }
    return { kind: 'error', detail: String(code ?? /** @type {any} */ (error)?.message ?? error) }
  }
}

/**
 * The admin step that lets `user` use the Kovo VM: the kvm group, then a NEW login shell (group membership is read at
 * login). Literal user name: in an admin's root shell (`su`), `$USER` is root.
 *
 * Image-based systems (Fedora Atomic) can have the group only in /usr/lib/group. `usermod` reads /etc/group alone, and can
 * then report success and change nothing. Fedora's documentation copies the group's line first ("Unable to add user to group",
 * https://docs.fedoraproject.org/en-US/fedora-silverblue/troubleshooting/); the command also checks that it worked.
 * @param {KvmCtx} ctx @param {string} user
 */
export async function kvmGroupSteps(ctx, user) {
  const name = shQuote(user)
  const root = await terminalRunner(ctx)
  const add = `usermod -aG kvm ${name}`
  const hasGroup = async file => /^kvm:/m.test((await readOrNull(ctx, file)) ?? '')
  const line = !(await hasGroup('/etc/group')) && (await hasGroup('/usr/lib/group')) ? `sh -c ${shQuote(copyGroupThen(add, name))}` : add
  return `have an admin run \`${root.command(line)}\` once, then start a new login shell (\`su - ${name}\`)`
}

/** The guarded copy makes a second run harmless. @param {string} add @param {string} name the quoted user name */
const copyGroupThen = (add, name) => [
  'grep -q "^kvm:" /etc/group || grep "^kvm:" /usr/lib/group >> /etc/group',
  add,
  `if id -nG ${name} | tr " " "\\n" | grep -qx kvm; then echo "Kovo: done. Now start a new login shell."`,
  'else echo "Kovo: the user is still not in the kvm group." >&2; exit 1; fi',
].join('; ')

/** Is `user` in the kvm group now, whether or not this login has it yet? @returns {Promise<boolean | null>} null: unknown */
async function inKvmGroup(ctx, user) {
  const groups = await run(ctx, 'id', ['-nG', user])
  return groups.code === 0 ? groups.stdout.trim().split(/\s+/).includes('kvm') : null
}

/**
 * Remember that Kovo asked for {@link kvmGroupSteps}, so uninstall can name the undo. A user who is already in the group
 * was not added because of this ask, and inside a container Kovo does not ask.
 * @param {Pick<import('./linux.mjs').RuntimeCtx, 'exec' | 'env' | 'fs' | 'homedir'>} ctx @param {string} user
 */
export async function recordKvmGroupAsk(ctx, user) {
  if ((await kvmAccess(ctx.fs)).kind !== 'denied' || (await inKvmGroup(ctx, user)) !== false) return
  if ((await idNamespace(ctx)).kind === 'some_ids') return
  const p = linuxPaths(ctx.homedir)
  await ctx.fs.mkdir(p.run, { recursive: true, mode: 0o700 })
  await ctx.fs.writeFile(p.kvmGroupAsked, `${user}\n`)
}

/**
 * The kvm group change Kovo asked for, when it was made and still holds, with the optional step that undoes it.
 * @param {import('./linux.mjs').RuntimeCtx} ctx @returns {Promise<import('./linux.mjs').KvmGroupChange>}
 */
export async function kvmGroupChange(ctx) {
  const user = (await readOrNull(ctx, linuxPaths(ctx.homedir).kvmGroupAsked))?.trim()
  if (!user || (await inKvmGroup(ctx, user)) !== true) return { kind: 'none' }
  const root = await terminalRunner(ctx)
  return { kind: 'added', user, remove: `run \`${root.command(`gpasswd -d ${shQuote(user)} kvm`)}\` if nothing else needs it` }
}

/**
 * Can this user run hardware-accelerated VMs? Opens /dev/kvm read-write, exactly what QEMU will do.
 * @param {KvmCtx} ctx
 * @returns {Promise<{ kind: 'kvm' } | { kind: 'no_kvm', reason: string }>}
 */
export async function probeKvm(ctx) {
  const access = await kvmAccess(ctx.fs)
  if (access.kind === 'usable') return { kind: 'kvm' }
  // Neither a group nor a kernel module can be added from in there.
  const ids = await idNamespace(ctx)
  if (ids.kind === 'some_ids') return { kind: 'no_kvm', reason: `Kovo runs inside ${ids.where} that cannot use /dev/kvm.` }
  const wsl = await insideWsl2(ctx)
  switch (access.kind) {
    case 'absent':
      return { kind: 'no_kvm', reason: await (wsl ? absentInWsl(ctx) : absentReason(ctx)) }
    case 'denied': {
      const user = userInfo().username
      return {
        kind: 'no_kvm',
        reason:
          `Your user (${user}) cannot open /dev/kvm. To use the Kovo VM, ${await kvmGroupSteps(ctx, user)}, ${USE_VM} there.` +
          // WSL has no desktop login. Elsewhere it depends on the system's device rules whether one is enough.
          (wsl ? '' : ` On some computers, logging into this machine's desktop session as ${user} is enough instead of the group.`),
      }
    }
    case 'error':
      return { kind: 'no_kvm', reason: `Kovo could not open /dev/kvm: ${access.detail}` }
    default:
      throw new Error(`unhandled /dev/kvm access: ${JSON.stringify(/** @type {never} */ (access))}`)
  }
}

/** The KVM module for this processor; null when it does not offer virtualization here. @param {KvmCtx} ctx */
async function kvmModuleName(ctx) {
  const flag = /^flags\s*:.*\b(vmx|svm)\b/m.exec((await readOrNull(ctx, '/proc/cpuinfo')) ?? '')?.[1]
  return flag === undefined ? null : KVM_MODULES[/** @type {'vmx' | 'svm'} */ (flag)]
}

const loadModule = async (ctx, name) => `have an admin run \`${(await terminalRunner(ctx)).command(`modprobe ${name}`)}\`, ${USE_VM}`

/**
 * {@link absentReason} inside WSL 2. That is a VM itself, so virtualization is on in the firmware whenever this runs, and
 * Microsoft builds the kernel. @param {KvmCtx} ctx
 */
async function absentInWsl(ctx) {
  const name = await kvmModuleName(ctx)
  if (name === null) return `Windows does not offer nested virtualization to this Linux (WSL 2), so it has no /dev/kvm. ${DOCKER_INSTEAD}`
  const module = await kvmModule(ctx, name, (await run(ctx, 'uname', ['-r'])).stdout.trim())
  const optional = module.kind === 'not_loaded' ? ` Optional, to use the Kovo VM: ${await loadModule(ctx, name)}.` : ''
  return `This Linux (WSL 2) has no /dev/kvm, because its kernel does not run KVM. ${DOCKER_INSTEAD}${optional}`
}

/** Why there is no /dev/kvm: the firmware only when the processor does not offer virtualization. @param {KvmCtx} ctx */
async function absentReason(ctx) {
  const name = await kvmModuleName(ctx)
  if (name === null) {
    return 'This machine has no /dev/kvm: hardware virtualization is off in the firmware (BIOS/UEFI) settings or ' +
      'not offered to this machine.'
  }
  const release = (await run(ctx, 'uname', ['-r'])).stdout.trim()
  const module = await kvmModule(ctx, name, release)
  const lead = 'This machine has no /dev/kvm. Its processor supports virtualization, but'
  switch (module.kind) {
    case 'in_kernel':
      return `${lead} the device is missing although the running kernel has KVM: this system hides it (containers do), or ` +
        'hardware virtualization is off in the firmware (BIOS/UEFI) settings.'
    case 'not_loaded': {
      return `${lead} the running kernel's KVM module (${name}) is not loaded. Optional, to use the Kovo VM: ` +
        `${await loadModule(ctx, name)}. If the module refuses to load, hardware virtualization is off in the firmware ` +
        '(BIOS/UEFI) settings.'
    }
    case 'not_installed': {
      const suse = (await distroIds(ctx)).some(id => SUSE_IDS.includes(id))
      const full = suse ? `the full kernel package (${SUSE_FULL_KERNEL})` : "the distro's full kernel package"
      return `${lead} the running kernel has no KVM module loaded, and the installed kernel package (${release}) does not ` +
        `include one. Optional, to use the Kovo VM: have an admin install ${full}, restart the computer, ${USE_VM}.`
    }
    case 'files_gone': {
      const gone = `${lead} the running kernel has no KVM module loaded, and its module files are not on this computer`
      if (await startedSinceChange(ctx, '/lib/modules')) return `${gone}, also after a restart.`
      return `${gone} (a system update can remove them). Optional, to use the Kovo VM: restart the computer, ${USE_VM}.`
    }
    default:
      throw new Error(`unhandled KVM module state: ${JSON.stringify(/** @type {never} */ (module))}`)
  }
}

/** @param {KvmCtx} ctx @param {string} name @param {string} release @returns {Promise<KvmModule>} */
async function kvmModule(ctx, name, release) {
  const loaded = (await readOrNull(ctx, '/proc/modules')) ?? ''
  if (loaded.split('\n').some(line => line.split(' ')[0] === name)) return { kind: 'in_kernel' }
  // depmod's lists name the files: `kernel/arch/x86/kvm/kvm-intel.ko.zst: <dependencies>`.
  const file = `/${name.replace('_', '-')}.ko`
  const listed = async list => (await readOrNull(ctx, `/lib/modules/${release}/${list}`))?.split('\n')
    .some(line => line.split(':')[0].includes(file))
  if (await listed('modules.builtin')) return { kind: 'in_kernel' }
  const installed = await listed('modules.dep')
  if (installed === undefined) return { kind: 'files_gone' }
  return { kind: installed ? 'not_loaded' : 'not_installed' }
}
