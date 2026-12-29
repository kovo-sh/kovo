// The machine that Kovo runs its own Docker in, where it has one: its virtual machine on Linux and on a Mac, and its WSL distro on
// Windows. `kovo down` stops it once nothing runs in it (`../sandbox-stop.mjs`), because it keeps its memory for as long as it runs,
// and leaves a mark here. As long as that is true, no command that only looks starts the machine, or calls it broken.
import { existsSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from '../durable-write.mjs'
import { VM_ENGINE } from './linux-vm-runtime.mjs'
import { KOVO_ENGINE_SOURCE } from './macos-host.mjs'

const VM = "Kovo's virtual machine"
const DISTRO = "Kovo's WSL distro"

/** The machine each of Kovo's own engines runs in. Its Docker without a machine, and one of the user's, are not here. */
const MACHINES = new Map([[VM_ENGINE, VM], [KOVO_ENGINE_SOURCE, VM], ['wsl-kovo', DISTRO]])

/** What the machine of this engine is called; null when Kovo has none there. @param {string} engine @returns {string | null} */
export const machineOf = engine => MACHINES.get(engine) ?? null

/** Kovo's own sandbox, with or without a machine, and not a Docker the user already had. @param {string} engine */
export const isKovosEngine = engine => MACHINES.has(engine) || engine === 'kovo-rootless-docker'

/** The machine Kovo would have on this system. @param {{ platform: string }} ctx */
export const machineHere = ({ platform }) => (platform === 'win32' ? DISTRO : VM)

/** It belongs to the machine, which is in the user's home whatever folder `--dir` or `KOVO_HOME` names. @param {string} homedir */
const mark = homedir => join(homedir, '.kovo', 'run', 'machine.stopped-by-down')

/** `kovo down` stopped the machine. @param {{ homedir: string }} ctx */
export const markMachineOff = ({ homedir }) => writeFileDurable(mark(homedir), '', 0o600)

/** Kovo's engine runs again. @param {{ homedir: string }} ctx */
export const clearMachineOff = ({ homedir }) => rmSync(mark(homedir), { force: true })

/** @param {{ homedir: string }} ctx */
export const isMarkedOff = ({ homedir }) => existsSync(mark(homedir))
