/**
 * A stand-in computer of `kovo-machines.mjs` with labs in its Docker: `desk` is a lab without a record of the folder it was last started
 * with, and `shop` one with such a record. Docker starts its labs together with the machine, by their restart policies.
 */
import { mkdirSync, realpathSync, renameSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { LAB_COMPOSE_FILE, labProjectName } from '../../packages/cli/src/lab-boot.mjs'
import {
  markStoppedByDown,
  recordStart,
  rememberLabFolder,
} from '../../packages/cli/src/lab-folders.mjs'
import { writeLabRecord } from '../../packages/cli/src/lab-record.mjs'
import { macPaths } from '../../packages/cli/src/runtime/macos-host.mjs'
import { clearMachineOff } from '../../packages/cli/src/runtime/own-machine.mjs'
import { dockerOf } from './lab-docker.mjs'

/** What a boot writes down of a lab. @param {string} home @param {string} repo */
export function recordLab(home, repo) {
  const project = labProjectName(repo)
  rememberLabFolder(home, project, repo)
  writeLabRecord(home, project, {
    ...{ projectId: '00000000-0000-4000-8000-0000000000ca', origin: 'http://always:3000' },
    ...{ hostPorts: [], database: { kind: 'none' } },
    restore: {
      ...{ args: ['-p', project], override: '{"services":{}}', service: 'always' },
      ...{ network: 'n', alias: 'a', root: repo, composeFile: LAB_COMPOSE_FILE },
    },
  })
}

/** @param {import('node:test').TestContext} t @param {(t: import('node:test').TestContext) => any} make */
export async function labComputer(t, make) {
  const pc = make(t)
  await pc.world.ready?.()
  const top = realpathSync(pc.homedir)
  const [desk, other, shop] = ['desk', 'other', 'shop'].map(name => join(top, name))
  for (const repo of [desk, other, shop]) {
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  always:\n    image: web:1\n')
  }
  const labs = dockerOf(pc.homedir)
  const deskProject = labProjectName(desk)
  const projects = new Set()
  const { world } = pc
  const answers = () => world.on && world.engine
  let isOn = answers()
  /** The labs stop and start with the Docker in the machine. */
  const follow = () => {
    if (isOn === answers()) return
    isOn = answers()
    if (isOn) {
      world.did.push('its Docker started')
      labs.boot()
    } else labs.shutdown()
  }
  const { runner } = world
  world.runner = async (cmd, args, options) => {
    // Or the end of a machine and its next start are one step here, and no lab stops or starts.
    await world.settled?.()
    follow()
    const at = [cmd, ...args].findIndex(word => /^([^=]*[\\/])?docker(\.exe)?$/.test(word))
    const words = at < 0 ? [] : args.slice(at)
    if (words[0] === '--host') words.splice(0, 2)
    const mine = words.some(word => [...projects].some(project => word.includes(project)))
    if (mine && answers() && !world.broken) {
      const ran = labs.runs(deskProject)
      const answer = await (words[0] === 'compose'
        ? labs.engine.compose(words)
        : labs.engine.docker(words))
      if (ran && !labs.runs(deskProject)) world.did.push('the lab of desk stopped')
      return answer
    }
    // The Docker in the machine is broken, not the programs of this computer that reach it.
    const asksGuest = args[0] === 'ssh' || /\bdocker (info|version|ps)\b/.test(args.join(' '))
    const isSick = world.broken || (world.on && !world.engine)
    if (isSick && asksGuest) return { code: 1, stdout: '', stderr: 'no Docker answers' }
    if (isSick && at === 0 && words[0] === '--version')
      return { code: 0, stdout: 'Docker version 29.0.0\n', stderr: '' }
    const answer = await runner(cmd, args, options)
    follow()
    if (words[0] !== 'ps' || answer.code !== 0) return answer
    return { ...answer, stdout: answer.stdout + (await labs.engine.docker(words)).stdout }
  }
  /** A lab of an older Kovo that runs. */
  const lab = repo => {
    const project = labProjectName(repo)
    projects.add(project)
    mkdirSync(join(repo, '.kovo'), { recursive: true })
    writeFileSync(join(repo, LAB_COMPOSE_FILE), 'services:\n  always:\n    image: web:1\n')
    labs.up(project)
    recordLab(pc.home, repo)
    return project
  }
  lab(desk)
  const shopProject = lab(shop)
  recordStart(pc.home, shopProject, shop, LAB_COMPOSE_FILE)
  const turnOff = async () => {
    const down = await pc.cli('down')
    if (down.code !== 0) throw new Error(down.said)
    follow()
    markStoppedByDown(pc.home, deskProject, desk)
    labs.asOlderKovoLeftIt(deskProject)
    world.did.length = 0
  }
  return {
    ...pc,
    ...{ desk, other, shop, lab, deskProject, shopProject, labs },
    /** The user starts Kovo's machine on a Mac, without Kovo. */
    startMachine: [
      macPaths({ homedir: () => pc.homedir, env: {} }).colima,
      ['start', '--profile', 'kovo'],
    ],
    /** The machine is off since the computer was restarted, and not since `kovo down`: then these commands start it. */
    offByRestart: async () => {
      await turnOff()
      clearMachineOff({ homedir: pc.homedir, env: {}, platform: pc.platform })
    },
    /** The machine is on, and Docker in it has ended: a lab of `desk` is as an older Kovo left it. */
    engineOff: async () => {
      world.engine = false
      follow()
      labs.asOlderKovoLeftIt(deskProject)
      world.did.length = 0
    },
    /** Kovo is off. The lab of `desk` has the restart policies that an older Kovo left it, so Docker starts it with itself. */
    off: turnOff,
    link: () => {
      renameSync(desk, `${desk}-before`)
      symlinkSync(other, desk)
    },
    putBack: () => {
      rmSync(desk)
      renameSync(`${desk}-before`, desk)
    },
  }
}
