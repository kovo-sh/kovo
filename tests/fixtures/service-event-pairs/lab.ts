/**
 * Starts one of these apps in this process, or lays it out as a folder of its own that a lab can boot.
 *
 * `billing/a` is the app of `billing/a.ts`. A laid-out folder holds only the files that app uses, with the entry file
 * named `main.ts`: nothing in it tells that the app has partners.
 *
 * @live-state: the `.kovo/` files read here are these fixtures' own, checked in beside this file.
 */
import { cpSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { dirname, isAbsolute, join, relative, resolve, sep } from 'node:path'
import { load } from 'js-yaml'
import { type App, type Environment, type RunningApp, start } from './shared/app.ts'

const HERE = import.meta.dirname
const REPOSITORY = resolve(HERE, '../../..')
const LAB_FILE = '.kovo/lab.compose.yml'

export type Lab =
  | `billing/${'a' | 'b' | 'c'}`
  | `${'members' | 'signup-events'}/${'a' | 'b'}`
  | `${'contact' | 'inbox' | 'mail-links' | 'reset' | 'lockout'}/main`
  | `ended-session${'' | '-json' | '-pair'}/main`

/** The environment the lab file gives the app, with `secrets` in the places it leaves open. */
export function labEnvironment(lab: Lab, secrets: Environment): Environment {
  const file = load(readFileSync(join(HERE, dirname(lab), LAB_FILE), 'utf8')) as {
    services: { web: { environment: Record<string, string> } }
  }
  const given = Object.entries(file.services.web.environment).map(([name, value]) => {
    if (value !== `\${${name}:?}`) return [name, value]
    if (!secrets[name]) throw new Error(`${lab} needs ${name}`)
    return [name, secrets[name]]
  })
  return Object.fromEntries(given)
}

/** Starts the app on a free loopback port, with its data in memory. */
export async function startLab(
  lab: Lab,
  secrets: Environment,
  now: () => number = Date.now,
): Promise<RunningApp> {
  const { app } = (await import(`./${lab}.ts`)) as { app: App }
  const env = { ...labEnvironment(lab, secrets), DATABASE_FILE: ':memory:' }
  return start(app, { env, now, host: '127.0.0.1', port: 0 })
}

/** `entry` and every file it imports, directly or not. */
function filesOf(entry: string, seen = new Set<string>()): Set<string> {
  if (seen.has(entry)) return seen
  seen.add(entry)
  for (const [, path = ''] of readFileSync(entry, 'utf8').matchAll(/ from '(\.[^']+)'/g))
    filesOf(resolve(dirname(entry), path), seen)
  return seen
}

/**
 * Writes the app into the new folder `folder`, outside this repository. `docker compose -f .kovo/lab.compose.yml up --wait`
 * or `kovo lab boot` starts it there. The secrets go into `.kovo/.env`, which only the lab file reads.
 */
export function layOutLab(lab: Lab, folder: string, secrets: Environment): void {
  const place = relative(realpathSync(REPOSITORY), realpathSync(dirname(resolve(folder))))
  if (place !== '..' && !place.startsWith(`..${sep}`) && !isAbsolute(place))
    throw new Error(`${folder} is inside this repository, and it would hold the lab's secrets`)
  labEnvironment(lab, secrets)
  mkdirSync(folder)
  const app = join(HERE, dirname(lab))
  const entry = join(HERE, `${lab}.ts`)
  for (const file of filesOf(entry)) {
    const to = file === entry ? 'app/main.ts' : relative(HERE, file).replace(dirname(lab), 'app')
    cpSync(file, join(folder, to))
  }
  cpSync(join(HERE, 'shared/Dockerfile'), join(folder, 'shared/Dockerfile'))
  cpSync(join(app, 'package.json'), join(folder, 'package.json'))
  cpSync(join(app, LAB_FILE), join(folder, LAB_FILE))
  const lines = Object.entries(secrets).map(([name, value]) => `${name}=${value}\n`)
  if (lines.length > 0) writeFileSync(join(folder, '.kovo/.env'), lines.join(''), { mode: 0o600 })
}
