/**
 * Takes away what one run of the lab copy gate's Docker tests started, also when the run is killed: a container that waits
 * for its input to end. The engine ends it when the test process is gone, however it went. A run that ends in order says
 * so first.
 *
 *   node lab-copy-gate-reaper.ts <tag of the run> <folder of the run>
 *
 * It removes what carries the run's tag, and what the gates of the run made: by the ids in their journals, since many runs
 * and a real gate may share one engine. A container goes even when it is paused.
 */
import { existsSync, readFileSync, readdirSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import { Engine, engineError } from '../../src/server/runtime/lab-copy-gate/engine.ts'
import { asList, asRecord } from '../../src/server/runtime/lab-copy-gate/refusal.ts'

const [tag = '', folder = ''] = process.argv.slice(2)
if (tag === '' || folder === '') throw new Error('the reaper needs the tag and the folder of a run')
const engine = new Engine('/engine.sock')
const ask = async (...[path, query]: Parameters<Engine['get']>): Promise<unknown> =>
  unwrapOrThrow(await engine.get(path, query), engineError)
const remove = async (...[path, query]: Parameters<Engine['remove']>): Promise<unknown> =>
  unwrapOrThrow(await engine.remove(path, query), engineError)
await ask(['version'])
process.stdout.write('ready\n')

let said = ''
for await (const chunk of process.stdin) said += String(chunk)
const inOrder = said.includes('done')

/** The gate goes first, or it would go on making things. */
await remove(['containers', `${tag}-gate`], { force: '1', v: '1' })

const starts = [`${tag}-`]
for (const state of readdirSync(folder)) {
  const file = join(folder, state, 'journal.json')
  if (!existsSync(file)) continue
  for (const { owner } of asList(asRecord(JSON.parse(readFileSync(file, 'utf8'))).made).map(
    asRecord,
  ))
    starts.push(`kovo-copy-${String(owner)}-`)
}
const isOurs = (name: string): boolean =>
  name !== `${tag}-reaper` && starts.some(start => name.startsWith(start))

type Thing = readonly ['containers' | 'networks' | 'volumes' | 'images', string]
/** Containers first: they hold the rest. */
async function things(): Promise<Thing[]> {
  const namesIn = async (path: readonly string[], query?: Readonly<Record<string, string>>) =>
    asList(await ask(path, query)).map(asRecord)
  const containers = await namesIn(['containers', 'json'], { all: '1' })
  const volumes = asList(asRecord(await ask(['volumes'])).Volumes).map(asRecord)
  const all: Thing[] = [
    ...containers.flatMap(one =>
      asList(one.Names).map((name): Thing => ['containers', String(name).slice(1)]),
    ),
    ...(await namesIn(['networks'])).map((one): Thing => ['networks', String(one.Name)]),
    ...volumes.map((one): Thing => ['volumes', String(one.Name)]),
    ...(await namesIn(['images', 'json'])).flatMap(one =>
      asList(one.RepoTags).map((name): Thing => ['images', String(name)]),
    ),
  ]
  return all.filter(([, name]) => isOurs(name))
}

const queries = { containers: { force: '1', v: '1' }, images: { force: '1', noprune: '1' } }
/**
 * Removes until nothing is left. A round that got nothing away ends it, unless something is gone a moment later: the owner
 * sweep of the Docker lane may be removing the same things (`scripts/lib/docker-owner-sweep.mts`).
 */
async function removeAll(): Promise<void> {
  for (let left = await things(); left.length > 0; left = await things()) {
    let gone = 0
    for (const [kind, name] of left)
      try {
        const query = kind === 'containers' || kind === 'images' ? queries[kind] : {}
        await remove([kind, name], query)
        gone += 1
      } catch (err) {
        process.stderr.write(`${String(err)}\n`)
      }
    if (gone > 0) continue
    await delay(2000)
    if ((await things()).length >= left.length)
      throw new Error(`left behind: ${left.map(String).join(' ')}`)
  }
}

await removeAll()
if (!inOrder) {
  // A command the killed run had just given may still take effect.
  await delay(2000)
  await removeAll()
}
for (const name of readdirSync(folder)) rmSync(join(folder, name), { recursive: true })
