// The volumes that an earlier start of the lab made. Docker keeps the settings a volume was made with, also when the lab file
// says something else now, so what the lab file says is not enough: a boot and a restore judge the volumes themselves too, by the
// same list (`lab-mount-policy.mjs`), before anything of the lab starts.
import { redactText } from './fix-prompt.mjs'
import { repoEscape } from './lab-compose-policy.mjs'
import { volumeProblems } from './lab-mount-policy.mjs'
import { lastLine, PROJECT_LABEL } from './lab-network.mjs'

/**
 * @typedef {{ kind: 'allowed' } | { kind: 'refused', reason: string, fixes: import('./lab-network.mjs').KovoFix[] }} KeptVolumes
 */

/**
 * Whether the volumes the lab is about to use, as the engine has them, are ones a lab file may ask for.
 * @param {import('./lab-network.mjs').LabEngine} engine
 * @param {{ project: string, model: any, root: string, hostRoot: string }} lab `model`: the lab file's normalized model; `root`:
 *   the repo as the engine sees it; `hostRoot`: the same repo on the host
 * @returns {Promise<KeptVolumes>}
 */
export async function judgeKeptVolumes(engine, { project, model, root, hostRoot }) {
  const used = new Set(Object.entries(model?.volumes ?? {}).map(([key, volume]) => volume?.name ?? `${project}_${key}`))
  if (used.size === 0) return { kind: 'allowed' }
  const cannotTell = (what, why) => ({
    kind: /** @type {const} */ ('refused'),
    reason: `Kovo could not ${what} the lab's volumes: ${redactText(why)}. Run \`kovo lab boot --json\` again.`,
    fixes: [],
  })
  const listed = await engine.docker(['volume', 'ls', '-q', '--filter', `label=${PROJECT_LABEL}=${project}`])
  if (listed.code !== 0) return cannotTell('list', lastLine(listed))
  const kept = listed.stdout.split(/\s+/).filter(name => used.has(name))
  if (kept.length === 0) return { kind: 'allowed' }
  const inspected = await engine.docker(['volume', 'inspect', ...kept])
  if (inspected.code !== 0) return cannotTell('read the settings of', lastLine(inspected))
  /** @type {{ Name: string, Driver: string, Options: Record<string, string> | null }[]} */
  let volumes
  try {
    volumes = JSON.parse(inspected.stdout)
  } catch (error) {
    return cannotTell('read the settings of', String(error))
  }
  for (const { Name, Driver, Options } of volumes) {
    const [first] = volumeProblems({ driver: Driver, driver_opts: Options }, path => repoEscape(root, hostRoot, path))
    if (first === undefined) continue
    return {
      kind: 'refused',
      reason:
        `The lab's volume ${Name} was made by an earlier start and ${redactText(first.problem)}. Docker keeps those settings whatever the ` +
        'lab file says now. Remove the lab with its data, then boot again: the new volume follows the lab file.',
      fixes: [
        { text: 'Remove the lab and all its data', command: 'kovo lab down --json' },
        { text: 'Boot the lab again', command: 'kovo lab boot --json' },
      ],
    }
  }
  return { kind: 'allowed' }
}
