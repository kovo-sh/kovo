// The one lab compose policy gate. `kovo lab boot` and `kovo lab restore` both run it on the BASE normalized model
// (`docker compose -p <project> -f <lab file> config`, never merged with Kovo's own egress override), so a lab file a
// boot refuses is never restarted by a restore, and Kovo's own gate service and out-network are never read as the lab's.
import { labComposeViolations } from './lab-compose-policy.mjs'
import { egressViolations } from './lab-egress.mjs'
import { checkEmulateLab } from './lab-emulate.mjs'

/**
 * @typedef {import('./lab-compose-policy.mjs').LabViolation} LabViolation
 * @typedef {import('./lab-emulate.mjs').EmulateCheck} EmulateCheck
 * @typedef {{ kind: 'allowed', emulate: EmulateCheck }
 *   | { kind: 'refused', services: { name: string, healthy: false, logTail: string[] }[], hint: string }} LabComposeVerdict
 */

/**
 * Every boot policy check (compose policy, egress gate names, Emulate sidecars) on a base normalized lab model.
 * @param {any} model output of `docker compose -p <project> -f <lab file> config --format json` (no Kovo override)
 * @param {{ root: string, hostRoot: string, project: string, text: string, shown: string }} opts `root`: the repo as
 *   the engine sees it; `hostRoot`: the same repo on the host; `text`: the lab file (line pointers only); `shown`: the
 *   lab file's repo-relative path in hints
 * @returns {LabComposeVerdict}
 */
export function validateLabCompose(model, { root, hostRoot, project, text, shown }) {
  const emulate = checkEmulateLab(model, { root, hostRoot, text })
  const violations = [
    ...labComposeViolations(model, { root, hostRoot, project, text }),
    ...emulate.violations,
    ...egressViolations(model, text),
  ]
  if (violations.length === 0) return { kind: 'allowed', emulate }
  const byService = new Map()
  for (const v of violations) {
    const where = `${shown}${v.line === null ? '' : ` line ${v.line}`} (${v.path})`
    const key = v.service ?? 'top-level'
    byService.set(key, [...(byService.get(key) ?? []), `${where}: ${v.problem}. ${v.fix}`])
  }
  const first = violations[0]
  const more = violations.length > 1 ? ` ${violations.length - 1} more problem(s) are listed in the logs.` : ''
  return {
    kind: 'refused',
    services: [...byService].map(([name, logTail]) => ({ name, healthy: false, logTail })),
    hint:
      `Kovo refuses this lab file: ${shown}${first.line === null ? '' : ` line ${first.line}`} (${first.path}) ` +
      `${first.problem}. ${first.fix}${more}`,
  }
}
