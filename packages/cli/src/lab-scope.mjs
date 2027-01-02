// Which labs on an engine an uninstall may remove. Labs carry no name of the Kovo that booted them: only its record
// (`<kovoHome>/labs/<project>.json`) says so. While another Kovo is on the engine, a lab without a record here may be that
// one's, so it stays and is named. With no other Kovo there, every lab is this one's, also one whose record is lost.
import { existsSync } from 'node:fs'
import { labDown, labDownAll } from './lab-down.mjs'
import { BUILD_LABEL } from './lab-egress.mjs'
import { RELAY_LABEL } from './lab-engine.mjs'
import { LAB_PROJECT_PREFIX, PROJECT_LABEL } from './lab-network.mjs'
import { recordPath } from './lab-record.mjs'
import { kovoBeside } from './stack-owner.mjs'
import { assertNever } from './util.mjs'

/**
 * @typedef {import('./stack-owner.mjs').EngineState} EngineState
 * @typedef {import('./stack-owner.mjs').StackNames} StackNames
 * @typedef {{ kind: 'all' } | { kind: 'recorded', other: string, own: string[], kept: string[] }} LabScope
 *   `all`: no other Kovo is on the engine; `recorded`: the one from `other` is, so only the labs in `own` (compose projects
 *   with a record in this home) may go. `kept`: the other lab projects there
 */

/** @type {LabScope} */
export const ALL_LABS = Object.freeze({ kind: 'all' })

/** The builder of a lab's images: its container and its cache volume carry no label, only this name. */
const LAB_BUILDER = new RegExp(`^buildx_buildkit_(${LAB_PROJECT_PREFIX}.+)-build\\d+(?:_state)?$`)

/** @param {string | undefined} project */
export const isLab = project => typeof project === 'string' && project.startsWith(LAB_PROJECT_PREFIX)

/** The lab project a container, network or volume belongs to. @param {{ name: string, labels: Record<string, string> }} thing */
export const labProjectOf = ({ name, labels }) =>
  [labels[PROJECT_LABEL], labels[RELAY_LABEL], labels[BUILD_LABEL], LAB_BUILDER.exec(name)?.[1]].find(isLab)

/**
 * Read it once, before any lab goes: removing a lab deletes its record.
 * @param {EngineState} state @param {StackNames} names @returns {LabScope}
 */
export function labScope(state, names) {
  const other = kovoBeside(state, names)
  if (other === null) return ALL_LABS
  const things = [...state.containers, ...state.networks, ...state.volumes]
  const projects = [...new Set(things.map(labProjectOf).filter(project => project !== undefined))].sort()
  const isRecorded = project => existsSync(recordPath(names.home, project))
  return { kind: 'recorded', other, own: projects.filter(isRecorded), kept: projects.filter(project => !isRecorded(project)) }
}

/** @param {LabScope} scope @param {(project: string) => boolean} isOf whether the thing belongs to this lab project */
export function inScope(scope, isOf) {
  switch (scope.kind) {
    case 'all':
      return true
    case 'recorded':
      return scope.own.some(isOf)
    default:
      return assertNever(scope, 'lab scope')
  }
}

/**
 * Remove the labs in `scope`, each with its own build cache.
 * @param {import('./lab-network.mjs').LabEngine} engine @param {string} home @param {LabScope} scope
 * @returns {Promise<import('./lab-down.mjs').LabDownResult[]>}
 */
export async function labsDown(engine, home, scope) {
  switch (scope.kind) {
    case 'all':
      return labDownAll(engine, home)
    case 'recorded': {
      const results = []
      for (const project of scope.own) results.push(await labDown(engine, home, project, 'remove'))
      return results
    }
    default:
      return assertNever(scope, 'lab scope')
  }
}

/** The labs that stay, as a sentence; null when none does. @param {LabScope} scope */
export function keptLabsNote(scope) {
  switch (scope.kind) {
    case 'all':
      return null
    case 'recorded':
      return scope.kept.length === 0 ? null :
        `Another Kovo, from ${scope.other}, uses this Docker too, so the labs that this Kovo has no record of were left ` +
          `alone: ${scope.kept.join(', ')}.`
    default:
      return assertNever(scope, 'lab scope')
  }
}
