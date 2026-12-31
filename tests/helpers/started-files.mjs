/** For a finished boot that a test writes down by hand: what a real one keeps of the files it had read, which are those there now. */
import { mkdirSync } from 'node:fs'
import { dirname } from 'node:path'
import { labProjectName, LAB_COMPOSE_FILE } from '../../packages/cli/src/lab-boot.mjs'
import {
  changedMeanwhile,
  labFilesNow,
  labMadeOf,
  recordStanding,
} from '../../packages/cli/src/lab-standing.mjs'
import { standingFile } from '../../packages/cli/src/lab-state.mjs'

export function keepStartedFiles(home, repo, result, composeFile = LAB_COMPOSE_FILE) {
  const task = { repo, composeFile }
  const files = labFilesNow(task)
  mkdirSync(dirname(standingFile(home, labProjectName(repo))), { recursive: true })
  const warnings = result.warnings ?? []
  const madeOf = labMadeOf({}, task, files)
  recordStanding(home, repo, madeOf, { ...result, warnings }, changedMeanwhile(files, files))
}
