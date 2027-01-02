/**
 * The labs `kovo lab boot` recorded (`layer: runtime`), from a file mounted read-only into the gate: neither the server
 * nor a lab can write it, and it is the only thing that says which containers make up a lab. Labels say nothing, since a
 * lab file can set them. It is read again for every request.
 */
import { readFileSync } from 'node:fs'
import { isLabName } from '../../../domain/lab-copies.ts'
import type { LabName } from '../../../domain/lab-copies.ts'
import { isFullContainerId } from '../sandbox/container-supervisor-contract.ts'
import { ok } from '../../core/fx/result.ts'
import type { Result } from '../../core/fx/result.ts'
import { refused } from './refusal.ts'
import type { Refused } from './refusal.ts'

/** One lab in the file `{ "version": 1, "labs": [...] }`. Every container by its full id. */
export interface RecordedLab {
  readonly lab: LabName
  /** The container that serves the app, and the port it listens on. */
  readonly app: { readonly container: string; readonly port: number }
  /** Every other container that keeps running, also Kovo's copy of a vendor (Firebase sign-in, Supabase). */
  readonly services: readonly string[]
  /** What Kovo puts into every lab (`kovo-egress`, `kovo-ext`): paused with it, never copied. */
  readonly kovo: readonly string[]
}

const keysAre = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  value !== null &&
  typeof value === 'object' &&
  Object.keys(value).sort().join() === [...keys].sort().join()

const isIdList = (value: unknown): value is readonly string[] =>
  Array.isArray(value) && value.every(id => typeof id === 'string' && isFullContainerId(id))

const isPort = (value: unknown): value is number =>
  typeof value === 'number' && Number.isInteger(value) && value > 0 && value < 65536

function labOf(raw: unknown): RecordedLab | null {
  if (!keysAre(raw, ['lab', 'app', 'services', 'kovo'])) return null
  const { lab, app, services, kovo } = raw
  if (!isLabName(lab) || !keysAre(app, ['container', 'port'])) return null
  const { container, port } = app
  if (typeof container !== 'string' || !isFullContainerId(container) || !isPort(port)) return null
  if (!isIdList(services) || !isIdList(kovo)) return null
  const all = [container, ...services, ...kovo]
  return new Set(all).size === all.length ? { lab, app: { container, port }, services, kovo } : null
}

function labsIn(file: string): readonly RecordedLab[] | null {
  let raw: unknown
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch {
    return null
  }
  if (!keysAre(raw, ['version', 'labs']) || raw.version !== 1 || !Array.isArray(raw.labs))
    return null
  const labs = raw.labs.map(labOf)
  return labs.every(lab => lab !== null) ? labs : null
}

/**
 * The volume through which `kovo lab boot` hands a lab its app's folder (`packages/cli/src/lab-app-mounts.mjs`). A lab file may
 * give one of its own volumes this name, so the name says nothing without the volume's options (`freeze.ts`).
 */
export const appFolderVolumeOf = (lab: LabName): string => `${lab}_kovo-app-folder`

/** Every container of a recorded lab. */
export const containersOf = ({ app, services, kovo }: RecordedLab): readonly string[] => [
  app.container,
  ...services,
  ...kovo,
]

/** Every lab of the record, null when it cannot be read. */
export const recordedLabs = (file: string): readonly RecordedLab[] | null => labsIn(file)

/** The record of `name`; any other lab, or a file not wholly in its form, is refused. */
export function recordedLab(file: string, name: LabName): Result<RecordedLab, Refused> {
  const labs = labsIn(file)
  if (labs === null)
    return refused('record_unreadable', 'The record of the labs Kovo booted cannot be read.')
  const [lab, ...more] = labs.filter(one => one.lab === name)
  if (lab === undefined || more.length > 0)
    return refused('lab_not_recorded', 'Kovo has no record of having booted this lab.')
  return ok(lab)
}
