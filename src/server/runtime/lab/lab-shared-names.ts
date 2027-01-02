/**
 * Whether an address of a project can lead to another app's lab. Kovo is on the network of every lab, and inside Kovo a
 * plain container name such as `api` leads to one container only, whichever lab Docker picks. A lab's own names
 * (`<lab>-<service>`, `packages/cli/src/lab-engine.mjs`) lead nowhere else, so most projects need no question to Docker.
 */
import { createHash } from 'node:crypto'
import { existsSync } from 'node:fs'
import { hostname } from 'node:os'
import { basename, dirname } from 'node:path'
import { z } from 'zod'
import { assertNever } from '../../../shared/run-status.ts'
import { isErr, ok, type Result } from '../../core/fx/result.ts'
import { isIpLiteralHost } from '../../public-suffix.ts'
import { LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS } from '../../run-safety-budgets.ts'
import { askEngineArgv } from './container-engine-runner.ts'
import type { EngineArgvFailure } from './engine-argv-exit-error.ts'
import { labExtDir } from './lab-ext-lease.ts'

/**
 * Where this server runs. On a computer itself no container name leads anywhere, so there is nothing to ask. In a container,
 * Docker's own lookup answers such names, and `docker` can tell whose they are.
 */
export type ServerPlace =
  | { readonly kind: 'computer' }
  | {
      readonly kind: 'container'
      /** The container's host name, which Docker sets to its short id. */
      readonly id: string
      readonly docker: (
        argv: readonly string[],
        signal: AbortSignal,
      ) => Promise<Result<string, EngineArgvFailure>>
    }

export function ownServerPlace(env: NodeJS.ProcessEnv): ServerPlace {
  if (!existsSync('/.dockerenv')) return { kind: 'computer' }
  const docker = (argv: readonly string[], signal: AbortSignal) =>
    askEngineArgv(argv, signal, 'worker', env)
  return { kind: 'container', id: hostname(), docker }
}

/** `shared`: `lab` (a compose project) has a container named like the host of `origin`; `folder`: its app's, when known. */
export type AddressCheck =
  | { readonly kind: 'own' }
  | {
      readonly kind: 'shared'
      readonly origin: string
      readonly lab: string
      readonly folder: string | null
    }
  | { readonly kind: 'unreadable'; readonly origin: string; readonly reason: string }

const LAB_PROJECT_PREFIX = 'kovo-lab-'
const PROJECT_LABEL = 'com.docker.compose.project'
const WORKING_DIR_LABEL = 'com.docker.compose.project.working_dir'

const FORMAT =
  '{"hostname":{{json .Config.Hostname}},"labels":{{json .Config.Labels}},"networks":{{json .NetworkSettings.Networks}}}'
const namesSchema = z.array(z.string()).nullish()
const containerSchema = z.object({
  hostname: z.string(),
  labels: z.record(z.string(), z.string()).nullable(),
  networks: z.record(z.string(), z.object({ Aliases: namesSchema, DNSNames: namesSchema })),
})
type Container = z.infer<typeof containerSchema>

const hostOf = (origin: string): string => new URL(origin).hostname.toLowerCase()

/** Whether Docker's lookup can answer this host with a container: never an IP address or this computer. */
const isContainerName = (host: string): boolean => !isIpLiteralHost(host) && host !== 'localhost'

/** What the names start with that only this lab has. */
const ownNamesOf = (lab: string): string => `${lab.slice(LAB_PROJECT_PREFIX.length)}-`

/** The app folder of a lab. The sandbox may see another path than the user: then the lab's name does not belong to it. */
function folderOf(lab: string, workingDir: string | undefined): string | null {
  if (workingDir === undefined) return null
  const isIts = (path: string) =>
    lab.endsWith(`-${createHash('sha256').update(path).digest('hex').slice(0, 8)}`)
  return [workingDir, dirname(workingDir)].find(isIts) ?? null
}

/** Docker's answer to a question about containers of which nothing is wrong but that some of `ids` no longer exist. */
function onlyGone(failure: EngineArgvFailure, ids: readonly string[]): boolean {
  switch (failure.kind) {
    case 'killed': // It had not said all it had to say.
      return false
    case 'exited': {
      const lines = failure.stderr.split('\n').filter(line => line.trim() !== '')
      const isGone = (line: string) =>
        ids.some(id => line.trimEnd().endsWith(`No such container: ${id}`))
      return lines.length > 0 && lines.every(isGone)
    }
    default:
      return assertNever(failure)
  }
}

interface LabContainer {
  readonly lab: string
  readonly folder: string | null
  readonly names: readonly string[]
}

/**
 * The running labs' containers on the networks this server is on. Labs stop at any time: when one is gone between the listing
 * and the question, Docker is asked again, until it answers for all it lists or `signal` ends it.
 */
async function visibleLabContainers(
  place: Extract<ServerPlace, { kind: 'container' }>,
  signal: AbortSignal,
): Promise<Result<LabContainer[], EngineArgvFailure>> {
  const rowFormat = `{{.ID}} {{.Label "${PROJECT_LABEL}"}}`
  const listing = ['ps', '--filter', `label=${PROJECT_LABEL}`, '--format', rowFormat]
  let ids: readonly string[]
  let described: Result<string, EngineArgvFailure>
  do {
    signal.throwIfAborted()
    const listed = await place.docker(listing, signal)
    if (isErr(listed)) return listed
    ids = listed.value
      .split('\n')
      .map(line => line.trim().split(' '))
      .flatMap(([id, project]) => (id && project?.startsWith(LAB_PROJECT_PREFIX) ? [id] : []))
    if (ids.length === 0) return ok([])
    const asked = ['container', 'inspect', '--format', FORMAT, place.id, ...ids]
    described = await place.docker(asked, signal)
  } while (isErr(described) && onlyGone(described.error, ids))
  if (isErr(described)) return described
  const [self, ...theirs] = described.value
    .trim()
    .split('\n')
    .map((line): Container => containerSchema.parse(JSON.parse(line)))
  if (self?.hostname !== place.id || theirs.length !== ids.length)
    throw new Error("Docker did not describe Kovo's own container and every lab container")
  const labs = theirs.map(({ labels, networks }) => {
    const lab = labels?.[PROJECT_LABEL] ?? ''
    const names = Object.entries(networks)
      .filter(([network]) => Object.hasOwn(self.networks, network))
      .flatMap(([, { Aliases, DNSNames }]) => [...(Aliases ?? []), ...(DNSNames ?? [])])
      .map(name => name.toLowerCase())
    return { lab, folder: folderOf(lab, labels?.[WORKING_DIR_LABEL]), names }
  })
  return ok(labs)
}

/**
 * Whether each of these origins of the project leads to its own lab or to no lab at all, as Docker has it now. A name that
 * another lab has is `shared`, also while the project's own lab is stopped or unknown. No answer is never `own`.
 */
export async function checkAddresses(
  place: ServerPlace,
  input: { readonly dataDir: string; readonly projectId: string; readonly origins: string[] },
  signal: AbortSignal,
): Promise<AddressCheck> {
  const named = input.origins.filter(origin => isContainerName(hostOf(origin)))
  const [first] = named
  if (first === undefined || place.kind === 'computer') return { kind: 'own' }
  try {
    // `kovo lab boot` links the project to its lab, and `kovo lab down` takes the link away.
    const linked = await labExtDir(input.dataDir, input.projectId)
    const ownLab = linked === null ? null : basename(linked)
    const plain = named.filter(
      origin => ownLab === null || !hostOf(origin).startsWith(ownNamesOf(ownLab)),
    )
    if (plain.length === 0) return { kind: 'own' }
    const timeout = AbortSignal.timeout(LAB_ATTACH_BOOT_FACTS_PROBE_TIMEOUT_MS)
    const containers = await visibleLabContainers(place, AbortSignal.any([signal, timeout]))
    if (isErr(containers)) {
      signal.throwIfAborted()
      return { kind: 'unreadable', origin: first, reason: containers.error.message }
    }
    for (const origin of plain) {
      const host = hostOf(origin)
      const other = containers.value.find(
        ({ lab, names }) =>
          names.includes(host) && lab !== ownLab && !host.startsWith(ownNamesOf(lab)),
      )
      if (other !== undefined)
        return { kind: 'shared', origin, lab: other.lab, folder: other.folder }
    }
    return { kind: 'own' }
  } catch (error) {
    // The caller gave up: that is no answer about the addresses.
    signal.throwIfAborted()
    const reason = error instanceof Error ? error.message : String(error)
    return { kind: 'unreadable', origin: first, reason }
  }
}
