/**
 * Per-service container user for compose / repo lab services under SANDBOX-RULE: the non-root numeric `uid:gid` the
 * container runs as, by precedence operator `KOVO_LAB_USER` > numeric non-root compose `user:` > numeric non-root image
 * `Config.User` > the unprivileged `65534:65534` fallback. Compose parsing already rejects a root `user:`; a spec still
 * carrying one is forced to the fallback (never uid/gid 0). Matching the image's declared user is what makes
 * stack-private named volumes writable: a fresh volume copies the image's ownership of its mount target (SANDBOX-RULE
 * admits no root or CAP_CHOWN helper that could chown it). The image a service runs is `resolveLabServiceImage`'s.
 */
import { DEFAULT_UNPRIVILEGED_LAB_USER, resolveLabServiceContainerUser } from '../../lab-proxy.ts'
import {
  LAB_CONTAINER_USER_ENV,
  assertSafeLabImageReference,
  assertValidNonRootNumericUser,
} from './lab-proxy-spec.ts'
import type { DockerRunner, LabServiceSpec } from './lab-proxy-spec.ts'
import type { LabContainerStore } from '../sandbox/container-supervisor-contract.ts'

type DeclaredUser =
  | { readonly kind: 'absent' }
  | { readonly kind: 'non_root'; readonly user: string }
  | { readonly kind: 'root' }
  | { readonly kind: 'not_numeric' }

const NUMERIC_ID = /^\d{1,10}$/
const UNPRIVILEGED_GID = DEFAULT_UNPRIVILEGED_LAB_USER.split(':')[1]

/**
 * Classify a compose `user:` / image `Config.User`. `""` is the engine's root default (absent here, so the caller
 * falls through); any uid or gid of `0` / `root` is root. Names other than `root` cannot be resolved to the numeric
 * `uid:gid` SANDBOX-RULE requires without reading the image's account database, so they are `not_numeric`. A bare
 * uid runs with the unprivileged gid (least privilege; the engine would otherwise pick the image's primary group or 0).
 */
function classifyDeclaredLabUser(raw: string | undefined): DeclaredUser {
  const value = raw?.trim() ?? ''
  if (value === '') return { kind: 'absent' }
  const parts = value.split(':')
  if (parts.some(part => /^0+$/.test(part) || part.toLowerCase() === 'root'))
    return { kind: 'root' }
  const [uid = '', gid = UNPRIVILEGED_GID] = parts
  if (parts.length > 2 || !NUMERIC_ID.test(uid) || !NUMERIC_ID.test(gid))
    return { kind: 'not_numeric' }
  const user = assertValidNonRootNumericUser(`${Number(uid)}:${Number(gid)}`, 'lab service user')
  return { kind: 'non_root', user }
}

type LabServiceUserSource =
  | 'operator_override'
  | 'compose_user'
  | 'image_config_user'
  | 'unprivileged_fallback'

interface LabServiceUser {
  readonly user: string
  readonly source: LabServiceUserSource
  /** Declared users that were not honoured (root or non-numeric), in precedence order. */
  readonly refused: readonly string[]
}

function refusal(origin: string, raw: string, declared: DeclaredUser): string[] {
  if (declared.kind === 'root') return [`${origin} "${raw.trim()}" resolves to root`]
  if (declared.kind === 'not_numeric')
    return [`${origin} "${raw.trim()}" is not a numeric uid[:gid]`]
  return []
}

async function chooseLabServiceUser(input: {
  readonly docker: DockerRunner
  readonly env: NodeJS.ProcessEnv
  readonly service: LabServiceSpec
  readonly imageName: string
  readonly signal: AbortSignal | undefined
}): Promise<LabServiceUser> {
  if (input.env[LAB_CONTAINER_USER_ENV]?.trim()) {
    return {
      user: resolveLabServiceContainerUser(input.env),
      source: 'operator_override',
      refused: [],
    }
  }
  const composeRaw = input.service.user ?? ''
  const compose = classifyDeclaredLabUser(composeRaw)
  if (compose.kind === 'non_root')
    return { user: compose.user, source: 'compose_user', refused: [] }
  const refused = refusal('compose user', composeRaw, compose)
  if (compose.kind === 'root')
    return { user: DEFAULT_UNPRIVILEGED_LAB_USER, source: 'unprivileged_fallback', refused }
  const image = assertSafeLabImageReference(
    input.imageName,
    `lab service "${input.service.name}" user`,
  )
  const imageRaw = await input.docker(
    ['image', 'inspect', '--format', '{{.Config.User}}', image],
    input.signal,
  )
  const declared = classifyDeclaredLabUser(imageRaw)
  if (declared.kind === 'non_root')
    return { user: declared.user, source: 'image_config_user', refused }
  refused.push(...refusal('image Config.User', imageRaw, declared))
  return { user: DEFAULT_UNPRIVILEGED_LAB_USER, source: 'unprivileged_fallback', refused }
}

interface LabRunEventSink {
  event(runId: string, kind: string, message: string, detail: Record<string, unknown>): unknown
}

/** Launch hands a container-registry store; the run-event channel is used whenever that store also carries it. */
function runEventSink(store: LabContainerStore | undefined): LabRunEventSink | undefined {
  return store && 'event' in store && typeof store.event === 'function'
    ? (store as LabContainerStore & LabRunEventSink)
    : undefined
}

/** Resolve the service's container user and record the decision (source + refused declarations) as a run event. */
export async function resolveLabServiceUser(input: {
  readonly docker: DockerRunner
  readonly env: NodeJS.ProcessEnv
  readonly service: LabServiceSpec
  readonly imageName: string
  readonly signal: AbortSignal | undefined
  readonly storage: LabContainerStore | undefined
  readonly runId: string
}): Promise<string> {
  const resolved = await chooseLabServiceUser(input)
  runEventSink(input.storage)?.event(
    input.runId,
    'lab.service_user_resolved',
    `Lab service ${input.service.name} runs as ${resolved.user} (${resolved.source})`,
    { service: input.service.name, ...resolved },
  )
  return resolved.user
}
