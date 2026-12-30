/**
 * Host side of the guest control protocol, over the VM's loopback `hostfwd` port. Any local process can dial that port, so
 * both directions are authenticated with a per-snapshot key. One connection carries one operation, in frames that start
 * with their length (`vm-guest-frame.ts`):
 *
 *   guest -> host  {"v":2,"challenge":"<hex>"}
 *   host  -> guest <32-byte mac><json>   { op, nonce, ... }, mac over (request, challenge, json)
 *   guest -> host  <32-byte mac><json>   mac over (reply, challenge, nonce, json)
 *
 * Sibling clones share the frozen key and random state, so a guest's challenge may repeat; the host's nonce is fresh per
 * operation and its reply MAC binds it, so a reply recorded from a sibling or an earlier call never verifies.
 * After an accepted `docker_forward` the same connection is the raw stream of the guest's `docker.sock`.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { chmodSync } from 'node:fs'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { z } from 'zod'
import { assertNever } from '../../../../shared/run-status.ts'
import {
  VM_GUEST_FRAME_MAX_BYTES,
  VM_GUEST_IO_TIMEOUT_MS,
} from '../../../core/budgets/run-safety-budgets-lab.ts'
import type { TeardownHost } from '../../../core/fx/run-scope.ts'
import type {
  RawWitnessCapture,
  VmGuestWitnessOp,
} from '../../../core/ports/guest-witness-ports.ts'
import { listenDisposableStream } from '../../disposable-handles.ts'
import { ENGINE_ENDPOINT } from '../lab-cgroup-resolver.ts'
import type { VmGuestDockerRunner } from '../lab-cgroup-resolver.ts'
import type { DockerRunner } from '../lab-proxy-spec.ts'
import { VmGuestFrameReader, encodeVmGuestFrame } from './vm-guest-frame.ts'
import type { VmMachineShape } from './vm-machine-spec.ts'

export interface VmGuestAgentTarget {
  /** The `127.0.0.1` port QEMU forwards to the guest agent. */
  readonly hostPort: number
  readonly key: Buffer
}

/** Where the guest's app port leads: `ip:port` inside the network namespace of the guest process `pid`. */
export interface VmGuestAppRoute {
  readonly pid: number
  readonly ip: string
  readonly port: number
}

/** Where a port of the guest process `pid`'s network namespace leads: a host relay the guest itself reaches. */
export interface VmGuestPeerRoute {
  readonly pid: number
  readonly port: number
  readonly relayIp: string
  readonly relayPort: number
}

type VmGuestOperation =
  | { readonly op: 'clock_step'; readonly realtimeNs: string }
  | { readonly op: 'clock_read' }
  | { readonly op: 'vmgenid_read' }
  | { readonly op: 'generation_reset'; readonly generationId: string }
  | ({ readonly op: 'app_route' } & VmGuestAppRoute)
  | ({ readonly op: 'peer_route' } & VmGuestPeerRoute)
  | { readonly op: 'docker_forward' }
  | (VmGuestWitnessOp & { readonly generationId: string })

const helloSchema = z.strictObject({ v: z.literal(2), challenge: z.hex().min(32) })
const MAC_BYTES = 32
const nanoseconds = z.coerce.bigint().positive()
const clockReply = z.strictObject({ ok: z.literal(true), realtimeNs: nanoseconds })
const generationReply = z.strictObject({ ok: z.literal(true), generationId: z.guid() })
const acceptedReply = z.strictObject({ ok: z.literal(true) })
const fenceReply = z.strictObject({
  ok: z.literal(true),
  nextSeq: z.number().int().nonnegative(),
  capture: z.discriminatedUnion('kind', [
    z.strictObject({
      kind: z.literal('complete'),
      dropEntries: z.array(z.strictObject({ name: z.string(), bytesUtf8: z.string() })),
      loopbackRequests: z.array(z.strictObject({ target: z.string(), bodyUtf8: z.string() })),
    }),
    z.strictObject({
      kind: z.literal('truncated'),
      reason: z.enum(['entry_ceiling', 'oversized', 'non_regular', 'non_utf8', 'fence_failed']),
    }),
  ]),
})

/** The MAC both sides compute: JSON framing keeps the parts unambiguous. */
export function vmGuestMac(
  key: Buffer,
  direction: 'request' | 'reply',
  parts: readonly string[],
): string {
  return createHmac('sha256', key)
    .update(JSON.stringify(['kovo-vm-guest/1', direction, ...parts]))
    .digest('hex')
}

interface GuestExchange<T> {
  readonly socket: Socket
  readonly reply: T
  /** Bytes the guest already sent after its reply. */
  readonly rest: Buffer
}

/** Run one operation; the caller owns the returned socket. Any failure destroys it and rejects. */
async function exchange<T>(
  target: VmGuestAgentTarget,
  operation: VmGuestOperation,
  schema: z.ZodType<T>,
  signal: AbortSignal,
): Promise<GuestExchange<T>> {
  signal.throwIfAborted()
  const socket = connect({ host: '127.0.0.1', port: target.hostPort, allowHalfOpen: true })
  const onAbort = (): void => {
    const { reason } = signal as { reason: unknown }
    socket.destroy(reason instanceof Error ? reason : new Error(String(reason)))
  }
  signal.addEventListener('abort', onAbort, { once: true })
  // Kept for the socket's whole life: between two reads nothing else listens for its error.
  socket.on('error', () => socket.destroy())
  try {
    const reader = new VmGuestFrameReader(socket, {
      maxFrameBytes: VM_GUEST_FRAME_MAX_BYTES,
      idleTimeoutMs: VM_GUEST_IO_TIMEOUT_MS,
    })
    const { challenge } = helloSchema.parse(JSON.parse((await reader.next()).toString('utf8')))
    const nonce = randomBytes(32).toString('hex')
    const body = JSON.stringify({ ...operation, nonce })
    const mac = vmGuestMac(target.key, 'request', [challenge, body])
    socket.write(encodeVmGuestFrame(Buffer.from(mac, 'hex'), Buffer.from(body)))
    const sealed = await reader.next()
    const [seal, answer] = [sealed.subarray(0, MAC_BYTES), sealed.toString('utf8', MAC_BYTES)]
    const want = Buffer.from(vmGuestMac(target.key, 'reply', [challenge, nonce, answer]), 'hex')
    if (seal.length !== want.length || !timingSafeEqual(seal, want))
      throw new Error(`vm guest agent: ${operation.op} reply is not authentic`)
    const reply = schema.parse(JSON.parse(answer))
    return { socket, reply, rest: reader.release() }
  } catch (err) {
    socket.destroy()
    throw err
  } finally {
    signal.removeEventListener('abort', onAbort)
  }
}

async function ask<T>(
  target: VmGuestAgentTarget,
  operation: VmGuestOperation,
  schema: z.ZodType<T>,
  signal: AbortSignal,
): Promise<T> {
  const { socket, reply } = await exchange(target, operation, schema, signal)
  socket.destroy()
  return reply
}

/** A guest `CLOCK_REALTIME` reading between the two host readings that bracket it. */
export interface VmGuestClockReading {
  readonly guestRealtimeNs: bigint
  readonly hostBeforeNs: bigint
  readonly hostAfterNs: bigint
}

const hostRealtimeNs = (): bigint => BigInt(Date.now()) * 1_000_000n

async function clock(
  target: VmGuestAgentTarget,
  operation: (hostBeforeNs: bigint) => VmGuestOperation,
  signal: AbortSignal,
): Promise<VmGuestClockReading> {
  const hostBeforeNs = hostRealtimeNs()
  const reply = await ask(target, operation(hostBeforeNs), clockReply, signal)
  return {
    guestRealtimeNs: reply.realtimeNs,
    hostBeforeNs,
    hostAfterNs: hostRealtimeNs(),
  }
}

/** Step the guest's `CLOCK_REALTIME` to the host's (a restored guest wakes at its capture time) and read it back. */
export function stepVmGuestClock(
  target: VmGuestAgentTarget,
  signal: AbortSignal,
): Promise<VmGuestClockReading> {
  return clock(target, now => ({ op: 'clock_step', realtimeNs: now.toString() }), signal)
}

export function readVmGuestClock(
  target: VmGuestAgentTarget,
  signal: AbortSignal,
): Promise<VmGuestClockReading> {
  return clock(target, () => ({ op: 'clock_read' }), signal)
}

/** The generation id the guest kernel sees (lowercase): equal to the VM's own once it has reseeded. */
export async function readVmGuestGenerationId(
  target: VmGuestAgentTarget,
  signal: AbortSignal,
): Promise<string> {
  const reply = await ask(target, { op: 'vmgenid_read' }, generationReply, signal)
  return reply.generationId.toLowerCase()
}

/**
 * Give the guest the generation id QEMU has no device for on its board, and reseed its kernel RNG with it. An x86_64 guest
 * has read it from its `vmgenid` device: nothing is sent. Rejects when the guest refuses the id or does not report it back,
 * since siblings would then share one random state.
 */
export async function sendVmGuestGeneration(
  target: VmGuestAgentTarget,
  { arch = 'x86_64' }: VmMachineShape,
  generationId: string,
  signal: AbortSignal,
): Promise<void> {
  switch (arch) {
    case 'x86_64':
      return
    case 'aarch64': {
      await ask(target, { op: 'generation_reset', generationId }, acceptedReply, signal)
      const reported = await readVmGuestGenerationId(target, signal)
      if (reported !== generationId)
        throw new Error(`the guest reports generation ${reported}, not ${generationId}`)
      return
    }
    default:
      return assertNever(arch, 'VM arch')
  }
}

/** Point the guest's app port at one container; clones of the guest wake with the same route. */
export async function routeVmGuestApp(
  target: VmGuestAgentTarget,
  { pid, ip, port }: VmGuestAppRoute,
  signal: AbortSignal,
): Promise<void> {
  await ask(target, { op: 'app_route', pid, ip, port }, acceptedReply, signal)
}

/** Lead one port of a container to a host relay; clones of the guest wake with the same route, each to its own relay. */
export async function routeVmGuestPeer(
  target: VmGuestAgentTarget,
  { pid, port, relayIp, relayPort }: VmGuestPeerRoute,
  signal: AbortSignal,
): Promise<void> {
  const operation = { op: 'peer_route', pid, port, relayIp, relayPort } as const
  await ask(target, operation, acceptedReply, signal)
}

/** A clone's agent, and the generation id its guest reported after the restore: it refuses a witness operation of another. */
export interface VmGuestWitnessTarget {
  readonly agent: VmGuestAgentTarget
  readonly generationId: string
}

/** Arm a witness directory, or plant a sentinel; rejects when the guest did not do all of it. */
export async function prepareVmGuestWitness(
  { agent, generationId }: VmGuestWitnessTarget,
  operation: Extract<VmGuestWitnessOp, { readonly op: 'witness_arm' | 'sentinel_plant' }>,
  signal: AbortSignal,
): Promise<void> {
  await ask(agent, { ...operation, generationId }, acceptedReply, signal)
}

/** What one armed directory holds after `sinceSeq`. */
export async function fenceVmGuestWitness(
  { agent, generationId }: VmGuestWitnessTarget,
  operation: Extract<VmGuestWitnessOp, { readonly op: 'witness_fence' }>,
  signal: AbortSignal,
): Promise<{ readonly nextSeq: number; readonly capture: RawWitnessCapture }> {
  const { nextSeq, capture } = await ask(agent, { ...operation, generationId }, fenceReply, signal)
  return { nextSeq, capture }
}

/**
 * Serve the guest's `docker.sock` at `socketPath` (mode 0600) until `host` tears down. Each client gets its own
 * authenticated guest connection; a refused one is dropped and told to `onRefused`. Each direction ends on its own: the
 * CLI half-closes an `exec` stream as soon as it has no stdin left, long before the command's output arrives.
 */
export async function forwardVmGuestDockerSocket(
  host: TeardownHost,
  input: {
    readonly target: VmGuestAgentTarget
    readonly socketPath: string
    readonly signal: AbortSignal
    readonly onRefused: (err: unknown) => void
  },
): Promise<void> {
  const splice = async (client: Socket): Promise<void> => {
    const gone = new AbortController()
    client.once('close', () => gone.abort(new Error('docker client closed')))
    const signal = AbortSignal.any([input.signal, gone.signal])
    const opened = await exchange(input.target, { op: 'docker_forward' }, acceptedReply, signal)
    const guest = opened.socket
    if (client.destroyed) return void guest.destroy()
    client.once('close', () => guest.destroy())
    guest.once('close', () => client.destroy())
    if (opened.rest.length > 0) client.write(opened.rest)
    client.pipe(guest)
    guest.pipe(client)
  }
  const onConnection = (client: Socket): void => {
    client.on('error', () => client.destroy())
    client.pause()
    splice(client).catch((err: unknown) => {
      client.destroy()
      input.onRefused(err)
    })
  }
  const { socketPath } = input
  await listenDisposableStream(host, onConnection, { socketPath, allowHalfOpen: true })
  chmodSync(socketPath, 0o600)
}

/** Mark `run` (an engine CLI over a forwarded guest `docker.sock`) as the guest's: no host `/proc` lookup accepts it. */
export function vmGuestDockerRunner(run: DockerRunner, forkId: string): VmGuestDockerRunner {
  const guest: DockerRunner = (args, signal, role) => run(args, signal, role)
  return Object.assign(guest, { [ENGINE_ENDPOINT]: { kind: 'vm_guest', forkId } as const })
}
