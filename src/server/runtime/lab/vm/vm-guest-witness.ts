/**
 * The `kvm_guest` backend of {@link ForkWitnessPort} (`layer: runtime`): what code in one clone left in the guest's witness
 * directory or sent to its loopback listener, as raw bytes. The guest's half is `vm-guest-witness-agent.ts`.
 *
 * A fence that fails is `truncated`, never empty, and truncation is permanent on both ends: a later fence that would read
 * cannot say what the failed one missed.
 */
import { VM_GUEST_WITNESS_BYTES } from '../../../core/budgets/run-safety-budgets-lab.ts'
import { appendWitnessCapture } from '../../../core/ports/guest-witness-ports.ts'
import type { ForkWitnessPort, RawWitnessCapture } from '../../../core/ports/guest-witness-ports.ts'
import { fenceVmGuestWitness, prepareVmGuestWitness } from './vm-guest-agent.ts'
import type { VmGuestWitnessTarget } from './vm-guest-agent.ts'
import { VM_GUEST_WITNESS } from './vm-guest-witness-agent.ts'

/** One read-only file for the clone's containers: `secretHex` at `<witnessDir>/<name>/<secretName>`. */
export interface VmGuestSentinel {
  readonly name: string
  readonly secretName: string
  readonly secretHex: string
}

export interface VmGuestWitness {
  readonly witness: Extract<ForkWitnessPort, { readonly backend: 'kvm_guest' }>
  readonly plant: (sentinel: VmGuestSentinel, signal: AbortSignal) => Promise<void>
}

const NOTHING_YET: RawWitnessCapture = { kind: 'complete', dropEntries: [], loopbackRequests: [] }

/** The witness of one restored clone, until `lifetime` ends. It sends nothing before the first `arm` or `plant`. */
export function openVmGuestWitness(
  input: VmGuestWitnessTarget & {
    /** A process of each container whose loopback gets the listener. */
    readonly netnsPids: readonly number[]
    readonly lifetime: AbortSignal
  },
): VmGuestWitness {
  const { netnsPids, lifetime } = input
  const within = (signal: AbortSignal): AbortSignal => AbortSignal.any([signal, lifetime])
  const truncated = new Map<string, RawWitnessCapture>()
  const fence: VmGuestWitness['witness']['fence'] = async (subDir, sinceSeq, signal) => {
    const maxFileBytes = VM_GUEST_WITNESS_BYTES
    const operation = { op: 'witness_fence', subDir, sinceSeq, maxFileBytes } as const
    const read = await fenceVmGuestWitness(input, operation, within(signal)).catch(() => {
      signal.throwIfAborted()
      const capture = { kind: 'truncated', reason: 'fence_failed' } as const
      return { nextSeq: sinceSeq, capture }
    })
    const capture = appendWitnessCapture(truncated.get(subDir) ?? NOTHING_YET, read.capture)
    if (capture.kind === 'complete') return { nextSeq: read.nextSeq, capture }
    truncated.set(subDir, capture)
    return { nextSeq: sinceSeq, capture }
  }
  return {
    witness: {
      ...{ kind: 'bound', backend: 'kvm_guest', fence },
      witnessDir: VM_GUEST_WITNESS.dir,
      witnessUrl: `http://127.0.0.1:${VM_GUEST_WITNESS.port}`,
      arm: (subDir, signal) =>
        prepareVmGuestWitness(input, { op: 'witness_arm', subDir, netnsPids }, within(signal)),
    },
    plant: (sentinel, signal) =>
      prepareVmGuestWitness(input, { op: 'sentinel_plant', ...sentinel }, within(signal)),
  }
}
