/** What a snapshot host lacks of its guest image, for `snapshot-host.mts` and `preflight-node-capabilities.ts`. */
import type { VmArch } from '../../src/server/runtime/lab/sandbox-rule-vm.ts'
import {
  readVmGuestImage,
  vmGuestImageProblem,
} from '../../src/server/runtime/lab/vm/vm-guest-image.ts'

export interface SnapshotGap {
  readonly reason: string
  readonly detail: string
}

/** What is missing of `arch`'s guest image. A kernel beside the disk is booted as it is, so those files are hashed here. */
export async function guestImageGaps(kovoHome: string, arch: VmArch): Promise<SnapshotGap[]> {
  const image = await readVmGuestImage(kovoHome, arch)
  if (image.kind === 'not_provisioned')
    return [{ reason: 'guest_image_not_provisioned', detail: image.detail }]
  if (image.boot.kind === 'boot_sector') return []
  const problem = await vmGuestImageProblem(image, new AbortController().signal)
  return problem === null ? [] : [{ reason: 'guest_image_sha256_mismatch', detail: problem }]
}
