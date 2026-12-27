/**
 * SANDBOX-RULE for offline image staging into a snapshot-fork guest: the host engine writes one archive (`image save`) and
 * the guest's engine reads it (`image load`), so the guest never needs a registry. `sandbox-rule.ts` still refuses both
 * verbs on every ordinary launch path. The side is part of the grammar: an archive is never loaded into the host engine.
 */
import { assertSafeLabImageReference } from './lab-proxy-spec.ts'
import { vmHostPathProblem } from './sandbox-rule-vm.ts'

/** Which engine runs the argv. */
export type ImageStageSide = 'host_engine' | 'guest_engine'

/** Throws unless `argv` is `image save --output <path> <image>...` (host) or `image load --input <path>` (guest). */
export function assertImageStageArgv(argv: readonly string[], side: ImageStageSide): void {
  const [group, verb, flag, archive = '', ...images] = argv
  const [wantVerb, wantFlag] =
    side === 'host_engine' ? (['save', '--output'] as const) : (['load', '--input'] as const)
  const fail = (detail: string): never => {
    throw new Error(`SANDBOX-RULE violation image stage (${side}): ${detail}`)
  }
  if (group !== 'image' || verb !== wantVerb || flag !== wantFlag)
    fail(`expected image ${wantVerb} ${wantFlag} <archive>, got "${argv.slice(0, 3).join(' ')}"`)
  const problem = vmHostPathProblem(archive)
  if (problem !== null) fail(`archive ${problem}`)
  if (side === 'guest_engine') {
    if (images.length > 0) fail(`unexpected argument "${images[0]}"`)
    return
  }
  if (images.length === 0) fail('image save names no image')
  for (const image of images) assertSafeLabImageReference(image, 'staged')
}
