/**
 * Arm-identity W1 R3 Part B: the explicit pre-W1 arm identity of a kernel-direct fixture. A hand-built arm carries no
 * broker egress identity, so it names the version-gated `legacy_pre_w1` marker (the KIS decoder's reading of an
 * unstamped capsule) explicitly; the kernel never reads a missing, `undefined` or `null` identity as legacy.
 */
import type { HostArmIdentity } from '../../src/server/core/ports/arm-identity-port.ts'

export const PRE_W1_ARM_IDENTITY: Readonly<HostArmIdentity> = Object.freeze({
  kind: 'legacy_pre_w1',
})
