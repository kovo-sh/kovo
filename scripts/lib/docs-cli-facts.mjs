// What the Setup pages of the docs site say about the CLI, read from the CLI itself (`scripts/build-docs.mts`).
import { vendorCatalog } from '../../packages/cli/src/lab-vendor-catalog.mjs'
import { BUDGET_PRESETS } from '../../packages/cli/src/live-target.mjs'
import {
  MIN_WINDOWS_BUILD,
  RECOMMENDED_RAM_BYTES,
  REQUIRED_DISK_BYTES,
} from '../../packages/cli/src/preflight.mjs'
import {
  BAKING_COMPOSE,
  MIN_BUILDX,
  MIN_BUILDX_TO_BAKE,
  MIN_COMPOSE,
} from '../../packages/cli/src/runtime/docker-tools.mjs'
import { MIN_VZ_MACOS_MAJOR } from '../../packages/cli/src/runtime/macos.mjs'
import { MIN_NODE_VERSION } from '../../packages/cli/src/version.mjs'

const gigabytes = bytes => String(bytes / 1024 ** 3)

/** Plain text by placeholder. @returns {Promise<Record<string, string>>} */
export async function cliFacts() {
  // Clerk is told apart on the page: its lab runs on Clerk's own test mode.
  const standIns = [...(await vendorCatalog()).values()].filter(vendor => !vendor.accountless)
  return {
    '{{NEEDS_WINDOWS_BUILD}}': String(MIN_WINDOWS_BUILD),
    '{{NEEDS_MACOS}}': String(MIN_VZ_MACOS_MAJOR),
    '{{NEEDS_MEMORY_GB}}': gigabytes(RECOMMENDED_RAM_BYTES),
    '{{NEEDS_DISK_GB}}': gigabytes(REQUIRED_DISK_BYTES),
    '{{NEEDS_NODE}}': MIN_NODE_VERSION,
    '{{NEEDS_COMPOSE}}': MIN_COMPOSE,
    '{{NEEDS_BUILDX}}': MIN_BUILDX,
    '{{BAKING_COMPOSE}}': BAKING_COMPOSE,
    '{{NEEDS_BUILDX_TO_BAKE}}': MIN_BUILDX_TO_BAKE,
    '{{BUDGET_QUICK}}': `$${BUDGET_PRESETS.quick}`,
    '{{BUDGET_STANDARD}}': `$${BUDGET_PRESETS.standard}`,
    '{{BUDGET_DEEP}}': `$${BUDGET_PRESETS.deep}`,
    '{{LAB_STAND_INS}}': standIns
      .map(vendor => vendor.label)
      .sort()
      .join(', '),
  }
}
