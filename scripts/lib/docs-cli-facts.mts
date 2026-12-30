// What the Setup pages of the docs site say about the CLI, read from the CLI itself (`scripts/build-docs.mts`).

/** The CLI is JavaScript without declarations, so each value it exports is checked here. */
const cliModule = async (file: string): Promise<Record<string, unknown>> =>
  import(new URL(`../../packages/cli/src/${file}`, import.meta.url).href)

function numberOf(from: Record<string, unknown>, name: string): number {
  const value = from[name]
  if (typeof value !== 'number')
    throw new Error(`docs-cli-facts: the CLI exports no number ${name}`)
  return value
}

function textOf(from: Record<string, unknown>, name: string): string {
  const value = from[name]
  if (typeof value !== 'string') throw new Error(`docs-cli-facts: the CLI exports no text ${name}`)
  return value
}

interface Vendor {
  label: string
  accountless: boolean
}

/** Plain text by placeholder. */
export async function cliFacts(): Promise<Record<string, string>> {
  const [preflight, tools, macos, version, target, catalog] = await Promise.all([
    cliModule('preflight.mjs'),
    cliModule('runtime/docker-tools.mjs'),
    cliModule('runtime/macos.mjs'),
    cliModule('version.mjs'),
    cliModule('live-target.mjs'),
    cliModule('lab-vendor-catalog.mjs'),
  ])
  const gigabytes = (name: string): string => String(numberOf(preflight, name) / 1024 ** 3)
  const budgets = target.BUDGET_PRESETS as Record<string, unknown>
  const vendors = await (catalog.vendorCatalog as () => Promise<Map<string, Vendor>>)()
  // Clerk is told apart on the page: its lab runs on Clerk's own test mode.
  const standIns = [...vendors.values()].filter(vendor => !vendor.accountless)
  return {
    '{{NEEDS_WINDOWS_BUILD}}': String(numberOf(preflight, 'MIN_WINDOWS_BUILD')),
    '{{NEEDS_MACOS}}': String(numberOf(macos, 'MIN_VZ_MACOS_MAJOR')),
    '{{NEEDS_MEMORY_GB}}': gigabytes('RECOMMENDED_RAM_BYTES'),
    '{{NEEDS_DISK_GB}}': gigabytes('REQUIRED_DISK_BYTES'),
    '{{NEEDS_NODE}}': textOf(version, 'MIN_NODE_VERSION'),
    '{{NEEDS_COMPOSE}}': textOf(tools, 'MIN_COMPOSE'),
    '{{NEEDS_BUILDX}}': textOf(tools, 'MIN_BUILDX'),
    '{{BAKING_COMPOSE}}': textOf(tools, 'BAKING_COMPOSE'),
    '{{NEEDS_BUILDX_TO_BAKE}}': textOf(tools, 'MIN_BUILDX_TO_BAKE'),
    '{{BUDGET_QUICK}}': `$${numberOf(budgets, 'quick')}`,
    '{{BUDGET_STANDARD}}': `$${numberOf(budgets, 'standard')}`,
    '{{BUDGET_DEEP}}': `$${numberOf(budgets, 'deep')}`,
    '{{LAB_STAND_INS}}': standIns
      .map(vendor => vendor.label)
      .sort()
      .join(', '),
  }
}
