/** The links that sign a browser in once: what each is for, how long it works, and which are open now. */
import { randomBytes } from 'node:crypto'
import { readFileSync, rmSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { z } from 'zod'
import { writeFileDurable } from '../../src/server/core/fs/durable-file.ts'
import { constantTimeEquals } from './serve-local-session.ts'

const purposeSchema = z.union([
  z.strictObject({ for: z.literal('run'), runId: z.string() }),
  z.strictObject({ for: z.literal('device').default('device') }),
])
/** `run`: the link at the end of a scan, which opens that run. `device`: every other one. */
export type SignInLinkPurpose = z.infer<typeof purposeSchema>

/** What the body of a request asks a link for; it throws for anything else. */
export const signInLinkPurpose = (body: unknown): SignInLinkPurpose => purposeSchema.parse(body)

/** How long an unused link works. A scan can take close to an hour, and people come back to its result later. */
export const signInLinkLifetimeMs = {
  device: 5 * 60 * 1000,
  run: 24 * 60 * 60 * 1000,
} as const satisfies Record<SignInLinkPurpose['for'], number>

/** What the sign-in page says about a link to a run. */
export const runLinkTerms = `works once, for ${signInLinkLifetimeMs.run / (60 * 60 * 1000)} hours`

const runLinksFilename = 'run-links'

const tokenRegex = /^[a-f0-9]{64}$/
const openLinkSchema = z.strictObject({
  token: z.string().regex(tokenRegex),
  mintedAtMs: z.number(),
})
type OpenLink = z.infer<typeof openLinkSchema>
const runLinksSchema = z.array(z.tuple([z.string(), openLinkSchema]))

const isOver = (link: OpenLink, purpose: SignInLinkPurpose['for'], nowMs: number): boolean =>
  nowMs - link.mintedAtMs >= signInLinkLifetimeMs[purpose]

/**
 * The links that are neither used nor over. Those for a run are also in `<data>/run-links` (owner-only), so they outlive a restart: the
 * file changes first, so that a used link cannot come back with one.
 */
export class SignInLinks {
  readonly #directory: string
  readonly #maxOpenDeviceLinks: number
  #device: readonly OpenLink[] = []
  /** By run: each has one open link at most. */
  #run: ReadonlyMap<string, OpenLink>

  /** One device link more than `maxOpenDeviceLinks` ends the oldest of them. */
  constructor(directory: string, maxOpenDeviceLinks: number) {
    this.#directory = directory
    this.#maxOpenDeviceLinks = maxOpenDeviceLinks
    this.#run = readRunLinks(directory)
  }

  /** A link for this purpose. A run whose link is still open gets that one again. */
  open(purpose: SignInLinkPurpose, nowMs: number): { token: string; expiresAtMs: number } {
    this.#dropOver(nowMs)
    const known = purpose.for === 'run' ? this.#run.get(purpose.runId) : undefined
    const link = known ?? { token: randomBytes(32).toString('hex'), mintedAtMs: nowMs }
    if (purpose.for === 'device')
      this.#device = [...this.#device, link].slice(-this.#maxOpenDeviceLinks)
    else if (known === undefined) this.#saveRun([...this.#run, [purpose.runId, link]])
    return { token: link.token, expiresAtMs: link.mintedAtMs + signInLinkLifetimeMs[purpose.for] }
  }

  /** Whether `candidate` is the token of an open link, which it uses up. */
  use(candidate: string, nowMs: number): boolean {
    if (!tokenRegex.test(candidate)) return false
    this.#dropOver(nowMs)
    const isOther = (link: OpenLink) => !constantTimeEquals(candidate, link.token)
    const device = this.#device.filter(isOther)
    const run = [...this.#run].filter(([, link]) => isOther(link))
    const found = device.length < this.#device.length || run.length < this.#run.size
    this.#device = device
    this.#saveRun(run)
    return found
  }

  count(nowMs: number): number {
    this.#dropOver(nowMs)
    return this.#device.length + this.#run.size
  }

  endAll(): void {
    this.#device = []
    this.#saveRun([])
  }

  #dropOver(nowMs: number): void {
    this.#device = this.#device.filter(link => !isOver(link, 'device', nowMs))
    this.#saveRun([...this.#run].filter(([, link]) => !isOver(link, 'run', nowMs)))
  }

  /** Every change adds or removes links, so an equal number is no change. */
  #saveRun(links: readonly (readonly [string, OpenLink])[]): void {
    if (links.length === this.#run.size) return
    if (links.length === 0) rmSync(join(this.#directory, runLinksFilename), { force: true })
    else writeFileDurable(join(this.#directory, runLinksFilename), JSON.stringify(links))
    this.#run = new Map(links)
  }
}

/** The run links of the last start. A file that is damaged, or that others can read, is removed: its links end, and a new one is easy. */
function readRunLinks(directory: string): ReadonlyMap<string, OpenLink> {
  const file = join(directory, runLinksFilename)
  try {
    if ((statSync(file).mode & 0o077) !== 0) throw new Error('Others can read it.')
    return new Map(runLinksSchema.parse(JSON.parse(readFileSync(file, 'utf8'))))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return new Map()
    // Not the reason: it can quote the file, which holds tokens.
    console.warn(
      `[kovo] ${file} is damaged or not owner-only. The open links to runs ended; \`kovo login --run <run-id>\` makes a new one.`,
    )
    rmSync(file, { force: true })
    return new Map()
  }
}
