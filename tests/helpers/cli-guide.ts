/** The pages of the install guide as the CLI ships them: read from `docs/`, where they are written. */
import { copyFileSync, mkdirSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

export const GUIDE_SOURCE = join(import.meta.dirname, '..', '..', 'docs', 'llms-install')

/** Every page, `guide.md` included. `INVENTORY.md` is for the people who write the guide. */
export const guideFiles = (): string[] =>
  readdirSync(GUIDE_SOURCE).filter(name => name.endsWith('.md') && name !== 'INVENTORY.md')

/** Put the pages into a copy of `packages/cli`, as the release does before `npm pack`. */
export function addGuide(cliDir: string): void {
  mkdirSync(join(cliDir, 'guide'), { recursive: true })
  for (const name of guideFiles())
    copyFileSync(join(GUIDE_SOURCE, name), join(cliDir, 'guide', name))
}
