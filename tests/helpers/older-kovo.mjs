/** What this Kovo knows of a Kovo that wrote no start record: its first command marks what that one can have begun, once. */
import { rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

const looked = home => join(home, 'labs', 'looked-for-older-kovo')

/** An older Kovo left the home as it is now: the next command is the first one of this Kovo. */
export const leftByOlderKovo = home => rmSync(looked(home), { force: true })

/** The first command of this Kovo has run already, and an older one had begun no lab. */
export const nothingFromOlderKovo = home => writeFileSync(looked(home), '')
