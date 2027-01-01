// Whether the server of this very version has not been healthy here yet. Until then an update is not over: the labs are still the earlier
// version's, and what this one does to them it writes down, to take it back when its server does not start (`lab-folders.mjs`, `hold`).
//
// `worked` in `kovo-cli.json` is the pin of the last server that was healthy. An older Kovo does not know it and leaves it as it is, but
// writes down which server it started. So once the update is over, both name this version.
import { readState } from './util.mjs'
import { installSource, serverPin } from './version.mjs'

/** @param {string} home */
export function isUpdateOpen(home) {
  const { tag, worked, server } = readState(home)
  // No Kovo has started a server here.
  if (tag === undefined) return false
  const own = JSON.stringify(serverPin(installSource()))
  return JSON.stringify(worked) !== own || (Boolean(server) && JSON.stringify(server.pinned) !== own)
}
