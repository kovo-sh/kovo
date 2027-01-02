/**
 * Without a gate, with a copy that answers in other words or one that is refused, the run is the one it is today.
 * The cases: `helpers/installed-lab-copies-cases.ts`.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine mysql:8.4.2
 */
import { installedLab, withoutCopies } from './helpers/installed-lab-copies-cases.ts'

installedLab('no copies', withoutCopies)
