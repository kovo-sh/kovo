// @kernel
/**
 * False-positive guard (rung 1, $0): a public board read on an account's session that had ended, in an app without a check page
 * that refuses such a session with `403`; and its leaking twins. Real host path against a 127.0.0.1 `app-a`. Defensive QA only.
 */
import { describeRefusal } from './helpers/public-board-refusals.ts'

describeRefusal(403, ['none'])
