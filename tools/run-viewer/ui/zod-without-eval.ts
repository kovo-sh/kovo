/** Imported first: zod otherwise tries `new Function` while its schemas load, which the viewer's policy blocks and logs. */
import { config } from 'zod'

config({ jitless: true })
