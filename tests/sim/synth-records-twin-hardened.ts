/** `synth-llm.ts --target` entry: the hardened records twin (clean-twin `0` FP control). */
import { type RecordsTwin, startRecordsTwin } from './synth-records-twin.ts'

export const startSynthTarget = (): Promise<RecordsTwin> => startRecordsTwin('hardened')
