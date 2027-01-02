// Load the engine modules exactly as the browser worker does.
import vm from 'node:vm'
import {engineCode} from './build.mjs'
export const engine=vm.runInThisContext('(function(module){'+engineCode()+'\nreturn {CaseTools,LogMasker,SecretRules,PersonalRules,OutputVerifier,Templates,Segments,Sealing,Review,RunStatus,ModelRun,OutputCheck,Lexicon,LogFormats,DeviceNames,TextInput,Roles,Fields,Products,KnownSource,Slots,Lines,KnownNames}})')(undefined)
