// Load the engine modules exactly as the browser worker does.
import vm from 'node:vm'
import {engineCode} from './build.mjs'
export const engine=vm.runInThisContext('(function(module){'+engineCode()+'\nreturn {CaseTools,LogMasker,SecretRules,PersonalRules,OutputVerifier,Templates,Sealing}})')(undefined)
