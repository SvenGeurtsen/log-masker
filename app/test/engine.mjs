// Load the engine modules exactly as the browser worker does.
import vm from 'node:vm'
import {engineCode} from '../build.mjs'
export const engine=vm.runInThisContext('(function(module){'+engineCode()+'\nreturn {CaseTools,LogMasker,SecretRules,PersonalRules,OutputVerifier}})')(undefined)
export const run=(docs,options={},terms=[],seed=null)=>engine.CaseTools.process([].concat(docs),terms,{hybrid:false,...options},()=>{},seed)
export const mask=(text,options)=>run(text,options).results[0]
export const restore=r=>engine.LogMasker.restore(r.text,engine.CaseTools.mapping(r))
