import {engine} from '../engine.mjs'
export {engine}
export const run=(docs,options={},terms=[],seed=null)=>engine.CaseTools.process([].concat(docs),terms,{hybrid:false,...options},()=>{},seed)
export const mask=(text,options)=>run(text,options).results[0]
export const restore=r=>engine.LogMasker.restore(r.text,engine.CaseTools.mapping(r))
