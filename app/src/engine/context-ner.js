const ContextNER = (() => {
  const model = typeof module !== 'undefined' ? require('../model/weights.js') :
    (typeof LocalWeights === 'undefined' ? null : LocalWeights);
  const shape = word => word.replace(/[0-9]/g,'0').replace(/[A-Z]/g,'A')
    .replace(/[a-z]/g,'a').replace(/(.)\1+/gu,'$1');
  const tokenize = text => [...text.matchAll(/[\p{L}\p{N}_]+(?:[.@-][\p{L}\p{N}_]+)*|[^\s]/gu)];

  function probabilities(tokens,i) {
    const word = tokens[i];
    const lower = word.toLowerCase();
    const features = ['form='+shape(word),'word='+lower,'prefix='+lower.slice(0,2),'suffix='+lower.slice(-3)];
    for (const j of [-2,-1,1,2]) {
      const other = tokens[i+j] ?? '#';
      features.push(j+'w='+other.toLowerCase(),j+'s='+shape(other));
    }
    features.push('previous='+(i ? tokens[i-1].toLowerCase() : '#')+'/'+shape(word));
    const logits = model.bias.slice();
    for (const feature of features) {
      const weights = model.weights[feature];
      if (weights) for (let k=0;k<logits.length;k++) logits[k]+=weights[k];
    }
    const peak = Math.max(...logits);
    const exps = logits.map(v=>Math.exp(v-peak));
    const sum = exps.reduce((a,b)=>a+b,0);
    return exps.map(x=>x/sum);
  }

  // Decode each event separately. Never join entities across line boundaries.
  function detect(text) {
    if (model?.version !== 1) throw Error('Local model missing or incompatible');
    const spans = [];
    let total = 0;
    for (const line of text.matchAll(/[^\r\n]+/g)) {
      if (line[0].length > 65536) throw RangeError('Hybrid mode supports up to 65,536 characters per line.');
      const pieces = tokenize(line[0]);
      const tokens = pieces.map(piece=>piece[0]);
      total += tokens.length;
      if (total > 160000) throw RangeError('Split this input or use rules only. Hybrid limit is 160,000 tokens.');
      let open = null;
      for (let i=0;i<tokens.length;i++) {
        const word = tokens[i];
        if (!/[\p{L}]/u.test(word) || word.length>255) { open=null; continue; }
        const start = pieces[i].index + line.index;
        const end = start+word.length;
        const scores = probabilities(tokens,i);
        const score = Math.max(...scores);
        const [tag,type] = model.labels[scores.indexOf(score)].split('-');
        if (tag==='I' && open?.type===type) {
          open.end=end;
          open.score=Math.min(open.score,score);
        } else if (tag==='B' && !/^\s*"?\s*[:=]/.test(line[0].slice(pieces[i].index+word.length))) {
          open={start,end,type,score,detector:'ner'};
          spans.push(open);
        } else open=null;
      }
    }
    return spans;
  }
  return {tokenize,probabilities,detect};
})();
if (typeof module !== 'undefined') module.exports = ContextNER;

