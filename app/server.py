"""Loopback-only inference and UI. No request logs or remote model lookups."""
import os, json, re, threading, webbrowser, sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = Path(__file__).resolve().parent
os.chdir(BASE)
os.environ.update(HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1',
                  HF_HUB_DISABLE_TELEMETRY='1', TOKENIZERS_PARALLELISM='false',
                  OMP_NUM_THREADS='4', MKL_NUM_THREADS='4')
APP = BASE/'Log-Masker.html'
engines = {}
lock = threading.Lock()
labels = {'person':'PERSON', 'organization':'ORG', 'company':'ORG', 'location':'LOCATION'}
types = {'PERSON':'PERSON','ORG':'ORG','GPE':'LOCATION','LOC':'LOCATION'}

def load():
    try:
        import spacy
        nlp = spacy.load('en_core_web_lg', enable=['tok2vec','ner'])
        def english(s):
            # spaCy interns every token. The zone drops log text again after each call.
            with nlp.memory_zone():
                return [(e.start_char,e.end_char,types[e.label_],.70) for e in nlp(s).ents if e.label_ in types]
        if english('John Smith lives in London.'):
            engines['spaCy'] = english
    except Exception as exc:
        print('spaCy unavailable:', str(exc)[:200])
    try:
        import torch
        torch.set_num_threads(min(4, os.cpu_count() or 1))
        from gliner import GLiNER
        model = GLiNER.from_pretrained('models/gliner', local_files_only=True)
        model.eval()
        def contextual(s):
            return [(e['start'],e['end'],labels[e['label']],float(e['score']))
                    for e in model.predict_entities(s,list(labels),threshold=.52)]
        if contextual('John Smith lives in London.'):
            engines['GLiNER'] = contextual
    except Exception as exc:
        print('GLiNER unavailable:', str(exc)[:200])
    print('Ready engines', list(engines),flush=True)

def scan(docs):
    active = dict(engines)
    results,cache,failed = [],{},{}
    for doc in docs:
        findings = []
        # Return offsets in JS UTF-16 code units, even after emoji.
        pos = 0
        for match in re.finditer(r'[^\r\n]+|[\r\n]+',doc):
            row = match[0]
            if row.strip():
                for offset in range(0,len(row),256):
                    part=row[offset:offset+320]
                    if part not in cache:
                        if len(cache)>=512:
                            return dict(engines=list(active),partial=True,hits=results+[findings],failed=failed)
                        spans=[]
                        for name,fn in list(active.items()):
                            try:
                                for a,b,t,score in fn(part):
                                    if 0<=a<b<=len(part) and a<256:
                                        spans.append(dict(type=t,engine=name,score=score,
                                            start=units(part[:a]),end=units(part[:b]),detector='ner'))
                            except Exception as exc:
                                # Report the error type only. Messages can quote log text.
                                failed[name]=type(exc).__name__
                                print('Engine stopped for this scan:',name,failed[name],flush=True)
                                del active[name]
                        cache[part]=spans
                    for item in cache[part]:
                        findings.append(dict(item,start=pos+item['start'],end=pos+item['end']))
                        if len(findings)>100000:
                            raise ValueError()
                    pos+=units(part[:256])
            else:
                pos+=units(row)
        results.append(findings)
    return dict(engines=list(active),hits=results,partial=False,failed=failed)

def units(s):
    return len(s.encode('utf-16-le'))//2

class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def reply(self,data,kind='application/json'):
        self.send_response(200)
        self.send_header('Cache-Control','no-store')
        self.send_header('Content-Type',kind)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('X-Frame-Options','DENY')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Content-Type-Options','nosniff')
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        if self.headers.get('Host')!=host: return self.send_error(403)
        if self.path=='/':
            return self.reply(APP.read_bytes(),'text/html; charset=utf-8')
        if self.path=='/health':
            return self.reply(json.dumps(list(engines)).encode())
        self.send_error(404)
    def do_POST(self):
        if (self.path!='/scan' or self.headers.get('Host')!=host or
            self.headers.get('Origin')!=origin or self.headers.get('X-Log-Masker')!='1'
            or self.headers.get_content_type()!='application/json'):
            return self.send_error(403)
        try:
            n=int(self.headers.get('Content-Length','0'))
            if not 0<n<=52*1024**2: raise ValueError()
            docs=json.loads(self.rfile.read(n))
            if not isinstance(docs,list) or len(docs)>64 or not all(isinstance(s,str) for s in docs) or sum(len(s.encode()) for s in docs)>8388608:
                raise ValueError()
            with lock:
                out=scan(docs)
            self.reply(json.dumps(out,allow_nan=False).encode())
        except (ValueError,TypeError,RecursionError):
            self.send_error(400)
        except ConnectionError: pass

if __name__=='__main__':
    load()
    server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
    host='127.0.0.1:'+str(server.server_port)
    origin='http://'+host
    print('Open',origin,'in your browser. Press Ctrl+C to stop.',flush=True)
    if '--no-browser' not in sys.argv: webbrowser.open(origin)
    try: server.serve_forever()
    except KeyboardInterrupt: server.server_close()
