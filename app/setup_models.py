"""One-time, networked setup. All downloaded model assets have pinned hashes."""
import hashlib
from pathlib import Path
import urllib.request
import shutil
import sys
import subprocess
import os
import time

os.chdir(Path(__file__).resolve().parent)
def pip(*args):
    subprocess.run([sys.executable,'-m','pip','install','--disable-pip-version-check',*args],check=True)

def sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()

def download(name,digest):
    p=Path(name)
    if p.is_file() and sha(p)==digest:
        return p
    if name.endswith('.whl'):
        url='https://github.com/explosion/spacy-models/releases/download/en_core_web_lg-3.8.0/'+p.name
    elif name.startswith('models/encoder/'):
        url='https://huggingface.co/microsoft/deberta-v3-base/resolve/8ccc9b6f36199bec6961081d44eb72fb3f7353f3/config.json'
    else:
        url='https://huggingface.co/gliner-community/gliner_medium-v2.5/resolve/88c3b98b57ad5e7d66fb209ed61c53f4b1fd05da/'+p.name
    p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_suffix(p.suffix+'.part')
    print('Downloading',p,flush=True)
    for attempt in range(1,6):
        try:
            with urllib.request.urlopen(url,timeout=180) as r,tmp.open('wb') as out:
                shutil.copyfileobj(r,out,1024*1024)
                size=r.headers.get('Content-Length')
            if size and tmp.stat().st_size!=int(size): raise OSError('Download was cut short')
            break
        except OSError as exc:
            # Includes dropped connections and timeouts. Permanent errors fail at once.
            if attempt==5 or getattr(exc,'code',500) in (401,403,404,410): raise
            print('Connection problem, retrying in',5*attempt,'seconds:',exc,flush=True)
            time.sleep(5*attempt)
    if sha(tmp)!=digest:
        tmp.unlink()
        raise RuntimeError('Model checksum mismatch for '+name)
    tmp.replace(p)
    return p

if __name__=='__main__':
    if sys.version_info[:2] not in [(3,11),(3,12)]:
        raise SystemExit('Install 64-bit Python 3.11 or 3.12 first.')
    # Every package, including indirect ones, must match a recorded hash.
    pip('--require-hashes','--only-binary',':all:','-r','requirements.lock',
        *(['--extra-index-url','https://download.pytorch.org/whl/cpu'] if sys.platform!='darwin' else []))
    hashes={line.split()[1]:line.split()[0] for line in Path('checksums.txt').read_text().splitlines()}
    wheel=next(n for n in hashes if n.endswith('.whl'))
    model=download(wheel,hashes.pop(wheel))
    pip('--no-deps',str(model))
    model.unlink()
    for name,digest in hashes.items():
        download(name,digest)
    cfg=Path('models/gliner/gliner_config.json')
    cfg.write_bytes(cfg.read_bytes().replace(b'microsoft/deberta-v3-base',b'models/encoder'))
    import server
    server.load()
    if len(server.engines)!=2: raise SystemExit('Setup incomplete. Read the messages above.')
    Path('.venv/ready').touch()
    print('Offline setup complete.')
