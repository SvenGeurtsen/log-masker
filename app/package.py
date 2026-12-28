"""Build the release files in release/: Windows and macOS zips, SBOM and checksums.

Repeated builds of the same commit are identical, so anyone can verify a release.
"""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'release'
VERSION = (ROOT / 'VERSION').read_text().strip()
COMMON = ['Log-Masker.html', 'VERSION', 'README.md', 'INSTALL.md', 'CLI.md', 'PRIVACY.md', 'SECURITY.md', 'eval/RESULTS.md', 'server.py', 'setup_models.py', 'requirements.lock',
          'checksums.txt', 'cli.mjs', 'engine.mjs', 'build.mjs']
MODEL = 'gliner-community/gliner_medium-v2.5'


def sbom():
    """CycloneDX list of the installed packages, the model and the embedded parts."""
    parts, current = [], None
    # Collected from the metadata of the installed packages. Update together with the lock file.
    licenses = json.loads((ROOT / 'licenses.json').read_text(encoding='utf8'))
    for line in (ROOT / 'requirements.lock').read_text(encoding='utf8').splitlines():
        found = re.match(r'([A-Za-z0-9_.-]+)==([^\s;\\]+)(?:\s*;\s*([^\\]+?))?\s*\\?$', line)
        if found:
            name, version, marker = found.groups()
            current = {'type': 'library', 'name': name, 'version': version,
                       'purl': f'pkg:pypi/{name}@{version}', 'hashes': []}
            license_name = licenses.get(re.sub(r'[-_.]+', '-', name).lower())
            if not license_name:
                raise SystemExit('No license recorded for ' + name)
            current['licenses'] = [{'license': {'name': license_name}}]
            if marker:
                current['properties'] = [{'name': 'python:marker', 'value': marker.strip()}]
            parts.append(current)
        elif current and '--hash=sha256:' in line:
            digest = line.split('sha256:')[1].split()[0]
            current['hashes'].append({'alg': 'SHA-256', 'content': digest})
    for line in (ROOT / 'checksums.txt').read_text().splitlines():
        digest, name = line.split()
        parts.append({'type': 'machine-learning-model' if name.endswith('.bin') else 'file', 'name': name,
                      'licenses': [{'license': {'id': 'MIT' if 'encoder' in name else 'Apache-2.0'}}],
                      'supplier': {'name': 'microsoft/deberta-v3-base' if 'encoder' in name else MODEL},
                      'hashes': [{'alg': 'SHA-256', 'content': digest}]})
    for name in ('weights', 'cnn'):
        digest = hashlib.sha256((ROOT / 'src/engine' / (name + '.js')).read_bytes()).hexdigest()
        parts.append({'type': 'machine-learning-model', 'name': 'embedded-' + name, 'licenses': [{'license': {'name': 'Not documented'}}],
                      'description': 'Embedded model from v11. Training data is not documented.',
                      'hashes': [{'alg': 'SHA-256', 'content': digest}]})
    return {'bomFormat': 'CycloneDX', 'specVersion': '1.6', 'version': 1,
            'metadata': {'component': {'type': 'application', 'name': 'log-masker', 'version': VERSION}},
            'components': parts}


def archive(target, files, folder):
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for path in sorted(files):
            data = path.read_bytes()
            if path.suffix == '.bat':
                data = data.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
            elif path.suffix != '.bin':
                data = data.replace(b'\r\n', b'\n')
            info = zipfile.ZipInfo(folder + '/' + path.relative_to(ROOT).as_posix(), (2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.compress_type = zipfile.ZIP_DEFLATED
            # Keep the macOS start script executable after unpacking.
            info.external_attr = (0o100755 if path.suffix == '.command' else 0o100644) << 16
            z.writestr(info, data)


def main():
    subprocess.run(['node', 'build.mjs', '--check', 'Log-Masker.html'], cwd=ROOT, check=True)
    shutil.rmtree(OUT, ignore_errors=True)
    OUT.mkdir()
    shared = [ROOT / n for n in COMMON] + [p for p in (ROOT / 'src').rglob('*') if p.is_file()]
    name = 'Log-Masker-v' + VERSION
    archive(OUT / (name + '-Windows.zip'), shared + [ROOT / 'Start-Log-Masker.bat'], name)
    archive(OUT / (name + '-Mac.zip'), shared + [ROOT / 'Start-Log-Masker.command'], name)
    shutil.copyfile(ROOT / 'Log-Masker.html', OUT / (name + '.html'))
    (OUT / (name + '-sbom.cdx.json')).write_text(json.dumps(sbom(), indent=1) + '\n', encoding='utf8', newline='\n')
    lines = [hashlib.sha256(p.read_bytes()).hexdigest() + '  ' + p.name for p in sorted(OUT.iterdir())]
    (OUT / 'SHA256SUMS').write_text('\n'.join(lines) + '\n', newline='\n')
    print('\n'.join(lines))


if __name__ == '__main__':
    sys.exit(main())
