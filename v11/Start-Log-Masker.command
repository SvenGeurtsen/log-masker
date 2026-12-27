#!/bin/bash
cd "$(dirname "$0")" || exit 1
if [ ! -x .venv/bin/python ]; then
  py=$(command -v python3.12 || command -v python3.11 || command -v python3)
  "$py" -c 'import sys; assert sys.version_info[:2] in ((3,11),(3,12))' && "$py" -m venv .venv || { echo "Install Python 3.11 or 3.12 first."; read -r; exit 1; }
fi
if [ ! -f .venv/ready ]; then
  read -rp "Install local models and dependencies online (several GB of disk space)? [y/N] " choice
  if [[ "$choice" =~ ^[Yy]$ ]]; then
    .venv/bin/python setup_models.py || echo "Incomplete setup. Starting with available models."
  fi
fi
exec .venv/bin/python server.py
