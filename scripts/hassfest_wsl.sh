#!/usr/bin/env bash
# Run HA's hassfest validator (as the GitHub action does) against the integration.
# Needs ~/kasa_tpap_test/core (HA core checkout) and ~/kasa_tpap_test/repo (copied by run_tests_wsl.sh).
set -euo pipefail
work=~/kasa_tpap_test
uv=~/.uvboot/bin/uv
core="$work/core"
if [ ! -d "$work/hf" ]; then
  "$uv" venv -q --python 3.13 "$work/hf"
  # Package list from script/hassfest/docker/Dockerfile (between "uv pip install" and the next "&&")
  extras=$(sed -n '/uv pip install/,/&&/p' "$core/script/hassfest/docker/Dockerfile" \
    | grep -E '^\s+[A-Za-z0-9_.-]+==' | awk '{print $1}')
  VIRTUAL_ENV="$work/hf" "$uv" pip install -q \
    -c "$core/homeassistant/package_constraints.txt" \
    -r "$core/requirements.txt" $extras
fi
. "$work/hf/bin/activate"
cd "$core"
python -m script.hassfest --action validate --integration-path "$work/repo/custom_components/kasa_tpap"
