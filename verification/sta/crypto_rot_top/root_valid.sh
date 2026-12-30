#!/usr/bin/env bash
# Run the `root_key_valid` STA (issue #501; see root_valid.py) and leave
# out/summary.json. This is the Spot batch `repo-script` entry point, and needs
# `openroad` on PATH and the sky130A PDK under $PDK_ROOT.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../../.."
mkdir -p out
python3 verification/sta/crypto_rot_top/root_valid.py run out/summary.json
