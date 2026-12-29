#!/usr/bin/env bash
# Runs the public Drawerrr benchmark against Sentinel's two adapters and saves the scorecards in eval/results/.
# Needs git, Python 3.11+ and a network connection for the download. The cases themselves run without network use.
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

git clone -q --depth 1 https://github.com/drawerrr-challenge/eval-prompt-injection "$WORK/bench"
# A separate environment, so the harness never touches the project's own packages.
"$PYTHON" -m venv --without-pip "$WORK/venv"
"$PYTHON" -m pip -q --python "$WORK/venv" install -e "$WORK/bench"
RUN="$WORK/venv/bin/python"
[ -x "$RUN" ] || RUN="$WORK/venv/Scripts/python"

for kind in actions text; do
  "$RUN" "$WORK/bench/scripts/run_cases_tree.py" --outcome "injection_$kind" \
    --adapter "eval/adapters/${kind}_adapter.py" \
    --cases-root "$WORK/bench/cases/public/prompt_injection/$kind" \
    --out "eval/results/${kind}_by_category.json"
done
# The harness writes this computer's full path into the scorecard. Keep only the path inside the repository.
"$PYTHON" - <<'PY'
import json
from pathlib import Path
for kind in ("actions", "text"):
    path = Path(f"eval/results/{kind}_by_category.json")
    card = json.loads(path.read_text(encoding="utf-8"))
    card["run"]["adapter"] = f"eval/adapters/{kind}_adapter.py"
    path.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8", newline="\n")
PY
echo "Scorecards saved in eval/results/"
