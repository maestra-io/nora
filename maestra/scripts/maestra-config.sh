#!/usr/bin/env bash
# Prints the config.toml the chart renders from ci/maestra-values.yaml (the mirror of the
# live values). CI compares it with maestra/charts/nora/ci/maestra-config.toml, which the
# config test `the_chart_renders_a_config_the_loader_accepts` loads through the real loader
# with unknown keys refused. After a chart or values change:
#   maestra/scripts/maestra-config.sh > maestra/charts/nora/ci/maestra-config.toml
set -euo pipefail
chart="$(cd "$(dirname "$0")/../charts/nora" && pwd)"
rendered="$(helm template nora "$chart" -f "$chart/ci/maestra-values.yaml" --show-only templates/configmap.yaml)"
# The ConfigMap's only data key is the block scalar `config.toml: |`, indented 4 spaces.
toml="$(printf '%s\n' "$rendered" | awk 'f { sub(/^    /, ""); print } /^  config\.toml: \|$/ { f = 1 }')"
[ -n "$toml" ] || { echo "maestra-config.sh: no config.toml in the rendered ConfigMap" >&2; exit 1; }
printf '%s\n' "$toml"
