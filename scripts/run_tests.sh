#!/usr/bin/env bash
# Run the XAEGIS test suite in an isolated environment.
#
# Some systems (e.g. machines with ROS 2 sourced) inject pytest plugins via the
# global PYTHONPATH that fail to import. We clear PYTHONPATH and disable plugin
# autoload so the suite runs against only the project's own dependencies.
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHONPATH= PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 python -m pytest "$@"
