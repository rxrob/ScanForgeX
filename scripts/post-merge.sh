#!/bin/bash
set -e

if [ -f uv.lock ]; then
  uv sync --frozen 2>/dev/null || uv sync
fi
