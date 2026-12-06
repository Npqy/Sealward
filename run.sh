#!/usr/bin/env bash
# 使用项目本地虚拟环境运行 Sealward，参数原样传递。
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${SEALWARD_PYTHON:-${PMXCRYPT_PYTHON:-$DIR/.venv/bin/python}}"

if [[ ! -x "$PYTHON" ]]; then
    echo "未找到可执行的 Python：$PYTHON" >&2
    echo "请先在项目目录创建虚拟环境并安装依赖：" >&2
    echo "  python3 -m venv .venv" >&2
    echo "  source .venv/bin/activate" >&2
    echo "  python -m pip install -r requirements.txt" >&2
    exit 1
fi

exec "$PYTHON" "$DIR/sealward.py" "$@"
