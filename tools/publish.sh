#!/usr/bin/env bash
# publish.sh —— 把本地仓库推到 GitHub，并给出最终的源地址
#
# 用法：
#   bash tools/publish.sh <github用户名> <仓库名> [--private]
#
# 例：
#   bash tools/publish.sh zhangsan amgfree
#   -> 源地址 https://zhangsan.github.io/amgfree/
#
# 前置：
#   1) 已装 git，且已配置 SSH key 或 gh CLI 登录
#   2) GitHub 上已存在同名空仓库（脚本会在没有时提示 gh 创建）

set -euo pipefail

USER="${1:?需要 GitHub 用户名}"
REPO="${2:?需要仓库名}"
PRIVATE=""
[[ "${3:-}" == "--private" ]] && PRIVATE="--private"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(dirname "$HERE")"
cd "$ROOT"

echo "==> 检查仓库状态"
if [ ! -d .git ]; then
  git init -q
  git config user.name  "$USER"
  git config user.email "$USER@users.noreply.github.com"
fi

# ---- 把 base-url 写进 index.html（这样页面显示的地址才是真的）
BASE="https://${USER}.github.io/${REPO}/"
python3 tools/build_repo.py \
  --label "AMGFree" \
  --origin "AMGFree" \
  --base-url "$BASE" >/dev/null
echo "    index.html base-url -> $BASE"

git add -A
if git diff --cached --quiet; then
  echo "    没有变更需要提交"
else
  git commit -q -m "build: 重新生成软件源索引 ($(date -u +%Y-%m-%dT%H:%M:%SZ))"
  echo "    已提交"
fi

# ---- 建 remote
if git remote get-url origin >/dev/null 2>&1; then
  git remote set-url origin "https://github.com/${USER}/${REPO}.git"
else
  git remote add origin "https://github.com/${USER}/${REPO}.git"
fi

echo "==> 推送"
git branch -M main
if ! git push -u origin main 2>/dev/null; then
  echo "    推送失败。三种可能："
  echo "      a) 仓库不存在 -> 用 gh 创建："
  echo "           gh repo create ${REPO} ${PRIVATE} --source=. --remote=origin --push"
  echo "      b) 没登录 -> gh auth login"
  echo "      c) 没配 token -> git config --global credential.helper store 后重推"
  exit 1
fi

cat <<EOF

============================================================
  推送完成
============================================================

注意：debs/ 和 docs/ 里有 .deb，GitHub 单文件限制 100 MB。
     当前包 6.1 MB，没问题；以后包大了要考虑 Release / LFS。

下一步（只需做一次）：
  打开 https://github.com/${USER}/${REPO}/settings/pages
  Source 选 -> GitHub Actions
  （不是 "Deploy from a branch"，因为 CI 会重新构建并上传 artifact）

CI 跑完后，源地址就是：

    ${BASE}

在 Sileo 里添加这个地址即可。
EOF
