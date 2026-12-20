#!/usr/bin/env bash
# Linux 版编译脚本：在 Linux 机器上安装好 Rust 后运行 ./build-linux.sh
# Debian/Ubuntu 依赖参考（图形界面需要）：
#   sudo apt install build-essential pkg-config libx11-dev libxcursor-dev \
#     libxrandr-dev libxi-dev libgl1-mesa-dev libwayland-dev libxkbcommon-dev
# RHEL/Fedora 参考：
#   sudo dnf install gcc pkgconf-pkg-config libX11-devel libxcursor-devel \
#     libxrandr-devel libXi-devel mesa-libGL-devel wayland-devel libxkbcommon-devel
set -euo pipefail
cd "$(dirname "$0")"

cargo build --release
mkdir -p dist-linux
cp target/release/safedog-local-console dist-linux/
cp safedog-local-console.desktop dist-linux/ 2>/dev/null || true
echo "完成：dist-linux/safedog-local-console"
echo "图形界面（需要桌面环境或 Xvfb）：./dist-linux/safedog-local-console"
echo "无桌面服务器扫描：./dist-linux/safedog-local-console --scan /var/www/html"
echo "列出识别到的 Apache 站点：./dist-linux/safedog-local-console --detect-sites"
