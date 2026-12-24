#!/usr/bin/env bash
set -euo pipefail
umask 077
v="v1.4.0"
h="63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"
u="https://github.com/FiloSottile/age/releases/download/${v}/age-${v}-linux-amd64.tar.gz"
o="${HOME}/.local/bin"
case "$(uname -m)" in
  x86_64|amd64) ;;
  *) exit 1 ;;
esac
w="$(mktemp -d)"
trap 'rm -rf "$w"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 180 --retry 3 -o "$w/0" "$u"
echo "${h}  $w/0" | sha256sum -c - >/dev/null
tar -xzf "$w/0" -C "$w"
mkdir -p "$o"
install -m 0755 "$w/age/age" "$o/age"
install -m 0755 "$w/age/age-keygen" "$o/age-keygen"
if [ -n "${GITHUB_PATH:-}" ]; then
  echo "$o" >> "$GITHUB_PATH"
fi
