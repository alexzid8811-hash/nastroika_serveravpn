#!/usr/bin/env bash
set -euo pipefail

# Самостоятельный запуск с GitHub. Для работы из клона можно вызвать install.py напрямую.
source_url=https://raw.githubusercontent.com/alexzid8811-hash/nastroika_serveravpn/main
check_only=false
for arg in "$@"; do
    case "$arg" in
        --check|--help|-h) check_only=true ;;
    esac
done

if [[ $check_only == false ]]; then
    if [[ ! -f /etc/os-release ]] || ! grep -Eq '^ID="?ubuntu"?$' /etc/os-release ||
            [[ $(uname -m) != x86_64 || ! -d /run/systemd/system ]]; then
        echo 'Для установки требуется Ubuntu x86_64 с systemd.' >&2
        exit 1
    fi
    if (( EUID != 0 )); then
        exec sudo -- bash "$0" "$@"
    fi
    if ! command -v python3 >/dev/null || ! command -v ip >/dev/null ||
            ! command -v ss >/dev/null || ! command -v curl >/dev/null ||
            [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y python3 iproute2 curl ca-certificates
    fi
fi

umask 077
workdir=$(mktemp -d)
cleanup() {
    cd -- "$startdir"
    rm -f -- "$workdir/install.py" "$workdir/HAPP_ROUTING.json"
    rmdir -- "$workdir"
}
startdir=$PWD
trap cleanup EXIT
cd "$workdir"
for file in install.py HAPP_ROUTING.json; do
    curl --fail --silent --show-error --location --proto '=https' --retry 3 \
        --connect-timeout 15 --max-time 90 "$source_url/$file" --output "$file"
done

if ! sha256sum --check --quiet <<'CHECKSUMS'
054d34bc435605c789a1aef3d18415c43303c6673d7ce31cb7e278b6cc8a294b  install.py
b92c4c505943b03b287d1db565dad72e91e39f37f9d6b57bb05df11c6363fcf1  HAPP_ROUTING.json
CHECKSUMS
then
    echo 'Контрольные суммы файлов не совпали. Загрузите свежую версию install.sh с GitHub.' >&2
    exit 1
fi

python3 -B install.py "$@"
