#!/usr/bin/env bash
set -euo pipefail
entry=caddy_setup.py
if [[ ${1:-} == --legacy-reality ]]; then
    entry=install.py
fi

# Самостоятельный запуск с GitHub. Для работы из клона можно вызвать install.py напрямую.
source_url=https://raw.githubusercontent.com/alexzid8811-hash/nastroika_serveravpn/main
check_only=false
export_only=false
for arg in "$@"; do
    case "$arg" in
        --check|--help|-h) check_only=true ;;
        export|--mode=export) export_only=true ;;
    esac
done

if [[ $check_only == false && $export_only == false ]]; then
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
            ! command -v ssh >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]]; then
        if [[ -e /etc/x-ui/x-ui.db || -e /usr/local/x-ui ]]; then
            echo 'Обнаружена работающая панель; пакеты не изменяются.' >&2
            exit 1
        fi
        apt-get update
        DEBIAN_FRONTEND=noninteractive apt-get install -y python3 iproute2 curl ca-certificates openssh-client
    fi

fi

if [[ $entry == install.py ]]; then shift; fi
umask 077
workdir=$(mktemp -d)
cleanup() {
    cd -- "$startdir"
    rm -f -- "$workdir/install.py" "$workdir/migration.py" "$workdir/HAPP_ROUTING.json" "$workdir/caddy_setup.py"
    rmdir -- "$workdir"
}
startdir=$PWD
trap cleanup EXIT
cd "$workdir"
for file in install.py migration.py HAPP_ROUTING.json caddy_setup.py; do
    curl --fail --silent --show-error --location --proto '=https' --retry 3 \
        --connect-timeout 15 --max-time 90 "$source_url/$file" --output "$file"
done

if ! sha256sum --check --quiet <<'CHECKSUMS'
04070068e1866b14809240dfc06907172e9f6e843ec3a3f66788e7aa81088ecd  install.py
eb6528f0377d0ce52fe4677755ba4cd7bb11b401688d497b50aec03d6cc42278  migration.py
13b08274791418093cac78e83b33e1a492421181f801dfa7112f72d0e31e107d  HAPP_ROUTING.json
88bceba61ce5070b7fcd32da83fe00ae1ca5f4b35fd47ca35cad90c2c8ac4455  caddy_setup.py
CHECKSUMS
then
    echo 'Контрольные суммы файлов не совпали. Загрузите свежую версию install.sh с GitHub.' >&2
    exit 1
fi

python3 -B "$entry" "$@"
