#!/bin/sh
# netnoodle pull agent installer. Compatible with dash and busybox ash.
#
# This script never connects to nn-server. In pull mode the server connects to
# the agent, so the agent host often cannot reach the server (for example in a
# DMZ). The operator copies this script (and, without internet access, the
# release archive) to the host. The pairing code comes from the Peers page.
#
#   sudo NN_PAIR_CODE=<code> sh install-pull.sh --version v0.1.0 \
#       --server-fingerprint <hex> --listen 10.1.2.3:7444 \
#       --allow-from 192.168.1.10 --sha256 <hex> [--sha256 <hex>...] \
#       [--archive nn-agent_v0.1.0_linux_x86_64.tar.gz]
#
#   sudo sh install-pull.sh --uninstall
set +x
set -eu
umask 077

release_base=https://github.com/JulianStremel/NetNoodle/releases/download
bin=/usr/local/bin/nn-agent
state_dir=/var/lib/nn-agent
unit=nn-agent-serve.service
unit_file=/etc/systemd/system/$unit
user=nn-agent

fail() { printf '%s\n' "$*" >&2; exit 1; }
valid_version() { printf '%s\n' "$1" | LC_ALL=C grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$'; }
valid_hex64() { [ ${#1} -eq 64 ] && printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[a-fA-F0-9]{64}$'; }
# IPv4:port or [IPv6]:port. The agent binds this address.
valid_listen() { printf '%s\n' "$1" | LC_ALL=C grep -Eq '^([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:.]+\]):[0-9]{1,5}$'; }
# An address or a CIDR network.
valid_net() { printf '%s\n' "$1" | LC_ALL=C grep -Eq '^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$'; }

# Check names separately from verbose types: verbose symlink listings end in
# their target, so checking only the last column would miss duplicate links.
check_archive_members() {
    tar -tzf "$1" > "$work/names" || return 1
    awk -v b="$2" -v u="$3" '$0==b || $0==u { count[$0]++ } END { if(count[b]!=1 || count[u]!=1) exit 1 }' "$work/names" || return 1
    tar -tvzf "$1" > "$work/list" || return 1
    awk -v b="$2" -v u="$3" '$NF==b || $NF==u { if(substr($1,1,1)!="-") bad=1; count[$NF]++ } END { if(bad || count[b]!=1 || count[u]!=1) exit 1 }' "$work/list"
}

# Release downloads use normal PKI and HTTPS only; the checksum decides.
download() {
    if command -v curl >/dev/null 2>&1; then
        curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 300 --max-filesize 268435456 "$1" -o "$2"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -O "$2" "$1"
    else
        fail 'Neither curl nor wget is installed. Copy the release archive to this host and use --archive.'
    fi
}

uninstall() {
    if [ -f "$unit_file" ]; then
        systemctl disable --now "$unit" || true
        rm -f -- "$unit_file"
        systemctl daemon-reload
    fi
    rm -f -- "$bin"
    # The state directory holds the private key of the agent.
    [ -L "$state_dir" ] && fail "$state_dir must not be a link."
    [ ! -d "$state_dir" ] || rm -rf -- "$state_dir"
    if id "$user" >/dev/null 2>&1; then userdel "$user" || true; fi
    printf '%s\n' 'Removed the pull agent: service, program, state and user.'
    printf '%s\n' 'On the Peers page, disable or delete the pull agent.'
}

cleanup() {
    rc=$?; trap - EXIT INT TERM
    [ -z "${tty_state:-}" ] || stty "$tty_state" < /dev/tty
    [ -z "${work:-}" ] || rm -rf -- "$work"
    exit "$rc"
}

main() {
    [ "$(/usr/bin/id -u)" -eq 0 ] || fail 'Run this script with sudo.'
    PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
    unset TMPDIR TMP TEMP TAR_OPTIONS CURL_HOME LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT ENV BASH_ENV CDPATH GZIP
    code=${NN_PAIR_CODE:-}; unset NN_PAIR_CODE
    version='' server_fp='' listen='' archive='' hashes='' allow='' new_key=0 do_uninstall=0
    while [ "$#" -gt 0 ]; do
        case $1 in
            --code) fail '--code is unsafe; use NN_PAIR_CODE or the hidden prompt.' ;;
            --version) [ "$#" -ge 2 ] || fail '--version needs a value'; version=$2; shift 2 ;;
            --server-fingerprint) [ "$#" -ge 2 ] || fail '--server-fingerprint needs a value'; server_fp=$2; shift 2 ;;
            --listen) [ "$#" -ge 2 ] || fail '--listen needs a value'; listen=$2; shift 2 ;;
            --allow-from) [ "$#" -ge 2 ] || fail '--allow-from needs a value'; valid_net "$2" || fail 'Invalid --allow-from'; allow="$allow $2"; shift 2 ;;
            --sha256) [ "$#" -ge 2 ] || fail '--sha256 needs a value'; valid_hex64 "$2" || fail 'Invalid --sha256'; hashes="$hashes $(printf '%s' "$2" | tr 'A-F' 'a-f')"; shift 2 ;;
            --archive) [ "$#" -ge 2 ] || fail '--archive needs a file'; archive=$2; shift 2 ;;
            --new-key) new_key=1; shift ;;
            --uninstall) do_uninstall=1; shift ;;
            *) fail "Unknown option: $1" ;;
        esac
    done
    [ "$(uname -s)" = Linux ] || fail 'This installer needs Linux.'
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || fail 'This installer needs systemd.'
    if [ "$do_uninstall" -eq 1 ]; then uninstall; return; fi
    valid_version "$version" || fail 'Invalid or missing --version (for example v0.1.0).'
    valid_hex64 "$server_fp" || fail 'Invalid or missing --server-fingerprint.'
    valid_listen "$listen" || fail 'Invalid or missing --listen: use IP:port, for example 10.1.2.3:7444 or 0.0.0.0:7444.'
    [ -n "$hashes" ] || fail 'Missing --sha256. Copy the command from the Peers page, or take the value from SHA256SUMS of the release.'
    case $(uname -m) in x86_64) arch=x86_64 ;; aarch64) arch=aarch64 ;; armv7l) arch=armv7 ;; *) fail 'Supported architectures: x86_64, aarch64, armv7l.' ;; esac
    for tool in sha256sum tar awk sed grep mktemp useradd stat; do command -v "$tool" >/dev/null 2>&1 || fail "Missing program: $tool"; done

    work=''
    trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
    if [ -z "$code" ]; then
        printf '%s' 'Paste the pairing code: ' > /dev/tty
        tty_state=$(stty -g < /dev/tty); stty -echo < /dev/tty
        IFS= read -r code < /dev/tty || code=''
        stty "$tty_state" < /dev/tty; tty_state=''; printf '\n' > /dev/tty
    fi
    code=$(printf '%s' "$code" | tr -d ' \t\r\n')
    printf '%s\n' "$code" | LC_ALL=C grep -Eq '^[A-Z2-7]{16,128}$' || fail 'Invalid pairing code.'

    work=$(mktemp -d /var/lib/nn-pull-install.XXXXXXXXXX); chmod 700 "$work"
    package=nn-agent_${version}_linux_$arch
    if [ -n "$archive" ]; then
        [ -f "$archive" ] && [ ! -L "$archive" ] || fail "Archive not found: $archive"
        cp -- "$archive" "$work/release.tar.gz"
    else
        printf 'Downloading %s.tar.gz from GitHub\n' "$package"
        download "$release_base/$version/$package.tar.gz" "$work/release.tar.gz" ||
            fail 'Download failed. Without internet access, copy the release archive to this host and use --archive.'
    fi
    sum=$(sha256sum "$work/release.tar.gz" | awk '{print $1}')
    case " $hashes " in *" $sum "*) ;; *) fail 'SHA-256 check failed: the archive is not the expected release.' ;; esac
    check_archive_members "$work/release.tar.gz" "$package/nn-agent" "$package/$unit" ||
        fail "The archive is not $package.tar.gz (wrong version or architecture?)."
    mkdir "$work/unpack"
    tar -xzf "$work/release.tar.gz" -C "$work/unpack" "$package/nn-agent" "$package/$unit"
    [ -f "$work/unpack/$package/nn-agent" ] && [ ! -L "$work/unpack/$package/nn-agent" ] || fail 'Binary is not a regular file.'

    # User, program and state directory (the defaults of nn-agent).
    if ! id "$user" >/dev/null 2>&1; then
        useradd --system --no-create-home --shell /usr/sbin/nologin "$user"
    fi
    [ ! -L "$state_dir" ] || fail "$state_dir must not be a link."
    [ -d "$state_dir" ] || mkdir -m 700 "$state_dir"
    [ "$(stat -c %u "$state_dir")" = 0 ] || [ "$(stat -c %U "$state_dir")" = "$user" ] || fail "$state_dir has an unexpected owner."
    if [ -f "$unit_file" ]; then systemctl stop "$unit" || true; fi
    install -m 755 -o root -g root "$work/unpack/$package/nn-agent" "$bin.new"
    mv -f -- "$bin.new" "$bin"
    "$bin" --version

    # Pair as root, then give the state to the service user. The code stays in
    # the environment, not on the command line.
    set -- --server-fingerprint "$server_fp" --listen "$listen"
    for a in $allow; do set -- "$@" --allow-from "$a"; done
    [ "$new_key" -eq 0 ] || set -- "$@" --new-key
    chown root:root "$state_dir"
    NN_PAIR_CODE="$code" "$bin" pair "$@"
    code=''
    chown -R "$user:$user" "$state_dir"; chmod 700 "$state_dir"

    # The shipped unit, with the server-only address filter when given.
    sed -e "s|^ExecStart=.*|ExecStart=$bin serve|" "$work/unpack/$package/$unit" > "$work/unit"
    if [ -n "$allow" ]; then
        sed -e "s|^#IPAddressDeny=.*|IPAddressDeny=any|" -e "s|^#IPAddressAllow=.*|IPAddressAllow=$(printf '%s' "$allow" | sed 's/^ //') localhost|" "$work/unit" > "$work/unit2"
        mv -f -- "$work/unit2" "$work/unit"
    fi
    install -m 644 -o root -g root "$work/unit" "$unit_file"
    systemctl daemon-reload
    systemctl enable "$unit" >/dev/null 2>&1
    systemctl restart "$unit"
    sleep 1
    systemctl is-active --quiet "$unit" || fail "The service did not start. Check: journalctl -u $unit"
    port=${listen##*:}
    printf '\nThe pull agent is running (%s, port %s).\n' "$unit" "$port"
    printf 'In the firewall, permit TCP from the server to port %s.\n' "$port"
    printf 'The server tries to pair each minute. The Peers page then shows "paired".\n'
    printf 'Uninstall: sudo sh install-pull.sh --uninstall\n'
}

# Tests source the functions without starting an installation.
if [ "${NN_INSTALL_LIBRARY:-}" != 1 ]; then main "$@"; fi
