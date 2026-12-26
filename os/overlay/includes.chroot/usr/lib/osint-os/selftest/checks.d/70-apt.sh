#!/bin/bash
# APT: HTTPS sources, no build proxy / build CA leftovers, seccomp sandbox.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

uris=()
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list; do
	[ -r "$f" ] || continue
	while read -r typ rest; do
		case "$typ" in deb|deb-src) ;; *) continue ;; esac
		rest="$(sed -E 's/\[[^]]*\]//' <<<"$rest")"
		read -r uri _ <<<"$rest"
		uris+=("$uri")
	done <"$f"
done
# Unsigned sources ([trusted=yes] / Trusted: yes), e.g. live-build's local pool on the medium.
unsigned="$(grep -hEs '^[[:space:]]*deb(-src)?[[:space:]]+\[[^]]*trusted=yes' /etc/apt/sources.list /etc/apt/sources.list.d/*.list || true)"
unsigned+="$(grep -lEis '^[[:space:]]*Trusted:[[:space:]]*yes' /etc/apt/sources.list.d/*.sources || true)"
if [ -z "$unsigned" ]; then
	pass apt.sources_signed "no [trusted=yes] sources"
else
	fail apt.sources_signed "unsigned APT source(s): $(tr '\n' ' ' <<<"$unsigned")"
fi
for f in /etc/apt/sources.list.d/*.sources; do
	[ -r "$f" ] || continue
	while read -r k v; do
		[ "$k" = "URIs:" ] && for u in $v; do uris+=("$u"); done
	done <"$f"
done
if [ "${#uris[@]}" -eq 0 ]; then
	fail apt.sources "no APT sources configured"
else
	insecure=()
	for u in "${uris[@]}"; do [[ "$u" == https://* ]] || insecure+=("$u"); done
	if [ "${#insecure[@]}" -eq 0 ]; then
		pass apt.sources "all HTTPS (${uris[*]})"
	else
		fail apt.sources "non-HTTPS sources: ${insecure[*]}"
	fi
	if printf '%s\n' "${uris[@]}" | grep -qx 'https://kali.download/kali/\{0,1\}'; then
		pass apt.sources_kali "https://kali.download/kali"
	else
		warn apt.sources_kali "official HTTPS mirror https://kali.download/kali not configured"
	fi
fi

shopt -s nullglob
proxy_files=(/etc/apt/apt.conf.d/*proxy* /etc/apt/apt.conf.d/*Proxy*)
dump="$(apt-config dump 2>/dev/null)" || dump=""
proxy_cfg="$(grep -iE '^Acquire::[a-z]+::Proxy' <<<"$dump" || true)"
if [ -z "$dump" ]; then
	fail apt.no_build_proxy "the settings of apt cannot be read"
elif [ "${#proxy_files[@]}" -eq 0 ] && [ -z "$proxy_cfg" ]; then
	pass apt.no_build_proxy "no APT proxy configured"
else
	fail apt.no_build_proxy "proxy leftovers: ${proxy_files[*]} ${proxy_cfg}"
fi
cas=(/usr/local/share/ca-certificates/* /usr/local/share/ca-certificates/*/*)
if [ "${#cas[@]}" -eq 0 ]; then
	pass apt.no_extra_ca "no local CA certificates"
else
	fail apt.no_extra_ca "extra CAs: ${cas[*]}"
fi
if grep -qx 'APT::Sandbox::Seccomp "true";' <<<"$dump"; then
	pass apt.seccomp "APT::Sandbox::Seccomp true"
else
	fail apt.seccomp "APT seccomp sandbox not enabled"
fi

# Keys here count for every source without "Signed-By" (HARDENING #65). Kali's own is the only one.
keys=()
for f in /etc/apt/trusted.gpg /etc/apt/trusted.gpg.d/*; do
	[ -e "$f" ] || continue
	[ "$f" = /etc/apt/trusted.gpg.d/kali-archive-keyring.gpg ] || keys+=("$f")
done
if [ ! -s /etc/apt/trusted.gpg.d/kali-archive-keyring.gpg ]; then
	fail apt.keys "Kali's archive key is missing: no updates"
elif [ "${#keys[@]}" -eq 0 ]; then
	pass apt.keys "packages only with Kali's signature"
elif [[ "${keys[*]##*/debian-archive-*}" =~ ^\ *$ ]] && { why="$(kept_reason debian-archive-keys)" \
	|| grep -qsE '^[^#]*debian\.org' /etc/apt/sources.list /etc/apt/sources.list.d/*; }; then
	warn apt.keys "Debian's keys count for every source, because you added one of Debian${why:+ (${why})}: give it a Signed-By, then delete ${keys[0]%/*}/debian-archive-*"
else
	fail apt.keys "apt also accepts packages signed with: ${keys[*]}"
fi
