# shellcheck shell=sh
# OSINT OS (role 3): two languages for the texts of our own windows and notices: Korean on a Korean system, else
# English. Sourced, POSIX sh; before the script sets LC_ALL.
#   t <English> <Korean>    prints the one to show, without a line break
# What the user chose in the first setup counts more than the environment, as in Xsession.d/41osint-session: a terminal
# that was open before still has the old LANG. Not for root, whose HOME can be that of somebody else.
OSINT_UI=""
if [ "$(id -u)" -ne 0 ] && [ -f "${XDG_CONFIG_HOME:-${HOME:-}/.config}/osint-os/locale" ]; then
	read -r OSINT_UI <"${XDG_CONFIG_HOME:-${HOME:-}/.config}/osint-os/locale" || :
fi 2>/dev/null
case "$OSINT_UI" in ko_KR.UTF-8 | en_US.UTF-8) ;; *) OSINT_UI="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" ;; esac
case "$OSINT_UI" in ko*) OSINT_UI=ko ;; *) OSINT_UI=en ;; esac
t() { if [ "$OSINT_UI" = ko ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
