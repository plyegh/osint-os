# shellcheck shell=sh
# OSINT OS (role 3): two languages for the texts of our own windows and notices: Korean on a Korean system, else
# English. Sourced, POSIX sh; before the script sets LC_ALL.
#   t <English> <Korean>    prints the one to show, without a line break
case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in ko*) OSINT_UI=ko ;; *) OSINT_UI=en ;; esac
t() { if [ "$OSINT_UI" = ko ]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
