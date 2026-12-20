# CLI / terminal demo run on the INSTALLED system by verify/install-test.sh, logged in as osint
# on the serial console. One command per line (no single quotes); the transcript is the
# evidence. Offline-safe: no command needs Internet access to succeed.
uname -r; cat /etc/os-release | head -3; hostname; id
cat /proc/cmdline
findmnt -no SOURCE,FSTYPE / ; lsblk -o NAME,TYPE,FSTYPE,SIZE,MOUNTPOINTS | head -20
cat /etc/apt/sources.list.d/kali.sources
stat -c %a:%U $HOME; umask
sudo -n true 2>&1 || echo sudo-needs-password-OK
osint --version
osint doctor
osint catalog stats
osint catalog search subdomain --limit 5
osint detect example.com
osint suggest someone@example.com --limit 5
osint modules
osint net status
osint case new demo --desc install-test --scope example.com
osint case list
osint run example.com -m infra.dns 2>&1 | tail -5
osint run /etc/os-release -m media.hashes 2>&1 | tail -5
osint run "37.5665,126.9780" -m media.geo_links 2>&1 | tail -5
osint graph --case demo --format dot | head -15
osint case verify demo
osint report --case demo --format md -o /tmp/demo-report.md && head -20 /tmp/demo-report.md
osint tools list | head -15
systemctl --failed --no-pager
ss -ltnup | grep -v 127.0.0 | grep -v '::1' | head
