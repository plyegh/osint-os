#!/bin/bash
# Blacklisted kernel modules are not loaded and cannot be loaded.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

mods=(dccp sctp rds tipc n_hdlc ax25 netrom x25 rose decnet econet af_802154 ipx appletalk psnap
	p8023 p8022 can atm cramfs freevxfs jffs2 hfs hfsplus firewire_core firewire_ohci firewire_sbp2
	firewire_net thunderbolt thunderbolt_net bluetooth btusb vivid floppy vboxsf vmhgfs
	ksmbd smb_compress cifs nfs nfsd sunrpc usbip_core vhci_hcd l2tp_core l2tp_ppp pppoe af_key algif_aead rndis_host jfs
	minix ufs qnx4 qnx6 affs befs omfs hpfs bfs adfs nilfs2 orangefs ceph coda zonefs
	romfs ubifs gfs2 ocfs2 rxrpc kafs kcm nfc phonet hsr batman_adv pptp slcan ieee802154_socket mac802154)

loaded=()
for m in "${mods[@]}"; do
	if grep -q "^${m} " /proc/modules 2>/dev/null; then loaded+=("$m"); fi
done
if [ ! -r /proc/modules ]; then
	fail modules.blacklisted_not_loaded "/proc/modules cannot be read"
elif [ "${#loaded[@]}" -eq 0 ]; then
	pass modules.blacklisted_not_loaded "${#mods[@]} modules checked"
else
	fail modules.blacklisted_not_loaded "loaded: ${loaded[*]}"
fi

open=()
for m in "${mods[@]}"; do
	[[ "$(modprobe -n -v "$m" 2>/dev/null)" == *"/bin/false"* ]] || open+=("$m")
done
if [ "${#open[@]}" -eq 0 ]; then
	pass modules.blacklist_config "install rules active for all ${#mods[@]} (modprobe -> /bin/false)"
else
	fail modules.blacklist_config "modprobe would load: ${open[*]}"
fi
