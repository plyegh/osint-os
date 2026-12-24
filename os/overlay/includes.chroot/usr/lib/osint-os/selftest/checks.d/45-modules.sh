#!/bin/bash
# Blacklisted kernel modules are not loaded and cannot be loaded.
# shellcheck source=SCRIPTDIR/../lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/../lib.sh"

mods=(dccp sctp rds tipc n_hdlc ax25 netrom x25 rose decnet econet af_802154 ipx appletalk psnap
	p8023 p8022 can atm cramfs freevxfs jffs2 hfs hfsplus firewire_core firewire_ohci firewire_sbp2
	firewire_net thunderbolt thunderbolt_net bluetooth btusb vivid floppy vboxsf vmhgfs
	ksmbd cifs nfs nfsd usbip_core vhci_hcd l2tp_core l2tp_ppp pppoe af_key algif_aead rndis_host jfs)

loaded=()
for m in "${mods[@]}"; do
	if grep -q "^${m} " /proc/modules 2>/dev/null; then loaded+=("$m"); fi
done
if [ "${#loaded[@]}" -eq 0 ]; then
	pass modules.blacklisted_not_loaded "${#mods[@]} modules checked"
else
	fail modules.blacklisted_not_loaded "loaded: ${loaded[*]}"
fi

if modprobe -n -v dccp 2>/dev/null | grep -q '/bin/false'; then
	pass modules.blacklist_config "install rules active (modprobe dccp -> /bin/false)"
else
	fail modules.blacklist_config "modprobe would load dccp"
fi
