# shellcheck shell=bash
# OSINT OS (role 3): clipboard shared with the host, the part in the user's session. Sourced by firstboot (its step)
# and clipboard-share (menu, login). bash; the caller provides z() (zenity), problem(), pending() and ask_password().
CLIP_PORT=/dev/virtio-ports/com.redhat.spice.0
CLIP_UNIT=osint-clipboard.service
CLIP_ROOT=/usr/lib/osint-os/osint-clipboard
CLIP_SHARE=/usr/lib/osint-os/clipboard-share
CLIP_ASKPASS=/usr/lib/osint-os/askpass

clip_port() { [ -e "$CLIP_PORT" ]; }
clip_enabled() { systemctl is-enabled --quiet "$CLIP_UNIT" 2>/dev/null; }

declare -A C
clip_texts() { # ko|en
	if [ "$1" = ko ]; then
		C=(
			[title]="복사 붙여넣기 공유"
			[ask]="Mac(호스트)과 이 OS 사이에서 복사와 붙여넣기를 함께 쓸까요?

켜면 글과 그림을 한쪽에서 복사해 다른 쪽에 붙여넣을 수 있고, 화면 크기가 창에 맞춰져요. 파일은 옮기지 않아요."
			[risk]="주의: 켜 둔 동안에는 이 OS의 프로그램이 Mac에서 복사한 내용을 비밀번호까지 읽을 수 있고, Mac도 여기서 복사한 내용을 볼 수 있어요."
			[keys]="여기서는 Ctrl+C, Ctrl+V예요. 터미널에서는 Ctrl+Shift+C, Ctrl+Shift+V예요."
			[later]="나중에 OSINT OS 메뉴의 '복사 붙여넣기 공유'에서 바꿀 수 있어요."
			[on]="켜기" [no]="나중에 (꺼진 채로)" [off]="끄기" [keep]="켜 둔 채로" [close]="닫기"
			[is_on]="지금 복사와 붙여넣기를 Mac(호스트)과 함께 쓰고 있어요."
			[now_on]="켰어요. 이제 양쪽에서 복사해 붙여넣을 수 있어요."
			[host]="안 되면 UTM에서 이 VM을 끄고 설정의 '공유'(Sharing)에서 '클립보드 공유'를 켜 주세요. 디렉터리 공유는 '없음'으로 두세요."
			[now_off]="껐어요. 이제 Mac(호스트)과 이 OS는 서로 복사한 내용을 볼 수 없어요."
			[pw]="복사 붙여넣기 공유는 비밀번호를 정한 뒤에 켤 수 있어요. 지금은 꺼진 채로 두었어요."
			[fail]="바꾸지 못했어요."
			[noport]="이 컴퓨터에는 Mac(호스트)과 이어지는 통로가 없어요.

UTM: VM을 끄고 설정의 '공유'(Sharing)에서 '클립보드 공유'를 켠 다음 다시 시작하세요. 디렉터리 공유는 '없음'으로 두세요.
virt-manager: 하드웨어 추가 > 채널 > com.redhat.spice.0 (종류 spicevmc)

VirtualBox, VMware와 VM이 아닌 컴퓨터에서는 쓸 수 없어요."
			[waiting]="켜 두었지만 VM 설정에서 꺼져 있어요."
		)
	else
		C=(
			[title]="Clipboard sharing"
			[ask]="Share copy and paste between your Mac (the host) and this OS?

You can then copy text and pictures on one side and paste them on the other, and the screen follows the size of the window. Files are not transferred."
			[risk]="Note: while it is on, programs in this OS can read what you copy on the Mac, passwords too, and the Mac sees what you copy here."
			[keys]="Here the keys are Ctrl+C and Ctrl+V; in the terminal Ctrl+Shift+C and Ctrl+Shift+V."
			[later]="You can change this later: \"Clipboard sharing\" in the OSINT OS menu."
			[on]="Turn on" [no]="Later (stays off)" [off]="Turn off" [keep]="Leave it on" [close]="Close"
			[is_on]="Copy and paste are shared with your Mac (the host)."
			[now_on]="It is on. You can now copy on one side and paste on the other."
			[host]="If it does not work: shut this VM down and turn on \"Clipboard Sharing\" under Sharing in its UTM settings. Leave directory sharing at \"None\"."
			[now_off]="It is off. Your Mac (the host) and this OS no longer see what you copy on the other side."
			[pw]="Clipboard sharing needs your own password first. It stays off for now."
			[fail]="This could not be changed."
			[noport]="This computer has no connection to a Mac (host) for the clipboard.

UTM: shut the VM down, turn on \"Clipboard Sharing\" under Sharing in its settings and start it again. Leave directory sharing at \"None\".
virt-manager: Add Hardware > Channel > com.redhat.spice.0 (type spicevmc)

Not available in VirtualBox, in VMware and on a computer that is not a VM."
			[waiting]="It is turned on here, but off in the settings of the VM."
		)
	fi
}

# clip_agent: starts the program of the session in the background (it does nothing when one runs, or when it is off)
clip_agent() { setsid -f "$CLIP_SHARE" agent </dev/null >/dev/null 2>&1 || true; }

# clip_set on|off: 0 done, 1 not (the user was told, or closed the password window). "on" asks for the password.
# In the caller's own shell, no subshell and no pipeline: without a terminal sudo remembers the password per parent
# process, and the next step of the wizard would ask again.
clip_set() {
	local out rc=0
	if [ "$1" = on ]; then
		if pending; then ask_password; fi
		if pending; then problem "${C[pw]}"; return 1; fi
		SUDO_ASKPASS="$CLIP_ASKPASS" sudo -A -v 2>/dev/null || return 1
	fi
	out="$(mktemp)" || return 1
	# shellcheck disable=SC2024 # the output file belongs to the user on purpose
	SUDO_ASKPASS="$CLIP_ASKPASS" sudo -A "$CLIP_ROOT" "$1" >"$out" 2>&1 || rc=1
	if [ "$rc" -ne 0 ]; then
		problem "${C[fail]}

$(tail -c 600 "$out")"
	elif [ "$1" = on ]; then
		clip_agent
	fi
	rm -f "$out"
	return "$rc"
}

# clip_dialog: the question. 0: something was changed.
clip_dialog() {
	if clip_enabled; then
		z --question --default-cancel --no-markup --ok-label="${C[off]}" --cancel-label="${C[keep]}" --text="${C[is_on]}

${C[risk]}

${C[keys]}

${C[host]}" || return 1
		clip_set off
	else
		z --question --default-cancel --no-markup --ok-label="${C[on]}" --cancel-label="${C[no]}" --text="${C[ask]}

${C[risk]}

${C[keys]}

${C[later]}" || return 1
		clip_set on
	fi
}
