# OSINT OS 설치 설명서

영어: [INSTALL.md](INSTALL.md)

가상 머신에 설치하는 방법입니다. ISO로 켜서 설치하지 않고 써 볼 수도 있고, 가상 디스크에 설치할 수도 있습니다.

## 1. 내려받고 확인하기

[릴리스 페이지](https://github.com/plyegh/osint-os/releases)에서 내 컴퓨터에 맞는 ISO와 `SHA256SUMS`를 받습니다.

| 컴퓨터 | 파일 |
|---|---|
| Apple Silicon Mac (M1 이후) | `osint-os-<버전>-arm64.iso` |
| Intel, AMD PC와 Intel Mac | `osint-os-<버전>-amd64.iso` |

받은 폴더의 터미널에서 확인합니다. 결과가 `OK`가 아니면 쓰지 마세요.

```sh
shasum -a 256 -c SHA256SUMS --ignore-missing
```

리눅스에서는 `sha256sum -c SHA256SUMS --ignore-missing`을 씁니다. 윈도우에서는 PowerShell의 `Get-FileHash 파일이름 -Algorithm SHA256` 결과를 `SHA256SUMS`와 비교합니다.

해시는 파일이 온전히 도착했는지 보여 줍니다. 누가 만들었는지는 빌드 출처 증명으로 확인합니다. GitHub의 [`gh` 프로그램](https://cli.github.com)에 로그인한 뒤, 파일 이름과 버전을 바꿔 실행합니다.

```sh
gh attestation verify osint-os-<버전>-arm64.iso --repo plyegh/osint-os \
  --signer-workflow plyegh/osint-os/.github/workflows/build-iso.yml --source-ref refs/tags/v<버전>
```

## 2. 가상 머신 만들기

| 설정 | 값 |
|---|---|
| 종류 | Linux, Debian 64비트 |
| CPU, 메모리 | 2개 이상, 4GB 이상 (AI까지 쓰면 8GB) |
| 디스크 | 새로 만든 빈 디스크 30GB 이상 |
| 펌웨어 | BIOS와 UEFI 모두 됩니다. arm64는 UEFI만 됩니다. Secure Boot는 끕니다 |
| 네트워크 | **NAT** (브리지 아님) |
| 공유 폴더, 끌어 놓기 | **끄기** |
| 클립보드 공유 | UTM과 virt-manager에서는 선택 ([아래](#내-컴퓨터와-복사-붙여넣기)), 나머지는 **끄기** |

### Mac의 UTM

1. **+**, **Virtualize**, **Linux** 순서로 고릅니다. Emulate가 아닙니다.
2. **Use Apple Virtualization**은 끄고, arm64 ISO를 Boot ISO Image로 고릅니다.
3. 메모리 4096MB 이상(AI까지 쓰면 8192MB), CPU 4개, 저장 공간 40GB로 정합니다.
4. 공유 폴더는 고르지 않습니다.
5. 시작하기 전에 설정에서 Network를 **Shared Network**로 바꿉니다. Sharing의 디렉터리 공유는 **없음**으로 둡니다.
6. Mac과 복사해서 붙여넣고 싶으면 Sharing의 클립보드 공유를 **켭니다** ([아래](#내-컴퓨터와-복사-붙여넣기)). 아니면 끕니다.

### VirtualBox

1. **New**를 누르고 이름을 `OSINT OS`로, ISO Image를 받은 ISO로 정합니다. 종류는 Linux, Debian (64-bit)입니다.
2. **무인 설치 건너뛰기(Skip Unattended Installation)**를 고릅니다. VirtualBox의 무인 설치는 이 ISO를 설치하지 못합니다.
3. 메모리 4096MB, CPU 2개, 디스크 30GB로 정하고 마칩니다.
4. 터미널에서 클립보드 공유와 끌어 놓기를 끕니다.

   ```sh
   VBoxManage modifyvm "OSINT OS" --clipboard-mode disabled --drag-and-drop disabled
   ```

게스트 확장은 필요 없습니다. 커널이 잠겨 있어서 설치해도 작동하지 않습니다.

### VMware Workstation, Fusion

1. 새 가상 머신을 만들고 **I will install the operating system later**를 고릅니다.
2. 종류는 Linux, Debian 12.x 64-bit로, 디스크는 30GB로 정합니다.
3. **Customize Hardware**에서 CD/DVD를 받은 ISO로, Network를 NAT로 정합니다.
4. 가상 머신의 `.vmx` 파일에 아래 네 줄을 넣습니다.

   ```
   isolation.tools.copy.disable = "TRUE"
   isolation.tools.paste.disable = "TRUE"
   isolation.tools.dnd.disable = "TRUE"
   isolation.tools.hgfs.disable = "TRUE"
   ```

### QEMU, KVM

```sh
qemu-img create -f qcow2 osint-os.qcow2 30G
qemu-system-x86_64 -enable-kvm -m 4096 -smp 2 -drive file=osint-os.qcow2,if=virtio \
  -cdrom osint-os-<버전>-amd64.iso -boot d -nic user,model=virtio-net-pci -vga virtio
```

virt-manager에서는 네트워크를 NAT로 두고 공유 폴더를 넣지 않습니다. 내 컴퓨터와 복사해서 붙여넣으려면 **하드웨어 추가 > 채널**에서 `com.redhat.spice.0`(종류 `spicevmc`)을 넣습니다. 이 채널이 없으면 쓸 수 없습니다.

### 내 컴퓨터와 복사, 붙여넣기

UTM과 virt-manager에서 쓸 수 있습니다. 두 곳에서 켜야 합니다.

1. VM을 끈 상태에서 VM 설정: UTM은 **Sharing > 클립보드 공유**를 켭니다. 디렉터리 공유는 **없음**으로 둡니다.
2. OSINT OS: 처음 로그인하면 설정 창이 물어봅니다. 나중에는 메뉴 **OSINT OS > 복사 붙여넣기 공유**에서 바꿉니다. 켤 때는 비밀번호가 필요하고 끌 때는 필요 없습니다. 바로 적용되고, 다시 시작해도 그대로입니다. 라이브로 실행하면 끌 때 잊어버립니다.

Mac에서는 Cmd+C, Cmd+V, OSINT OS에서는 Ctrl+C, Ctrl+V입니다. 터미널에서는 Ctrl+Shift+C, Ctrl+Shift+V입니다. 글과 그림이 양쪽으로 가고, 파일은 가지 않습니다.

켜 둔 동안에는 OSINT OS의 프로그램이 Mac에서 복사한 내용을 비밀번호까지 읽을 수 있고, Mac도 여기서 복사한 내용을 볼 수 있습니다. 믿을 수 없는 파일을 열 때처럼 이것이 문제가 되는 일을 할 때는 끄세요.

1.0.1 이하에서 `spice-vdagent`를 직접 설치했다면 1.1.0으로 업데이트한 뒤에는 **꺼진 상태**가 됩니다. 메뉴에서 켜세요.

## 3. 설치하기

1. 부팅 메뉴에서 **Install OSINT OS (easy: encrypted disk, 3 questions)**를 고릅니다. 설치 화면은 영어입니다.
2. 사용자 `osint`의 **비밀번호**를 두 번 입력합니다. 12자 이상으로 정하세요.
3. **디스크 암호**를 두 번 입력합니다. 켤 때마다 필요합니다. **잊으면 자료를 되살릴 수 없습니다.**
4. 디스크를 지워도 되는지 물으면 가상 디스크인지 보고 **Yes**를 고릅니다.
5. 5분에서 15분쯤 기다리면 다시 시작합니다. 설치 메뉴가 또 나오면 가상 머신에서 ISO를 빼세요.
6. 디스크 암호를 입력하고 `osint`로 로그인합니다.

설치하는 동안 인터넷에서 아무것도 받지 않습니다. 묻지 않고 정하는 것은 다음과 같습니다.

- 화면은 영어, 키보드는 미국식, 시계는 UTC, 컴퓨터 이름은 `osint`입니다. 한국어는 처음 켰을 때 고릅니다.
- 사용자 `osint`를 만듭니다. 관리자 권한은 비밀번호를 입력해야 쓸 수 있고, root 계정은 쓰지 않습니다.
- 첫 번째 디스크 전체를 암호화해서 씁니다. 설치에 쓰는 USB는 지우지 않습니다.
- 라이브와 같은 보안 설정을 켜고, 업데이트는 서명된 Kali 공식 주소에서만 받습니다.

디스크를 나누는 방법이나 언어를 직접 고르려면 **Start installer (manual)**을 고릅니다. 사용자 이름은 `osint`로 두세요. 네트워크와 AI 기능이 그 이름에 맞춰져 있습니다.

## 4. 처음 켰을 때

처음 설정 창이 언어와 연결 방식을 묻고, 끝나면 OSINT Studio가 열립니다. UTM과 virt-manager에서는 복사 붙여넣기를 함께 쓸지도 묻습니다. 사용법은 메뉴의 **사용 설명서**에 있습니다. Studio의 **설정**에서 **정보**를 눌러도 볼 수 있습니다.

한국어를 고르면 **오른쪽 Alt**(Mac은 오른쪽 Option), 한/영 키, **Shift+Space**로 한글과 영어를 바꿉니다. Mac의 Caps Lock이나 지구본 키로는 바뀌지 않습니다.

터미널에서는 이렇게 시작합니다.

```sh
osint doctor                                # 시스템 점검
osint case new demo --scope example.com     # 케이스 만들기
osint run example.com                       # 공개된 출처에서 조사
osint report --lang ko                      # 보고서 만들기
```

AI를 쓰려면 Studio에서 케이스를 열고 **AI**를 눌러 Claude Code나 Codex를 고르세요. 터미널에서는 `osint ai claude`입니다. 처음 시작할 때 내려받습니다. Claude Code는 유료 요금제나 Anthropic Console 계정이 있어야 하고, 두 프로그램 모두 **Tor 전용**에서는 쓸 수 없습니다. 자세한 내용은 [케이스에서 AI 쓰기](AI.ko.md)에 있습니다.

설치한 시스템은 매일 보안 업데이트를 확인합니다. 메뉴의 **업데이트**나 `osint update`로 설치하고, `osint update --check`로 미리 볼 수 있습니다. `osint security`는 설치된 패키지의 알려진 취약점을 급한 순서로 보여 줍니다.

설치하지 않고 **Live system**으로 켜면 사용자 `osint`의 비밀번호는 `osint`입니다. 컴퓨터를 끄면 케이스가 모두 사라집니다. 비밀번호를 직접 정하기 전에는 관리자 권한을 쓸 수 없습니다.

## 5. 새 버전으로 업데이트하기

케이스, 설정, API 키는 그대로 남습니다. 업데이트 파일은 만들 때 기준으로 삼은 버전 하나에서만 쓸 수 있습니다. 1.7.0 파일의 기준은 1.6.0, 1.5.0, 1.4.0, 1.3.0, 1.2.0, 1.1.0, 1.0.1 중 하나이고, 릴리스 페이지에 적혀 있습니다. 기준이 더 오래된 버전이면 그 사이 버전에서 바뀐 내용도 들어 있어서 하나씩 설치하지 않습니다. 다른 버전에서 실행하면 아무것도 바꾸지 않고 멈추면서 어떤 버전이 필요한지 알려 줍니다. 더 오래된 버전이라면 파일을 차례로 설치합니다.

1. 가능하면 가상 머신의 스냅샷을 만듭니다.
2. 가상 머신 안에서 릴리스 페이지의 `osint-os-update-1.7.0.tar.gz`를 받고, 그 페이지에 적힌 SHA-256을 복사합니다.
3. OSINT Studio를 닫습니다. 0.3.0에서 올릴 때는 연결 방식이 **직접 연결**이어야 합니다.
4. 터미널에서 아래 명령 전체를 한 번에 실행합니다. 맨 끝은 복사한 SHA-256으로 바꿉니다.

   ```sh
   sudo bash -c 'set -eu; d=$(mktemp -d /root/osint-update.XXXXXX); trap "rm -rf $d" EXIT; cp -- "$1" "$d/b.tgz"; echo "$2  $d/b.tgz" | sha256sum -c --quiet -; tar -C "$d" --no-same-owner -xzf "$d/b.tgz"; bash "$d"/osint-os-update-*/apply.sh ${3:-}' update ~/Downloads/osint-os-update-1.7.0.tar.gz PUT-THE-PUBLISHED-SHA256-HERE
   ```

   맨 끝에 ` --check`를 붙이면 바뀔 내용만 보여 주고 아무것도 바꾸지 않습니다.

5. 다시 시작합니다. `osint --version`이 새 버전을, `osint doctor`가 시스템 상태를 보여 줍니다.

명령이 긴 이유는 파일을 관리자만 바꿀 수 있는 폴더로 옮긴 다음 거기서 해시를 확인하고 실행하기 때문입니다. 홈 폴더에서 풀면 확인한 뒤에 다른 프로그램이 파일을 바꿔치기할 수 있습니다.

업데이트는 이렇게 진행됩니다.

- 필요한 새 패키지는 서명된 Kali 저장소에서 받습니다. 1.1.0으로 업데이트할 때는 작은 패키지 몇 개를 받으므로 네트워크가 필요합니다. 1.0.1에서 그 뒤의 버전으로 바로 올릴 때도 같습니다. 새 패키지가 없는 업데이트는 네트워크가 없어도 됩니다.
- 직접 고친 `/etc`의 설정 파일은 그대로 두고, 새 버전을 옆에 `*.dpkg-dist`로 놓습니다.
- 더 쓰지 않는 패키지는 지웁니다. 직접 설치한 프로그램까지 지워야 한다면 아무것도 바꾸지 않고 멈춥니다. 사용 중이라 남겨 둔 프로그램은 `/var/lib/osint-os/kept-packages`에 적습니다.
- 버전을 고정해 둔 패키지는 건드리지 않습니다.
- 빈 공간이 1.2GB쯤 필요합니다. 부족하면 시작하기 전에 알려 줍니다.
- 중간에 실패하면 이전 버전으로 되돌립니다. 전원이 꺼졌다면 켠 뒤 같은 명령을 다시 실행하세요. 디스크가 가득 차서 되돌리지 못했다고 나오면, 공간을 비우고 다시 실행합니다. 끝날 때까지 받은 파일을 지우지 마세요.

아래 경우에는 업데이트 파일이 아니라 새 ISO를 씁니다.

- 라이브로 실행 중일 때
- 업데이트가 Kali의 Python 버전이 바뀌었다며 멈출 때
- AI 명령줄 프로그램(Claude Code, Codex)을 새 버전으로 바꿀 때

## 6. 알아 둘 점

- 1.0.1의 ISO에는 Mozilla의 보안 수정이 들어간 Firefox ESR 153.9가 있습니다. 이전 버전에서 업데이트한 시스템은 Kali에 153.9가 들어올 때까지 기존 Firefox를 씁니다. 들어오면 매일 하는 업데이트 확인에 나타납니다. 그때까지 낯선 사이트는 가상 머신 안에서만 여세요.
- 업데이트 파일에는 자체 전자 서명이 없습니다. SHA-256을 꼭 비교하고, `gh`가 있는 컴퓨터에서 1번의 출처 확인도 하세요.

## 이 설명서를 시험하는 방법

릴리스 전에 `verify/install-test.sh ISO`가 3번의 순서대로 빈 가상 디스크에 설치하고, 설치한 시스템을 켜서 디스크 암호를 풀고, 자동 점검과 `osint` 명령을 실행합니다.
