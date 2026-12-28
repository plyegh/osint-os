# OSINT OS 설치 설명서

가상 머신에 설치하는 방법입니다. 자세한 설정과 업데이트 과정의 설명은 영어 설명서(INSTALL.md)에 있습니다.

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
| 네트워크 | **NAT** (브리지 아님) |
| 공유 폴더, 클립보드 공유 | **끄기** |

### Mac의 UTM

1. **+**, **Virtualize**, **Linux** 순서로 고릅니다. Emulate가 아닙니다.
2. **Use Apple Virtualization**은 끄고, arm64 ISO를 Boot ISO Image로 고릅니다.
3. 메모리 4096MB 이상, CPU 4개, 저장 공간 40GB로 정합니다.
4. 공유 폴더는 고르지 않습니다.
5. 시작하기 전에 설정에서 Network를 **Shared Network**로, Sharing의 클립보드 공유를 끔으로 바꿉니다.

### VirtualBox

새로 만들 때 **무인 설치 건너뛰기(Skip Unattended Installation)**를 고릅니다. 게스트 확장은 필요 없습니다.

## 3. 설치하기

1. 부팅 메뉴에서 **Install OSINT OS (easy: encrypted disk, 3 questions)**를 고릅니다. 설치 화면은 영어입니다.
2. 사용자 `osint`의 **비밀번호**를 두 번 입력합니다. 12자 이상으로 정하세요.
3. **디스크 암호**를 두 번 입력합니다. 켤 때마다 필요합니다. **잊으면 자료를 되살릴 수 없습니다.**
4. 디스크를 지워도 되는지 물으면 가상 디스크인지 보고 **Yes**를 고릅니다.
5. 5분에서 15분쯤 기다리면 다시 시작합니다. 설치 메뉴가 또 나오면 가상 머신에서 ISO를 빼세요.
6. 디스크 암호를 입력하고 `osint`로 로그인합니다.

설치하는 동안 인터넷에서 아무것도 받지 않습니다.

## 4. 처음 켰을 때

처음 설정 창이 언어와 연결 방식을 묻고, 끝나면 OSINT Studio가 열립니다. 한국어를 고르면 한글 입력도 켜집니다. 사용법은 메뉴의 **사용 설명서**에 있습니다.

설치하지 않고 **Live system**으로 켜면 사용자 `osint`의 비밀번호는 `osint`입니다. 컴퓨터를 끄면 케이스가 모두 사라집니다.

## 5. 새 버전으로 업데이트하기

케이스, 설정, API 키는 그대로 남습니다. 업데이트 파일 하나는 바로 다음 버전으로만 올립니다. 1.0.1 파일은 1.0.0에서만 쓸 수 있습니다.

1. 가능하면 가상 머신의 스냅샷을 만듭니다.
2. 가상 머신 안에서 릴리스 페이지의 `osint-os-update-1.0.1.tar.gz`를 받고, 그 페이지에 적힌 SHA-256을 복사합니다.
3. OSINT Studio를 닫습니다.
4. 터미널에서 아래 명령 전체를 한 번에 실행합니다. 맨 끝은 복사한 SHA-256으로 바꿉니다.

   ```sh
   sudo bash -c 'set -eu; d=$(mktemp -d /root/osint-update.XXXXXX); trap "rm -rf $d" EXIT; cp -- "$1" "$d/b.tgz"; echo "$2  $d/b.tgz" | sha256sum -c --quiet -; tar -C "$d" --no-same-owner -xzf "$d/b.tgz"; bash "$d"/osint-os-update-*/apply.sh ${3:-}' update ~/Downloads/osint-os-update-1.0.1.tar.gz PUT-THE-PUBLISHED-SHA256-HERE
   ```

5. 다시 시작합니다. `osint --version`이 새 버전을, `osint doctor`가 시스템 상태를 보여 줍니다.

중간에 실패하면 이전 버전으로 되돌아갑니다. 전원이 꺼졌다면 켠 뒤 같은 명령을 다시 실행하세요. AI 명령줄 프로그램(Claude Code, Codex)의 새 버전은 업데이트 파일이 아니라 새 ISO로만 들어옵니다.

## 6. 알아 둘 점

- 1.0.1의 ISO에는 Mozilla의 보안 수정이 들어간 Firefox ESR 153.9가 있습니다. 이전 버전에서 업데이트한 시스템은 Kali에 153.9가 들어올 때까지 기존 Firefox를 씁니다. 들어오면 매일 하는 업데이트 확인에 나타납니다. 그때까지 낯선 사이트는 가상 머신 안에서만 여세요.
- 업데이트 파일에는 자체 전자 서명이 없습니다. SHA-256을 꼭 비교하고, `gh`가 있는 컴퓨터에서 1번의 출처 확인도 하세요.
