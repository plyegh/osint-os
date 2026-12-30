<div align="center">

<img src="os/overlay/includes.chroot/usr/share/osint-os/branding/icon-studio-256.png" width="112" alt="">

# OSINT OS

**공개된 정보로 조사할 때 쓰는, 보안을 강화한 가상 머신용 리눅스입니다.**

[내려받기](https://github.com/plyegh/osint-os/releases) ·
[설치 설명서](docs/INSTALL.ko.md) ·
[사용 설명서](docs/GUIDE.ko.md) ·
[변경 내용](CHANGELOG.ko.md) ·
[보안](SECURITY.ko.md) ·
[English](README.md)

</div>

![OSINT Studio의 시작 화면: 사진, 사용자명, 웹사이트처럼 가진 것을 고릅니다](docs/design/screenshots/start-ko.png)

OSINT OS는 Kali Linux를 바탕으로 만들었습니다. 링크나 이름, 주소를 붙여 넣거나 파일을 추가하면 공개된 출처를
찾아보고, 근거를 보관하고, 보고서로 정리하도록 돕습니다. 원하면 열어 둔 케이스 옆에서 Claude Code나 Codex가 함께 조사합니다.

## 들어 있는 것

| | |
|---|---|
| **OSINT Studio** | 케이스, 핵심 발견, 관계도, 지도, 단계별 가이드, 보고서를 한곳에서 쓰는 앱입니다. 한국어와 영어를 지원합니다. |
| **`osint` 명령** | 같은 기능을 터미널에서 씁니다. 예: `osint run --case demo example.com` ([명령 목록](docs/COMMANDS.ko.md)) |
| **도구** | Maigret, theHarvester, ExifTool 등을 검사한 버전으로 고정해 넣었습니다. 도구 약 1,960개를 찾아볼 수 있는 목록도 있습니다. |
| **AI (선택)** | 내 계정으로 쓰는 Claude Code나 Codex가 사용자 이름, 쇼핑몰, 사진을 공개된 페이지에서 따라가고, 결론과 출처를 케이스에 적습니다. 웹페이지는 허용한 케이스에서만 열고, 스캔은 언제나 사용자가 승인해야 합니다. ([시작하는 방법](docs/AI.ko.md)) |

![케이스의 관계도: 도메인과 주소가 어떻게 이어지는지 보여 줍니다](docs/design/screenshots/graph-ko.png)

## 시작하기

1. [릴리스](https://github.com/plyegh/osint-os/releases)에서 내 컴퓨터에 맞는 ISO와 `SHA256SUMS`를 **내려받습니다**.

   | 컴퓨터 | 파일 |
   |---|---|
   | Apple Silicon Mac (M1 이후) | `osint-os-<버전>-arm64.iso` |
   | Intel, AMD PC와 Intel Mac | `osint-os-<버전>-amd64.iso` |

2. 받은 파일을 **확인합니다**. 결과가 `OK`일 때만 쓰세요.

   ```sh
   shasum -a 256 -c SHA256SUMS --ignore-missing   # Mac
   sha256sum -c SHA256SUMS --ignore-missing       # Linux
   ```

   파일이 온전하다는 뜻입니다. [누가 만들었는지 확인하는 방법](SECURITY.ko.md#받은-파일-확인하기)

3. **가상 머신을 만듭니다**. Debian 64비트, CPU 2개, 메모리 4GB(AI까지 쓰면 8GB), 디스크 30GB, 네트워크는 **NAT**로 정합니다.
4. **ISO로 켜고** 하나를 고릅니다.
   - **Install OSINT OS (easy)**: 질문 세 개에 답하면 암호화된 디스크에 설치됩니다.
   - **Live system**: 설치하지 않고 써 봅니다. 사용자와 비밀번호는 `osint`이고, 끄면 모두 사라집니다.

UTM, VirtualBox, VMware, QEMU에서 하는 방법과 새 ISO 없이 업데이트하는 방법은 [설치 설명서](docs/INSTALL.ko.md)에 있습니다.

## 기본값이 안전합니다

- **조용합니다.** 기본 조사는 대상이 아니라 공개된 출처에 물어봅니다. 대상에 접속하거나 스캔하는 일은 따로 허락해야 합니다.
- **닫혀 있습니다.** 방화벽과 AppArmor, 강화한 커널을 쓰고, 네트워크에서 접속을 기다리는 서비스가 없습니다.
- **확인할 수 있습니다.** 릴리스마다 해시, 구성 요소 목록, 취약점 검사 결과, 빌드 출처 증명이 함께 나옵니다.
- **모으지 않습니다.** 이 프로젝트는 서버를 운영하지 않고 아무것도 수집하지 않습니다. [밖으로 나가는 것](docs/PRIVACY.ko.md)
- **하지 않는 일이 분명합니다.** 유출 자료 조회, 얼굴 인식, 남의 계정 로그인은 하지 않습니다.

> [!NOTE]
> 연결 방식이 **Tor**이면 Studio와 `osint` 명령만 Tor를 거칩니다. Firefox는 내 IP 주소를 그대로 보여 줍니다.
> Firefox까지 막으려면 **Tor 전용**을 고르세요. ([상대가 무엇을 볼 수 있나](docs/GUIDE.ko.md#3-상대가-무엇을-볼-수-있나))

자세히: [보호 기능](docs/PROTECTION.ko.md) · [취약점 신고](SECURITY.ko.md#취약점-신고하기)

## 책임 있게 쓰세요

공개된 정보로 적법한 일을 할 때만, 점검해도 되는 시스템에만 쓰세요. 공개된 정보라도 마음대로 써도 되는 것은 아닙니다.
개인정보 보호법, 스토킹처벌법, 정보통신망법과 각 사이트의 약관이 사용자에게 적용됩니다. 결과는 틀리거나 다른 사람의
것일 수 있습니다. 자세히: [책임 있는 사용](docs/RESPONSIBLE_USE.ko.md)

## 개발자용

ISO는 Kali나 Kali 컨테이너에서 만듭니다.

```sh
sudo apt install live-build debootstrap git gnupg xorriso squashfs-tools python3 python3-venv
sudo ./os/build.sh                         # ISO 만들기
./verify/boot-test.sh out/osint-os-*.iso   # QEMU로 켜서 점검하기
```

앱만 고칠 때는 이렇게 준비합니다. 테스트는 네트워크가 없어도 됩니다.

```sh
cd tools && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q tests
```

더 보기: [빌드와 테스트](docs/BUILD.ko.md) · [프로젝트 지침](docs/guidelines.md) · [설계 계약](docs/contracts) (영어) · [버전별 설계](docs/releases) (영어)

## 만든 바탕과 라이선스

OSINT OS는 [GPL-3.0-or-later](LICENSE)로 공개한 자유 소프트웨어입니다. 도구 목록은 cipher387의
[OSINT stuff tool collection](https://github.com/cipher387/osint_stuff_tool_collection)에서 가져왔습니다
([고지](data/catalog/NOTICE.md)). 시스템은 Kali Linux와 Debian을 바탕으로 합니다. Maigret, theHarvester, ExifTool,
yt-dlp를 비롯한 도구를 만든 분들께 감사드립니다. 도구는 각자의 라이선스를 따릅니다. Trace Labs OSINT VM과
Tsurugi Linux에서 아이디어를 얻었습니다. [릴리스에 들어 있는 모든 것의 소스 코드](docs/SOURCES.md#한국어)는 릴리스
페이지에 있습니다.

OSINT OS는 독립 프로젝트입니다. OffSec(Kali Linux), Debian 프로젝트, Mozilla, Anthropic, OpenAI, xAI가 만들거나
지원하거나 보증하지 않습니다. KALI LINUX ™는 OffSec의 상표입니다. Debian, Firefox, Claude, Codex 등의 이름은 각
소유자의 것입니다. OSINT OS의 문제는 Kali가 아니라 이곳에 알려 주세요.
