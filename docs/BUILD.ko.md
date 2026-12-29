# 빌드와 테스트

영어: [BUILD.md](BUILD.md)

## ISO 만들기

Kali나 Kali 컨테이너에서 관리자 권한으로 실행합니다.

```sh
sudo apt install live-build debootstrap git gnupg xorriso squashfs-tools python3 python3-venv
sudo ./os/build.sh                         # out/osint-os-<버전>-amd64.iso와 패키지 목록, 해시를 만듭니다
./verify/boot-test.sh out/osint-os-*.iso   # QEMU로 켜서 자동 점검 결과를 읽습니다
```

`os/build.sh`는 먼저 `installer/stage-payload.sh`로 앱을 준비합니다. 앱은 같은 소스에서 언제나 같은 파일로 만들어지고,
PyPI에서 받는 라이브러리는 해시로 확인합니다. 그다음 빌드 훅 `0500-osint-os-install`이 네트워크 없이 이미지 안에 앱을 설치합니다.

릴리스는 [build-iso.yml](../.github/workflows/build-iso.yml)이 공식 Kali 컨테이너에서 만듭니다. 컨테이너는 다이제스트로 고정해 둡니다.

## ISO 점검하기

| 명령 | 하는 일 |
|---|---|
| `verify/boot-test.sh ISO` | 라이브 시스템을 켜고 자동 점검 결과를 읽습니다 |
| `verify/run-all.sh ISO` | 파일 검사, 부팅 메뉴, 자동 점검까지 라이브 시스템 전체를 확인합니다 |
| `verify/install-test.sh ISO` | 빈 가상 디스크에 새로 설치하고, 설치한 시스템을 켜서 확인합니다 |

## 앱 개발하기

```sh
cd tools && python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/pytest -q tests                  # 네트워크가 없어도 됩니다
```

Studio의 화면 코드는 `gui/`에 있습니다. 고친 뒤에는 `gui/`에서 `npx vite build`를 실행하고 결과도 함께 커밋하세요.
CI가 커밋된 파일과 새로 만든 파일이 같은지 비교합니다.

## 고정한 의존성 바꾸기

1. `installer/update-locks.sh`로 잠금 파일을 새로 만듭니다.
2. `installer/audit-locks.sh`와 `python3 installer/check-tools-lock.py`로 검사합니다.
3. 바꾼 내용을 [deps.lock.md](security/deps.lock.md)에 적습니다.

심각도가 Critical이나 High이고 수정본이 나와 있는 취약점이 있으면 병합할 수 없습니다.

## 기여할 때

규칙은 [CLAUDE.md](../CLAUDE.md)(영어)와 [프로젝트 지침](guidelines.md)에 있습니다. 취약점은 공개 이슈로 올리지 말고
[보안 정책](../SECURITY.ko.md#취약점-신고하기)의 방법으로 알려 주세요.
