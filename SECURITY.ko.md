# 보안 정책

영어: [SECURITY.md](SECURITY.md). 두 문서의 내용이 다르면 영어 문서를 따릅니다.

OSINT OS는 보안을 가장 먼저 생각합니다. 판단하기 어려우면 더 안전한 쪽을 기본값으로 정합니다.

## 취약점 신고하기

**보안 문제는 공개 이슈로 올리지 마세요.** GitHub의 비공개 신고를 써 주세요. 저장소의 **Security** 탭에서
**Report a vulnerability**를 누르거나 [신고 페이지](https://github.com/plyegh/osint-os/security/advisories/new)를 엽니다.

아래 내용을 적어 주세요.

- 문제가 있는 릴리스나 커밋
- 공격자가 할 수 있는 일
- 문제를 다시 일으키는 순서

3일 안에 답하는 것이 목표입니다. 고치는 기한은 [프로젝트 지침](docs/guidelines.md) 7.4에 있습니다.

| 심각도 | 목표 |
|---|---|
| Critical, 또는 실제 공격에 쓰이는 것으로 알려진 취약점(CISA KEV) | 48시간 |
| High | 7일 |
| Medium | 다음 정기 릴리스 |

고친 내용은 릴리스 설명과 GitHub 보안 권고로 알립니다. 원하지 않으시는 경우가 아니면 신고한 분의 이름을 적습니다.

**받는 범위**는 이 저장소에 있는 모든 것입니다. `osint` 엔진과 명령, OSINT Studio, AI 게이트웨이, 빌드와 릴리스 과정, OS 보안
설정, 외부 도구를 고정하고 설치하는 방식이 들어갑니다. Kali 패키지나 Maigret 같은 다른 프로젝트의 취약점은 그 프로젝트에 알려
주세요. OSINT OS에 들어 있어서 실제로 공격할 수 있다면 저희에게도 알려 주세요.

## 지원하는 버전

| 버전 | 지원 |
|---|---|
| 최신 릴리스 | 보안 수정 |
| 바로 이전 릴리스 | 새 릴리스가 나온 뒤 30일 동안 심각한 문제만 수정 |
| 더 오래된 릴리스, `main`의 중간 상태 | 지원하지 않음. 최신 버전으로 올려 주세요 |

쓰고 있는 시스템에서 `osint update`를 실행하면 서명된 Kali 업데이트를 설치하고 취약점을 요약해 보여 줍니다. 고정된 Python
라이브러리와 도구, 도구 목록은 새 릴리스에서만 바뀝니다. 설치한 시스템은
[업데이트 파일](docs/INSTALL.ko.md#5-새-버전으로-업데이트하기)이나 새 ISO로 새 릴리스가 됩니다.

## 받은 파일 확인하기

릴리스마다 해시(`SHA256SUMS`, `SHA512SUMS`), 구성 요소 목록(`*.spdx.json`, `*.cdx.json`), 패키지 목록(`*.packages`),
취약점 검사 결과(`*.grype.json`, `*.scan-summary.txt`, `*.debsecan.txt`)가 있습니다. 파일을 어디서 만들었는지는
GitHub Actions가 Sigstore로 서명한 빌드 출처 증명으로 확인합니다.

```sh
# 1. 받은 파일이 온전한지 확인합니다
sha256sum -c SHA256SUMS --ignore-missing          # Mac: shasum -a 256 -c SHA256SUMS --ignore-missing

# 2. 이 저장소가 릴리스 태그에서 만든 파일인지 확인합니다 (파일 이름과 버전을 바꾸세요)
gh attestation verify osint-os-<버전>-amd64.iso --repo plyegh/osint-os \
  --signer-workflow plyegh/osint-os/.github/workflows/build-iso.yml --source-ref refs/tags/v<버전>
```

두 명령이 모두 성공해야 합니다. 첫 번째만으로는 파일이 온전하다는 것만 알 수 있습니다. 릴리스 페이지를 바꿀 수 있는 사람은
`SHA256SUMS`도 바꿀 수 있기 때문입니다. 두 번째는 이 저장소의 정해진 빌드가 그 태그에서 만든 파일인지 서명으로 확인합니다.
하나라도 실패한 ISO는 켜지 마세요.

업데이트 파일(`osint-os-update-*.tar.gz`)에는 자체 서명이 없지만 같은 출처 증명이 있으므로 같은 명령으로 확인합니다. 설치할 때는
[설치 설명서](docs/INSTALL.ko.md#5-새-버전으로-업데이트하기)의 명령만 쓰세요. 다른 프로그램이 바꿀 수 없는 사본을 확인하고
실행합니다. 같은 커밋에서 `installer/build-update.sh <이전 릴리스의 커밋> out/`을 실행하면 누구나 똑같은 파일을 만들어 비교할 수
있습니다.

## 들어가는 소프트웨어를 믿을 수 있게 하는 방법

- **Kali 패키지**: APT가 서명을 확인합니다. Kali 서명 키의 지문과 빌드 설정의 커밋을 고정해 두었습니다.
- **Python 라이브러리**: 모두 버전과 SHA-256으로 고정합니다. 이미지를 조립할 때는 네트워크를 쓰지 않습니다. 설치된 파일은
  `osint tools verify`로 다시 확인할 수 있습니다.
- **외부 도구**: `installer/tools.lock.json`에 버전, 해시, 취약점 검토 결과를 적습니다. 도구가 제작자에게 정보를 보내는 기능과
  위험한 인자를 막는 실행 파일로 감쌉니다.
- **CI**: 액션을 커밋 해시로 고정하고 필요한 권한만 줍니다. 최신 릴리스의 구성 요소와 잠금 파일은 매일 다시 검사합니다.
- **릴리스 관문**: 고칠 수 있는 Critical이나 High 취약점이 있으면 빌드가 멈춥니다. 예외는 이유와 기한을 적고 사람이 승인해야
  하며 [exceptions.md](docs/security/exceptions.md)(영어)에 남습니다.

한계도 있습니다. 검사 도구에는 Kali 전용 자료가 없습니다. Debian에서 온 패키지는 Debian의 자료와 비교하고, Kali에만 있는
패키지는 Kali의 업데이트에 의존합니다.
