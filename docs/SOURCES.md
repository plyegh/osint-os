# Source code of a release

[한국어](#한국어)

This image contains free software under the GPL, LGPL and other licences. Every release from 1.0.1 on has the source code beside the ISO files:

| File | What it is |
|---|---|
| `osint-os-<version>-sources-01.tar`, `-02.tar`, ... | the source packages of both ISO files (together about 6 GB) |
| `osint-os-<version>-sources.index.tsv` | which source is in which file, with version, size and SHA-256 |
| `osint-os-<version>-<architecture>.sources.tsv` | which program on the ISO comes from which source |

The source of OSINT OS itself is the tag of the release in this repository.

**What is in them.** The sources of all installed packages, of the installer and its packages, of the boot loaders, and
of what was compiled into them (`Built-Using`, `Static-Built-Using`), as Kali publishes them, or as Debian does when Kali has replaced a version
meanwhile (the index then says `snapshot.debian.org`); and the source archives of
the Python packages in `/opt/osint-os`, from PyPI. The packages with the processor microcode from Intel and AMD are
there too, but they are not free software and contain no source of the microcode.

**What is not in them.** The build stops when a source is missing, unless a person has approved an exception in
[source-exceptions.txt](../installer/release/source-exceptions.txt). The index then says `NOT INCLUDED` and why.
Two Python packages, `c2pa-python` and `curl-cffi`, bring a compiled library from another project. PyPI has only the
source of the Python part; the library comes from [c2pa-rs](https://github.com/contentauth/c2pa-rs) (MIT or Apache-2.0)
and [curl-impersonate](https://github.com/lexiforest/curl-impersonate) (MIT).

**How long.** For as long as we offer the image: they are on the same page and go only together with it.

**Licences.** On the system: `/usr/share/doc/*/copyright` and `/usr/share/osint-os/LICENSES`.

**Find and unpack one**, here bash:

```sh
grep ^bash osint-os-*-sources.index.tsv                 # the fifth column is the file you need
sha256sum -c SHA256SUMS --ignore-missing
tar -xf osint-os-<version>-sources-03.tar --wildcards '*/bash_*'
dpkg-source -x osint-os-<version>-sources/bash_*/*.dsc  # on Debian or Kali
```

**How it is made.** [sources.py](../installer/release/sources.py) checks the signature of Kali's source index with the
key pinned in this repository, and each file with its SHA-256 in that index.

## 한국어

이 이미지에는 GPL, LGPL 등의 라이선스를 따르는 자유 소프트웨어가 들어 있습니다. 1.0.1부터 모든 릴리스에는 ISO 파일과 함께 소스 코드가 있습니다.

| 파일 | 내용 |
|---|---|
| `osint-os-<버전>-sources-01.tar`, `-02.tar`, ... | 두 ISO 파일의 소스 패키지 (모두 합쳐 약 6GB) |
| `osint-os-<버전>-sources.index.tsv` | 어떤 소스가 어느 파일에 있는지, 버전, 크기, SHA-256 |
| `osint-os-<버전>-<아키텍처>.sources.tsv` | ISO의 프로그램이 어떤 소스에서 나왔는지 |

OSINT OS 자체의 소스는 이 저장소에서 해당 릴리스의 태그입니다.

**들어 있는 것.** 설치된 모든 패키지, 설치 프로그램과 그 패키지, 부트로더, 그리고 그 안에 함께 컴파일된 것(`Built-Using`, `Static-Built-Using`)의 소스를 Kali가 공개한 그대로 담습니다. 그사이 Kali에서 바뀐 버전은 Debian의 보관소에서 가져오며, 목록에 `snapshot.debian.org`라고 적습니다. `/opt/osint-os`에 있는 Python 패키지의 소스는 PyPI에서 가져옵니다. Intel과 AMD의 프로세서 마이크로코드 패키지도 있지만, 자유 소프트웨어가 아니며 마이크로코드의 소스는 들어 있지 않습니다.

**들어 있지 않은 것.** 소스가 하나라도 없으면 빌드가 멈춥니다. 사람이 [source-exceptions.txt](../installer/release/source-exceptions.txt)에서 예외를 승인한 경우만 다릅니다. 그때는 목록에 `NOT INCLUDED`와 이유가 적힙니다. Python 패키지 `c2pa-python`과 `curl-cffi`에는 다른 프로젝트가 컴파일한 라이브러리가 들어 있습니다. PyPI에는 Python 부분의 소스만 있고, 라이브러리의 소스는 [c2pa-rs](https://github.com/contentauth/c2pa-rs)(MIT 또는 Apache-2.0)와 [curl-impersonate](https://github.com/lexiforest/curl-impersonate)(MIT)에 있습니다.

**보관 기간.** 이미지를 제공하는 동안 보관합니다. 같은 페이지에 있고, 지울 때는 이미지와 함께 지웁니다.

**라이선스.** 시스템의 `/usr/share/doc/*/copyright`와 `/usr/share/osint-os/LICENSES`에 있습니다.

소스를 찾아 푸는 명령은 위의 영어 부분에 있습니다.
