# OSINT OS 프로젝트 지침 (v0.5, 2026-12-09)

> 모든 에이전트는 작업 전에 이 문서와 cipher387 README(https://github.com/cipher387/osint_stuff_tool_collection)를 확인한다.

> **v0.5 변경 (2026-12-09)** — 사용자 요청: "숨은 도구 발굴, OS 검증팀·디자인팀 추가, ISO 산출물, 보안 최우선"
> 1. **산출물 우선순위 변경**: 1차 산출물은 **라이브 ISO**(`kali-live` live-build, Kali 공식 `live-build-config`를 커밋 고정으로 확장). OVA(`kali-vm`)는 후순위.
> 2. **역할 14개**: ⑬ OS 검증팀(QEMU BIOS/UEFI 부팅, 셀프테스트, 리스닝 포트·하드닝 회귀), ⑭ 디자인팀(UI/UX 토큰, Blender 3D 렌더 에셋). 역할↔디렉터리는 `CLAUDE.md` 표가 기준.
> 3. **Python 패키지 단일화**: `tools/osint_os/{core,catalog,modules/{infra,person,media},ai,studio}` (역할 경계는 그대로, 디렉터리만 패키지 구조로 정리).
> 4. **GUI 셸**: pywebview 대신 **Debian 패키지 `python3-gi` + WebKitGTK 직접 사용**(pywebview의 Linux 백엔드와 동일 엔진, 서드파티 의존성 0, 내비게이션 정책·개발자도구 차단을 직접 통제).
> 5. **수집 레벨 3단계**: `passive`(제3자 소스만) / `direct`(대상에 일반 요청, 스캔 없음) / `active`(스캔·브루트포스: `--active` + 케이스 scope + AI는 사람 승인).
> 6. **펌웨어·RDP·호스트 에이전트 제외**: VM 우선이므로 `kali-linux-firmware`, `xrdp`, `qemu-guest-agent`, `hyperv-daemons` 미포함(이미지 크기·공격 표면 축소). `spice-vdagent`도 1.0.1까지는 뺐지만 **사용자 요청으로 변경 (2026-12-29)**: 1.1.0부터 이미지에 넣되 **꺼진 채로** 두고, 켤지는 첫 부팅 마법사가 묻는다(8.2).
> 7. **신뢰 앵커**: Kali 아카이브 키 지문 `827C8569F2518CC677FECA1AED65462EC8D5E4C5` 고정, `live-build-config` 커밋 고정.

## 1. 목표
- cipher387 컬렉션(약 1,955개 링크, 47개 카테고리, GPL-3.0)을 기반으로 한 **자체 OSINT 도구** + 그 도구를 중심으로 한 **OSINT 전용 Linux 배포판**
- **최종 목표는 GUI 중심 OS** (CLI는 엔진·자동화용으로 유지)
- **AI 에이전트(Claude / Codex / Grok / 로컬 LLM) 연동이 OS에 기본 내장**
- GitHub에 공개 (빌드 스크립트 + 서명된 릴리스)
- 모든 선택의 기준은 **효율**(성능·최적화·유지 비용·CVE 관리 표면) — 10장

## 2. 확정 기술 결정
| 항목 | 결정 | 근거 |
|---|---|---|
| OS 빌드 | Kali 공식 `kali-vm` (debos) 레시피 확장 | Kali 공식 이미지와 동일 스크립트. Trace Labs OSINT VM도 같은 방식 |
| 라이브 ISO(후순위) | `kali-live` (live-build) | Kali 공식 문서 |
| 배포 형태 | 경량 OVA + `install-tools.sh` | GitHub 릴리스 파일당 2 GiB 미만 제한 |
| Python 도구 설치 | 자체 도구 `uv`, 외부 CLI pipx, `sudo pip` 금지 | Kali/Debian의 외부 관리 Python 정책 |
| 공급망 신뢰 | SHA256 + `actions/attest-build-provenance`(SLSA L2) → 재사용 워크플로로 L3 목표 | 공개 저장소는 무료, `gh attestation verify`로 검증 |
| 레퍼런스 UX | Tsurugi의 "OSINT 메뉴/프로필 스위처" 아이디어 차용 | |
| AI 연동 표준 | MCP(로컬 stdio) + 자체 정책 게이트웨이 | Claude Code·Codex CLI 모두 로컬 MCP 지원 |
| GUI | 로컬 백엔드(FastAPI, 127.0.0.1) + 웹 프론트(React + Cytoscape.js) + 데스크톱 셸 **pywebview** (v1에서 Tauri 재검토) | 엔진 재사용, 그래프 시각화. 10장 참고 |

## 3. 기존 도구는 "재구현하지 말고 감싼다"
- Username: **Maigret** (Python 라이브러리로 import 가능, 수천 개 사이트)
- Subdomain/표면 탐색: **BBOT** (활발히 릴리스) / SpiderFoot는 업스트림 정체 → 필요 시 `spiderfoot-ng` 포크
- Email·도메인 수집: theHarvester
- 자체 구현 범위: 카탈로그(cipher387 파서), 엔티티 그래프·피벗, 리포트, 통합 CLI, **GUI(OSINT Studio)**, **AI 게이트웨이**

## 4. 개발 워크플로 (Claude Code)
- **superpowers 플러그인** 사용: brainstorming → writing-plans → subagent-driven-development(스펙 준수 → 코드 품질 2단계 리뷰) → TDD → finishing-a-development-branch
  - 설치: `/plugin install superpowers@claude-plugins-official`
- **anthropics/skills**: `skill-creator`(프로젝트 전용 스킬 제작), `mcp-builder`(osint-mcp 서버 제작), `webapp-testing`(GUI 테스트)
- 서브에이전트는 `.claude/agents/<역할>.md`로 정의
  - 파일을 수정하는 에이전트: `isolation: worktree`
  - 리뷰어(⑩)·아키텍트: 읽기 전용, worktree 없음
  - 주의: worktree는 `.git`을 공유하므로 **보안 경계가 아님** → 에이전트에 git hook 수정 금지, 외부 코드 실행은 컨테이너에서

## 5. 에이전트 역할(12)과 웨이브
| # | 역할 | 디렉터리 | 웨이브 |
|---|---|---|---|
| 1 | 아키텍트 | `docs/`, `CLAUDE.md` | 1 |
| 2 | OS 빌드 | `os/` | 2 |
| 3 | OS 커스터마이징 | `os/overlay/` | 3 |
| 4 | 카탈로그 | `tools/catalog/` | 2 |
| 5 | 엔진 코어 | `tools/engine/core/` | 2 |
| 6 | 인프라 모듈 | `tools/engine/modules/infra/` | 3 |
| 7 | 인물 모듈 | `tools/engine/modules/person/` | 3 |
| 8 | 미디어·지오 모듈 | `tools/engine/modules/media/` | 3 |
| 9 | 패키징·릴리스 | `installer/`, `.github/` | 4 |
| 10 | QA·보안 리뷰어 | 읽기 전용 (+ `docs/security/`) | 2~ |
| 11 | AI 게이트웨이 | `tools/ai/` (osint-mcp, 정책 엔진, 프로바이더 어댑터) | 3 |
| 12 | GUI (OSINT Studio) | `gui/` | 3~4 |

규칙: 담당 디렉터리 밖 수정 금지 / 결과는 PR / ⑩ 리뷰 후 사람이 머지 / 계약(`docs/contracts/`) 변경은 ①만. 동시 실행은 최대 4~5개.

## 6. 보안·윤리 원칙
- 기본 passive. active 모듈(브루트포스·스캔)은 `--active` + 권한 있는 대상만
- 유출 DB 조회·얼굴 인식 모듈은 포함하지 않음
- 외부 도구는 버전/커밋 고정 + 해시 검증 후 설치 (⑩이 목록 감사)
- 사이트별 rate limit, 명시적 User-Agent
- cipher387 데이터 재배포 시 GPL-3.0 준수

## 7. 취약점 관리 (CVE · 버전 · 1-day) — 필수
> **모든 에이전트는 작업 중 CVE, 버전, 1-day 취약점을 항상 확인·검증·패치해야 한다.** 이 절차를 건너뛴 PR은 머지하지 않는다.

### 7.1 언제 확인하나
| 시점 | 확인 내용 | 담당 |
|---|---|---|
| 의존성·외부 도구 추가/변경 시 | 최신 안정 버전인지, 알려진 CVE·GHSA가 있는지, 유지보수 중인지 | 해당 에이전트 |
| 모든 PR | 변경된 의존성/패키지 취약점 스캔 결과 첨부 | 해당 에이전트 → ⑩ 검증 |
| 매일 (스케줄 CI) | 전체 의존성 + OS 이미지 재스캔, 신규 공개 CVE(1-day) 대조 | ⑨ CI, ⑩ 분류 |
| 릴리스 직전 | 이미지 전체 SBOM 생성 + 스캔, 미해결 Critical/High 0건 확인 | ⑨, ⑩ |

### 7.2 도구
- Python 의존성: `pip-audit`, `osv-scanner` / JS(GUI): `npm audit`, `osv-scanner`
- OS 이미지/rootfs: SBOM `syft` → 스캔 `grype` 또는 `trivy`, Debian/Kali 패키지는 `debsecan` + Debian Security Tracker
- 저장소: Dependabot(또는 Renovate) 보안 업데이트, GitHub Security Advisories
- 우선순위 판단: CVSS + **CISA KEV(실제 악용 여부)** + EPSS
- 셸/정적 분석: `shellcheck`, `bandit`, `semgrep`
- AI CLI(Claude Code, Codex CLI 등)와 MCP 서버도 버전 고정 + 동일 스캔 대상

### 7.3 1-day 대응 절차
1. **확인**: 신규 CVE/GHSA가 우리 의존성·패키지·외부 도구 버전에 해당하는지 대조
2. **검증**: 영향 여부 확인 (취약 코드 경로 사용 여부, 설정 조건) — 결과를 `docs/security/advisories/<CVE-ID>.md`에 기록
3. **패치**: 수정 버전으로 업그레이드 → 불가하면 완화책(비활성화·설정 변경) 또는 해당 도구 제외
4. **회귀 확인**: 테스트 통과 + 재스캔으로 해소 확인
5. **공지**: 릴리스 노트/Security Advisory에 CVE ID, 영향, 조치 명시

### 7.4 처리 기한 (목표)
| 등급 | 기한 |
|---|---|
| KEV 등재 또는 Critical | 48시간 |
| High | 7일 |
| Medium | 다음 정기 릴리스 |
| Low | 백로그 |

### 7.5 CI 게이트
- 수정 버전이 있는 Critical/High 발견 시 **빌드 실패**
- 예외는 `docs/security/exceptions.md`에 사유·만료일 기록 + 사람 승인
- 버전 고정 목록은 `docs/security/deps.lock.md`(이름, 버전/커밋, 해시, 마지막 확인일)로 관리

### 7.6 우리 도구 자체
- 저장소에 `SECURITY.md` + GitHub private vulnerability reporting 활성화
- 자체 코드도 위 스캔·리뷰 대상 (특히 외부 입력 파싱, 셸 호출, 파일 처리)

## 8. AI 에이전트 내장 설계
### 8.1 구조
```
[Claude Code] [Codex CLI] [GUI 내장 에이전트(Claude/OpenAI/Grok/Ollama)]
        \            |              /
         \           |   (로컬 stdio MCP / 함수 호출)
          ▼          ▼             ▼
        ┌──────── 정책 게이트웨이 (tools/ai/policy) ────────┐
        │ 도구 allowlist · passive/active 구분 · 승인 요청 │
        │ 대상 scope 검사 · rate limit · 감사 로그          │
        └───────────────────────┬──────────────────────────┘
                                ▼
                     osint 엔진 모듈 / 래핑된 도구 (샌드박스 실행)
```
- **osint-mcp**: 엔진 기능을 MCP 도구로 노출 (`suggest`, `run_passive`, `pivot`, `graph_query`, `report`, `run_active`(승인 필수))
- Claude Code·Codex CLI: 이미지에 **로컬 stdio MCP 설정을 미리 넣어 둠** (`~/.claude`, `~/.codex/config.toml`). 로그인/API 키는 첫 부팅 마법사에서 사용자가 입력
- Grok: xAI의 Remote MCP는 xAI 서버가 우리 MCP URL에 접속하는 방식 → **VM 도구 서버를 인터넷에 노출해야 하므로 사용 금지**. 대신 OpenAI 호환 API의 함수 호출로 **로컬에서** 도구 실행 (승인 파라미터도 xAI 쪽은 미지원 → 우리 게이트웨이가 승인 담당)
- 로컬 LLM(Ollama 등) 옵션: 조사 데이터를 외부로 보내지 않는 모드

### 8.2 위협 모델 — "VM이니까 괜찮다"는 절반만 맞다
| 위험 | VM이 막아 주나 | 대책 |
|---|---|---|
| 호스트 PC 감염 | 대부분 막음 | 공유 폴더·클립보드·드래그앤드롭 기본 OFF, 게스트 툴 최소화. **예외(사용자 요청, 2026-12-29)**: SPICE 클립보드 공유(UTM, virt-manager)는 사용자가 마법사나 메뉴에서 비밀번호로 켤 수 있다. 켜 둔 동안 OS 안의 모든 프로그램이 호스트에서 복사한 내용(비밀번호 포함)을 읽을 수 있고, 호스트도 여기서 복사한 내용을 본다: 이 위험은 줄일 수 없고 알리기만 한다. 파일 전송은 항상 막고, 두 프로그램은 AppArmor와 systemd로 가둔다 |
| **프롬프트 인젝션** (수집한 웹페이지·프로필에 숨은 지시) | 못 막음 | 수집 데이터는 `untrusted`로 태깅해 지시로 취급 금지, 도구 결과로 새 active 작업 자동 실행 금지 |
| 무단 active 스캔 → 법적 문제 | 못 막음 | 에이전트는 기본 passive만, active는 사람 승인 + 케이스별 허가 대상 scope |
| API 키 유출 | 못 막음 | OS 키링(libsecret) 저장, 환경변수·평문 파일 금지, 프로바이더별 지출 한도 권장 |
| 조사 대상 개인정보가 LLM 사업자로 전송 | 못 막음 | 케이스별 "외부 LLM 허용" 토글, 민감 케이스는 로컬 LLM 강제 |
| 같은 네트워크(LAN) 공격 | 브리지 모드면 못 막음 | 기본 NAT, LAN 대역 egress 차단 |
| 에이전트 임의 셸 실행 | 못 막음 | AI CLI의 셸 도구는 기본 승인 모드, osint 도구는 bubblewrap/컨테이너로 실행 |
| VM 탈출 | 드묾 | 하이퍼바이저 최신 유지(7장 대상) |

### 8.3 필수 규칙
- 모든 AI 도구 호출은 정책 게이트웨이를 거친다 (직접 엔진 호출 금지)
- 모든 호출·승인·거부를 케이스 감사 로그에 남긴다
- 기본값은 가장 안전한 설정 (passive, 외부 LLM OFF는 사용자가 마법사에서 선택)

## 9. GUI (OSINT Studio)
- 로그인 후 자동 실행되는 메인 셸 (XFCE는 유지, 일반 데스크톱으로 전환 가능)
- 화면: 케이스 대시보드 / 입력·실행(입력 타입 자동 판별) / 엔티티 그래프(피벗 클릭) / 증거·타임라인(해시) / **AI 패널(채팅 + 승인 카드)** / 리포트 / 설정(프로바이더·키·네트워크·Tor 토글·취약점 점검 상태)
- 백엔드는 127.0.0.1에만 바인딩 + 세션 토큰, CORS 차단
- CLI와 GUI는 같은 엔진·같은 계약(`docs/contracts/`)을 사용

## 10. 효율 기준 결정 (성능 · 최적화 · 유지 비용)
> 판단 기준: ① 런타임 성능(VM 자원) ② 이미지 크기 ③ 개발·유지 비용 ④ **CVE 관리 표면**(의존성이 적을수록 7장 부담이 줄어듦)

| 항목 | 결정 | 이유 |
|---|---|---|
| 베이스 | **Kali rolling + `kali-linux-core` 최소 메타패키지** (풀 Kali 툴셋 미포함) | 공식 빌드 스크립트 재사용으로 개발비 최소, OSINT 도구 다수가 이미 패키징됨, 보안 패치 반영이 빠름. 최소 구성으로 이미지·CVE 표면 축소 |
| 데스크톱 | **XFCE** | 가벼움, Kali 기본값이라 추가 작업 없음 |
| 도구 초점 | **인프라(Domain/IP/Web) 먼저** → 인물 → 미디어 | 무료·무인증 API가 많아 테스트가 결정적이고, 사이트 변경에 덜 깨지며 법·윤리 리스크가 낮음 |
| GUI 셸 | **pywebview** (Linux에서 WebKitGTK 사용) | 런타임은 Tauri와 같은 시스템 WebView라 성능 차이 작음. Python 단일 언어로 Rust 툴체인·추가 의존성 없음 → 빌드·CVE 표면 축소. 프론트는 분리해 두어 Tauri 전환 가능 |
| 프론트 빌드 | Vite + React, 그래프는 Cytoscape.js (대규모 그래프는 WebGL 기반으로 교체 검토) | 빌드 빠름, 정적 파일로 번들해 런타임 Node 불필요 |
| 데이터 저장 | **SQLite(WAL) + NetworkX** (그래프 DB 서버 없음) | 상주 서비스 0개, RAM 절약, 케이스 파일 하나로 이동·백업 |
| 수집 엔진 | `asyncio` + `httpx`, 동시성 상한·소스별 rate limit, 응답 캐시(케이스 단위) | 네트워크 대기 시간을 병렬로 숨기고 중복 요청 제거 |
| 무거운 외부 도구 | 상주 X, **필요할 때만 실행**(BBOT 등) | 유휴 RAM 최소화 |
| Python 환경 | 자체 도구는 `uv`로 잠금·설치, 외부 CLI는 pipx | 설치 속도, 재현 가능한 lockfile |
| 로컬 LLM | 기본 미포함, 마법사에서 선택 설치(Ollama) | 모델 용량이 2 GiB 제한·이미지 크기에 치명적 |
| 이미지 최적화 | 압축, 문서/로캘 정리, `zerofree`로 빈 공간 제거 | 릴리스 파일 2 GiB 미만 유지 |
| 목표 사양 | 최소 2 vCPU / 4 GB RAM / 30 GB, 권장 4 vCPU / 8 GB | 일반 노트북 VM에서 동작 |
| 성능 예산 | 부팅→GUI 30초 이내, 유휴 RAM 1.5 GB 이하, passive 기본 스캔 1건 2분 이내 | CI에서 측정해 회귀 감시 |
| 배포판 이름 | 미정 (v0.1 릴리스 전 결정) | 효율과 무관 |

## 참고 자료
- Kali 커스텀 ISO: https://www.kali.org/docs/development/live-build-a-custom-kali-iso/
- kali-vm: https://gitlab.com/kalilinux/build-scripts/kali-vm
- Trace Labs OSINT VM: https://github.com/tracelabs/tlosint-vm
- GitHub 릴리스 제한: https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
- Artifact attestations: https://docs.github.com/actions/security-guides/using-artifact-attestations-to-establish-provenance-for-builds
- superpowers: https://github.com/obra/superpowers
- anthropics/skills: https://github.com/anthropics/skills
- Claude Code 서브에이전트: https://code.claude.com/docs/en/sub-agents
- Claude Code worktree: https://code.claude.com/docs/en/worktrees
- Codex MCP: https://developers.openai.com/codex/mcp
- xAI Remote MCP: https://docs.x.ai/developers/tools/remote-mcp
- Maigret: https://github.com/soxoj/maigret
- OSV: https://osv.dev / CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Debian Security Tracker: https://security-tracker.debian.org/tracker/
