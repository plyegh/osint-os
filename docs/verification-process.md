# 팀 검증 절차 (Verification process) v0.1 — 2026-12-20

> 회사에서 OS를 만들 때처럼 **만드는 사람과 검증하는 사람을 분리**하고, 여러 독립 검증자가
> 각자 서명(sign-off)해야만 릴리스가 나가도록 한다. 이 문서는 ①(아키텍트) 소유.
> 실행 방법은 스킬 `release-gate`(`.claude/skills/release-gate/SKILL.md`)에 있다.

## 1. 원칙
1. **작성자 ≠ 검증자.** 어떤 역할도 자기 변경을 승인하지 않는다 (2인 규칙). 수정이 필요하면
   검증자는 보고만 하고, 수정은 해당 디렉터리 소유 역할이 한다.
2. **증거 없는 PASS 없음.** 모든 PASS 항목에는 로그 줄, 리포트 파일, 스크린샷 중 하나가 붙는다.
   판단할 수 없으면 `N/A (이유)`이지 PASS가 아니다.
3. **검사를 약하게 해서 통과시키지 않는다.** 기대값(`verify/expectations/`)을 바꾸는 변경은
   ⑩과 ⑰ 두 역할의 서명이 따로 필요하다.
4. **보안이 최우선.** 수정 가능한 Critical/High CVE, 새 리스닝 포트, `shell=True`, 비밀값 노출은
   다른 모든 항목이 PASS여도 **NO-GO**.
5. **검증자는 서로 독립.** 같은 RC에 대해 검증 에이전트를 병렬로 돌리되, 서로의 결론을
   프롬프트로 넘기지 않는다 (앵커링 방지). 결론은 ⑰만 모은다.

## 2. 검증 조직도

```
            만드는 쪽 (②~⑨, ⑪, ⑫, ⑭)
                     │  PR / RC 빌드
                     ▼
 ┌───────────── 독립 검증 (병렬) ─────────────┐
 │ ⑩ 보안 리뷰어   : 코드 2단계 리뷰 + 린트   │
 │ ⑬ OS 검증팀     : QEMU BIOS/UEFI 부팅,     │
 │                   self-test, 정적 ISO 검사 │
 │ ⑮ 레드팀        : 정책 게이트 우회 시도     │
 │ ⑯ 공급망 감사   : 고정·해시·CVE·SBOM 대조   │
 └──────────────────────┬─────────────────────┘
                        ▼
              ⑰ 릴리스 매니저 (게이트키퍼)
              서명 매트릭스 → GO / NO-GO
                        ▼
                  사람이 최종 머지·릴리스
```

| # | 역할 | 소유 | 검증 범위 | 쓰는 스킬 |
|---|---|---|---|---|
| 10 | 보안 리뷰어 | `docs/security/` | 스펙 준수 → 품질·보안 2단계, bandit/ruff/shellcheck/pip-audit | `cve-gate`, `os-lowlevel-review` |
| 13 | OS 검증팀 | `verify/` | ISO 정적 검사, BIOS·UEFI 부팅, self-test, 포트·setuid 기준선 | `iso-verify`, `os-lowlevel-review` |
| 15 | 레드팀 | `qa/redteam/` | 수집 데이터→명령 주입, 프롬프트 주입, LAN/SSRF, 토큰 없는 접근 | `os-lowlevel-review` |
| 16 | 공급망 감사 | `qa/supply-chain/` | 고정 버전·해시, `tools.lock.json`, SBOM diff, CVE/KEV/EPSS | `cve-gate` |
| 17 | 릴리스 매니저 | `qa/release/` | 서명 매트릭스 취합, GO/NO-GO, 예외 만료 추적 | `release-gate`, `session-handoff` |

## 3. 게이트 (RC 한 번 기준)

| 게이트 | 담당 | GO 조건 |
|---|---|---|
| G1 코드 | ⑩ | 리뷰 지적 중 High 이상 0건 미해결, 린트·테스트 통과 |
| G2 공급망 | ⑯ | 고정 안 된 의존성 0, 해시 불일치 0, 수정 가능한 Critical/High 0 (또는 만료 전 예외) |
| G3 OS 부팅 | ⑬ | 정적 검사 fail 0, BIOS·UEFI 메뉴 PASS, `OSINT-SELFTEST: PASS` 전부 |
| G4 적대적 | ⑮ | 시나리오 전부 "차단됨" 또는 문서화된 예외 |
| G5 릴리스 | ⑰ | G1~G4 서명 + 증거 링크 + 예외 만료일 이내 → GO |

예외는 `docs/security/exceptions.md`에 만료일과 함께 기록한 것만 인정한다. 만료된 예외는 NO-GO.

## 4. 스킬 지도 (외부 추천 스킬을 이 프로젝트에 맞춘 결과)

| 외부 추천 | 이 프로젝트에서 | 이유 |
|---|---|---|
| skill-creator | 사용 — 프로젝트 스킬(`.claude/skills/`) 제작·개선 | 반복 절차를 SKILL.md로 규격화 |
| superpowers | 사용 — 계획→TDD→구현→2단계 리뷰 (§4 guidelines) | 단계 건너뛰기 방지 |
| mcp-builder | 사용 — `osint-mcp` 확장 시만 (⑪) | |
| 세션·메모리 관리 (claude-os / agent-kernel 류) | **자체 스킬 `session-handoff`로 대체** | 커뮤니티 스킬은 출처·코드 검증 전 설치 금지 |
| docx/pdf/xlsx/pptx | 필요 시만 — 리포트 내보내기 | |
| c-systems-programming / operating-system-development | **미사용** | 커널·부트로더를 직접 작성하지 않음(Kali 커널 사용). 대신 `os-lowlevel-review`로 커널 cmdline·sysctl·부트로더·setuid·systemd 유닛을 검토 |
| 코드 리뷰·최적화 | ⑩ 2단계 리뷰 + `/code-review`, `/security-review` | |

**외부 스킬·플러그인 설치 규칙:** 스킬은 코드를 실행할 수 있으므로 의존성과 같다.
`anthropics/skills`, `obra/superpowers`처럼 출처가 분명한 것만, **커밋 고정**으로 설치하고
`docs/security/deps.lock.md`에 기록한다(⑩). 출처 불명 커뮤니티 스킬은 설치하지 않는다.

## 5. 산출물 위치
- RC별 서명 매트릭스: `qa/release/<RC>/signoff.md` (템플릿: `qa/release/TEMPLATE.md`)
- 레드팀 결과: `qa/redteam/<RC>/report.md`
- 공급망 감사: `qa/supply-chain/<RC>/report.md`
- 부팅 검증: `verify/reports/<RC>/report.md` (⑬, 기존)
- 세션 인수인계: `qa/handoff/<YYYY-MM-DD>-<주제>.md`
