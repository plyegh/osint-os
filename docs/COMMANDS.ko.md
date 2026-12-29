# `osint` 명령 목록

Studio와 같은 기능을 터미널에서 쓰는 명령입니다. 스크립트에 필요한 세부 규칙은 영어 문서 [cli.md](contracts/cli.md)에 있습니다.

처음이라면 이 네 줄로 시작하세요.

```sh
osint case new demo --scope example.com     # 케이스를 만들고 바로 고릅니다
osint run example.com                       # 공개된 출처에 물어봅니다
osint findings                              # 핵심 발견을 봅니다
osint report --lang ko                      # 한국어 보고서를 만듭니다
```

## 케이스

| 명령 | 하는 일 |
|---|---|
| `osint case new 이름` | 새 케이스를 만듭니다. `--desc`는 설명, `--scope`는 조사해도 되는 범위입니다 |
| `osint case list` | 케이스를 모두 보여 줍니다 |
| `osint case use 이름` | 쓸 케이스를 고릅니다 |
| `osint case show` | 케이스의 정보를 보여 줍니다 |
| `osint case verify` | 증거와 기록이 바뀌지 않았는지 확인합니다 |
| `osint case export -o 파일` | 백업 파일을 만듭니다. `--format`으로 `csv`, `graphml`, `stix`, `geojson`도 고를 수 있습니다 |
| `osint case import 파일` | 백업 파일에서 새 케이스를 만듭니다 |
| `osint case delete 이름` | 케이스를 지웁니다. 먼저 물어봅니다 |

내보낸 파일에는 이 컴퓨터의 경로가 들어가지 않습니다. 이미 있는 파일은 덮어쓰지 않습니다.

## 조사

| 명령 | 하는 일 |
|---|---|
| `osint detect 입력` | 입력이 무엇인지 알려 줍니다 |
| `osint suggest 입력` | 도구 목록에서 어울리는 도구를 찾습니다 |
| `osint run 입력` | 조사합니다. 파일도 넣을 수 있습니다. `--type`으로 종류를, `-m`으로 모듈을 고릅니다 |
| `osint pivot ID` | 찾은 항목에서 이어서 조사합니다 |
| `osint guide list` | 단계별 가이드를 보여 줍니다. `osint guide show ID`로 엽니다 |
| `osint modules` | 조사에 쓰는 모듈을 보여 줍니다 |
| `osint catalog search 단어` | 도구 목록에서 찾습니다 |

사람이 자기 페이지에 걸어 둔 프로필을 찾으려면 이렇게 합니다. 첫 번째 명령은 GitHub의 저장소 목록과 README도 읽습니다. 두 번째와 세 번째 명령은
그 사이트에 직접 접속합니다. 세 번째는 Mastodon 프로필과 최근 글을 읽습니다.

```sh
osint run 이름 --type username -m person.github,person.github_site,person.keybase
osint run https://example.com/ -m person.page_links --direct
osint run https://서버/@이름 -m person.mastodon --direct
```

기본값은 공개된 출처에만 묻는 것입니다. `--direct`는 대상에 직접 접속하고, `--active`는 대상을 능동적으로 점검합니다. `--active`는
대상이 케이스의 범위(`--scope`)에 있고 터미널에서 직접 확인해야 실행됩니다. 점검해도 되는 시스템에만 쓰세요.

## 결과와 보고서

| 명령 | 하는 일 |
|---|---|
| `osint findings` | 핵심 발견을 보여 줍니다. `confirm`이나 `reject`를 붙여 확인하거나 제외합니다 |
| `osint entities` | 찾은 항목을 보여 줍니다. `--type`과 `--q`로 좁힙니다 |
| `osint show ID` | 항목 하나를 자세히 보여 줍니다 |
| `osint note ID 내용` | 항목에 메모를 답니다 |
| `osint item remove ID` | 항목과 거기에만 딸린 증거를 지웁니다. 먼저 물어봅니다 |
| `osint graph --format json` | 관계도의 자료를 출력합니다. `dot`도 됩니다 |
| `osint report -o 파일` | 보고서를 만듭니다. `--format`은 `html`, `md`, `json` 중에서 고릅니다 |

보고서의 이름, 전화번호, 이메일 주소를 가리려면 `--mask phones,emails,names`를 붙입니다. 사진과 증거 파일의 내용은 가려지지
않습니다. 시간대는 `--tz Asia/Seoul`처럼 정합니다. 정하지 않으면 UTC입니다.

## 반복해서 확인하기

| 명령 | 하는 일 |
|---|---|
| `osint watch add ID --every daily` | 항목을 매일 다시 확인하도록 등록합니다. `weekly`와 `manual`도 있습니다 |
| `osint watch list` | 등록한 항목을 보여 줍니다 |
| `osint watch run` | 지금 확인합니다 |
| `osint watch changes` | 새로 생기거나 사라지거나 바뀐 것을 보여 줍니다 |
| `osint watch rm 번호` | 등록을 지웁니다 |
| `osint watch auto on` | 매일 하는 자동 확인을 켭니다. 처음에는 꺼져 있습니다 |

결과에 `NOT CHECKED`가 나오면 확인하지 못했다는 뜻입니다. 아무것도 없다는 뜻이 아닙니다.

## 연결 방식과 시스템

| 명령 | 하는 일 |
|---|---|
| `osint net status` | 연결 방식과 방화벽 상태를 보여 줍니다 |
| `osint net tor on` | Studio와 `osint`만 Tor를 거칩니다 |
| `osint net tor strict` | Tor를 거치지 않는 연결을 모두 막습니다 |
| `osint net tor off` | 직접 연결로 돌아갑니다 |
| `osint net lan allow` | 같은 네트워크의 다른 기기에 접속할 수 있게 합니다. `deny`로 다시 막습니다 |
| `osint doctor` | 보안 설정과 프로그램을 점검합니다 |
| `osint update` | Kali의 보안 업데이트를 설치합니다. `--check`는 보여 주기만 합니다 |
| `osint security` | 설치된 패키지의 알려진 취약점을 위험한 순서로 보여 줍니다 |
| `osint sources check` | 지금 연결에서 어떤 출처가 응답하는지 확인합니다 |
| `osint tools list` | 외부 도구를 보여 줍니다. `verify`는 파일이 바뀌지 않았는지 확인합니다 |
| `osint data update sanctions` | 미국, UN, 영국의 제재 목록을 내려받습니다. 검색은 이 컴퓨터에서 합니다 |
| `osint studio` | OSINT Studio를 엽니다 |

## API 키와 AI

| 명령 | 하는 일 |
|---|---|
| `osint keys list` | API 키를 넣을 수 있는 출처와 상태를 보여 줍니다 |
| `osint keys set 이름` | 키를 저장합니다. 입력한 키는 화면에 나오지 않고 암호 저장소에 들어갑니다 |
| `osint ai claude` | Claude Code를 시작합니다. 처음에는 비밀번호를 묻고 내려받습니다. `osint ai codex`도 같습니다 |
| `osint ai claude --case 이름` | 어느 케이스를 볼지 알려 주고 시작합니다 |
| `osint ai setup claude` | 프로그램을 설치하고, 원하면 Studio에서 쓸 API 키를 저장합니다. `codex`, `grok`, `ollama`도 있습니다 |
| `osint approvals list` | AI가 요청한 일을 보여 줍니다 |
| `osint approvals approve ID` | 승인 창을 엽니다. 거절은 `deny`입니다 |

AI가 무엇을 할 수 있고 없는지는 [케이스에서 AI 쓰기](AI.ko.md)에 있습니다.

## `sudo`를 붙일 때

`osint`는 보통 `sudo` 없이 씁니다. 관리자 권한이 필요하면 명령이 알아서 비밀번호를 묻습니다. `sudo osint case list`처럼 쓰면 내
케이스가 아니라 root의 케이스를 봅니다. 그럴 때는 안내가 나옵니다.

## 종료 코드

`--json`을 붙이면 결과를 한 줄에 하나씩 JSON으로 출력합니다. 스크립트에서는 아래 코드로 결과를 확인하세요.

| 코드 | 뜻 |
|---|---|
| 0 | 성공 |
| 1 | 명령을 잘못 씀 |
| 2 | 찾지 못함 |
| 3 | 규칙에 따라 거부됨 |
| 4 | 일부를 하지 못함 |
