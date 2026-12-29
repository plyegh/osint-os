"""Runs inside the sandbox of ``webrender.py`` with the system's python3: opens a page in WebKitGTK and prints
one ``frame``. Stdlib, gi and cairo only; never imports osint_os.

    python3 -I webkit_page.py <url> <product for the user agent> <max bytes> <seconds> <scroll> <picture: 0|1>
                              <press: JSON list of names>

After ``seconds`` it prints what it has by then, also while WebKit or cairo is still at work.

``scroll``: go to the end of the page so many times, for lists that load more; adds ``scrolled`` and ``end``
(it did not grow any more). ``picture``: load the images of the page too and add a PNG of its top, or
``picture_error``. Without it no image is loaded. ``press``: press the buttons of these names first; adds
``pressed``. Which ones may be pressed: ``button``. ``buttons``: the names of those that are there at the end.

There is no network here but the unix socket /work/net.sock, and no display: broadwayd (GTK's own, from
libgtk-3-bin) stands in for one. Both of its sockets are inside the sandbox.
"""
from __future__ import annotations

import io
import json
import os
import re
import socket
import struct
import subprocess  # nosec B404 - one fixed argv
import sys
import threading
import time
import unicodedata
from urllib.parse import urlsplit

SOCK = "/work/net.sock"
RUNTIME = "/tmp/run"            # nosec B108 - private tmpfs of the sandbox
QUIET, SETTLE = 1.0, 8.0        # done after this long without a new request, at the latest after SETTLE
LAST = 40.0                     # then the page as it is
STEP = 5.0                      # longest wait after one step
LOAD = 8.0                      # longest wait for a page of the same site that a press opened
ANSWER = 6.0                    # a page whose script never ends does not answer
STOPPED = "the page stopped WebKit"
SHORT = {"url": 4000, "error": 300, "picture_error": 200}       # characters: the line stays below 64 KB
WIDTH, HEIGHT, TALLEST = 1280, 1600, 4000       # of the window; of the picture
ENV = {"XDG_RUNTIME_DIR": RUNTIME, "GDK_BACKEND": "broadway", "BROADWAY_DISPLAY": ":5", "NO_AT_BRIDGE": "1",
       "GSETTINGS_BACKEND": "memory", "GIO_USE_VFS": "local", "GTK_USE_PORTAL": "0",
       "WEBKIT_DISABLE_COMPOSITING_MODE": "1", "WEBKIT_DISABLE_DMABUF_RENDERER": "1",
       "LIBGL_ALWAYS_SOFTWARE": "1",
       # less machine code made from the page, as in OSINT Studio
       "JSC_useFTLJIT": "0", "JSC_useWasm": "0"}
# Not in it: localStorage. Many pages stop without it; it is in memory and ends with the sandbox.
OFF = ("enable-plugins", "enable-java", "enable-webgl", "enable-webaudio", "enable-media",
       "enable-media-stream", "enable-mediasource", "enable-encrypted-media", "enable-media-capabilities",
       "enable-webrtc", "enable-developer-extras", "enable-write-console-messages-to-stdout",
       "allow-file-access-from-file-urls", "allow-universal-access-from-file-urls",
       "allow-top-navigation-to-data-urls", "allow-modal-dialogs",
       "enable-html5-database", "enable-offline-web-application-cache",
       "enable-page-cache", "enable-dns-prefetching", "enable-fullscreen",
       "javascript-can-open-windows-automatically", "javascript-can-access-clipboard", "auto-load-images")


def settled(now: float, finished: float | None, last_request: float) -> bool:
    return finished is not None and (now - max(finished, last_request) >= QUIET or now - finished >= SETTLE)


def step_over(now: float, since: float, last_request: float, pending: int) -> bool:
    """Is what a step (scrolling) started done?"""
    return now - since >= STEP or pending <= 0 and now - max(since, last_request) >= QUIET


Step = str | int | tuple[str, str]


def steps(scroll: int, picture: bool, press: list[str] | None = None) -> list[Step]:
    """What follows when the page is loaded: ("press", name), "end", "html", "picture" or a position to
    scroll to. The HTML comes first, so that there is something to print if the rest goes wrong, and again
    after pressing and after scrolling.
    A picture is taken from the top, after a look further down: many images load only when they come near."""
    first = [*(("press", name) for name in press), "html"] if press else []
    down = ["end"] * scroll + ["html"] if scroll else []
    return ["html", *first, *down, *([HEIGHT, TALLEST - HEIGHT, 0, "picture"] if picture else [])]


def last_steps(seconds: float) -> tuple[float, float, float]:
    """After how many seconds the page is taken as it is, no more pressing or scrolling and no look further
    down begins,
    so that text and picture are there before ``seconds``."""
    return min(LAST, seconds - ANSWER), seconds - 4 * STEP, seconds - 2 * STEP - 4


def next_step(todo: list[Step], elapsed: float, grows: bool, seconds: float) -> Step | None:
    """Takes it out of ``todo``, together with what there is no time for or no use in."""
    _, last_scroll, last_picture = last_steps(seconds)
    while todo:
        step = todo.pop(0)
        if step == "end" and (not grows or elapsed > last_scroll) or \
                isinstance(step, tuple) and elapsed > last_scroll or \
                isinstance(step, int) and step and elapsed > last_picture:
            continue
        return step
    return None


# In a script world of its own: the page cannot change these functions. BOX is what scrolls: the page
# itself, or in many programs of one page the largest box in it.
BOX = """const root = document.scrollingElement || document.documentElement; let box = root;
if (root.scrollHeight <= innerHeight + 50) { let most = 200000, n = 0;
  for (const e of Document.prototype.querySelectorAll.call(document, 'main,section,div,ul,ol')) {
    if (++n > 5000) break;
    const size = e.clientWidth * e.clientHeight;
    if (size > most && e.scrollHeight > e.clientHeight + 50
        && /auto|scroll/.test(getComputedStyle(e).overflowY)) { most = size; box = e; } } }"""
TO_END = f"(() => {{ {BOX} const h = box.scrollHeight; box.scrollTop = h; return JSON.stringify([h]); }})()"
READ = f"""(() => {{ {BOX}
  return JSON.stringify([location.href, document.documentElement.outerHTML, box.scrollHeight,
    [...Document.prototype.getElementsByTagName.call(document, 'iframe')].slice(0, 200).map(f => f.src)]);
  }})()"""
# What can be pressed: [names, code, only a jump within the page, code of what it stands in] of each. In a
# function of its own, and once more in the same breath as the press: the page may have changed since.
# Fields of a form, and images of a document, can stand in for its functions: those are taken from the
# prototypes, or asked of elements that are no form. An element that makes trouble is left out, and it ends
# after a second: what is not in the list by then is not pressed.
FOUND = r"""const NOT = 'form,label,select,[contenteditable],[inert]';
const NEVER = 'input,textarea,select,option,iframe,object,embed,video,audio,[form],[formaction],[download],'
  + '[type=submit i],[type=reset i],[type=image i],[type=file i],[disabled],[aria-disabled=true i]';
const HOLDS = 'form,input,select,textarea,iframe,object,embed,video,audio,[contenteditable]';
const ROLE = '[role=button i],[role=tab i],[role=menuitem i]';
const get = i => Document.prototype.getElementById.call(document, i);
const seen = (e, more) => Element.prototype.checkVisibility.call(e, more);
const may = e => {
  if (!(e instanceof HTMLElement) || e instanceof HTMLFormElement || e.matches(NEVER) || e.closest(NOT)
      || e.form || e.isContentEditable || e.textContent.length > 5000 || e.querySelector(HOLDS)) return false;
  const a = e.closest('a[href]');
  if (a && !(a instanceof HTMLAnchorElement && !a.hasAttribute('download')
      && (/^\s*#/.test(a.getAttribute('href')) || a.protocol === 'javascript:'))) return false;
  if (e.matches('summary') && !(e.parentElement instanceof HTMLDetailsElement)) return false;
  const style = getComputedStyle(e), box = e.getBoundingClientRect();
  if (e.matches('a:not([href])') && !e.matches(ROLE + ',[onclick]') && style.cursor !== 'pointer')
    return false;
  return box.width >= 5 && box.height >= 5 && box.right + scrollX > 0 && box.bottom + scrollY > 0
    && style.visibility === 'visible' && style.pointerEvents !== 'none'
    && seen(e, {opacityProperty: true, visibilityProperty: true}); };
const cut = t => (t || '').slice(0, 300);
const names = e => {
  const by = (e.getAttribute('aria-labelledby') || '').split(/\s+/).slice(0, 5), more = [];
  for (const x of e.querySelectorAll('[aria-label],[title],[alt],title'))
    if (more.push(x.getAttribute('aria-label') || x.getAttribute('title') || x.getAttribute('alt')
        || x.textContent) > 9) break;
  return [e.innerText, e.getAttribute('aria-label'),
    by.map(i => i && get(i)?.innerText || '').join(' '), e.getAttribute('title'), more.join(' ')].map(cut); };
const CODE = ['id', 'name', 'role', 'data-action', 'data-testid', 'onclick'];
const code = (e, keys) => keys.map(k => e.getAttribute(k))
  .concat((e.closest('a[href]') || e).getAttribute('href')).map(x => (x || '').slice(0, 2000)).join(' ');
const jump = e => {
  const h = (e.getAttribute('href') || '').trim();
  const to = h.length > 1 && h[0] === '#' && !e.matches(ROLE + ',[onclick]') && get(h.slice(1));
  return Boolean(to && seen(to)); };
const around = e => {
  const out = [];
  for (let p = e.parentElement; p && !(p instanceof HTMLBodyElement) && out.length < 3; p = p.parentElement)
    out.push(['id', 'class', 'role'].map(k => (p.getAttribute(k) || '').slice(0, 1000)).join(' '));
  return out.join(' '); };
const row = e => [names(e), code(e, [...CODE, 'class']), jump(e), around(e)];
const found = [], rows = [], end = performance.now() + 1000;
let n = 0;
for (const e of Document.prototype.querySelectorAll.call(document, 'button,summary,a,' + ROLE)) {
  if (++n > 5000 || found.length >= 400 || performance.now() > end) break;
  try { if (may(e)) { rows.push(row(e)); found.push(e); } } catch { } }"""
FIND = f"(() => {{ {FOUND} return JSON.stringify([location.href, rows]); }})()"
# Some widgets listen to the pointer, not to the click. The page's own functions run at each of these: before
# the next one the names and the kind have to be the same still; only its class may change ("active"). When it
# is gone after one of them, it has done what it does.
PRESS = """(() => { %s const e = found[%d];
  if (location.href !== %s) return '["moved"]';
  if (!e || JSON.stringify(rows[%d]) !== JSON.stringify(%s)) return '["changed"]';
  const now = () => JSON.stringify([names(e), code(e, CODE)]), was = now();
  e.scrollIntoView({block: 'center'});
  for (const [kind, Kind] of [['pointerdown', PointerEvent], ['mousedown', MouseEvent],
      ['pointerup', PointerEvent], ['mouseup', MouseEvent], ['click']]) {
    if (!e.isConnected) break;
    if (!may(e) || now() !== was) return '["changed"]';
    if (kind === 'click') e.click();
    else e.dispatchEvent(new Kind(kind, {bubbles: true, cancelable: true, composed: true,
      view: window, button: 0, isPrimary: true, pointerType: 'mouse'})); }
  return '[""]'; })()"""
MOVED = "the page had gone to another site or address before it was pressed"
WHY_NOT = {"moved": MOVED, "changed": "it changed when it was to be pressed"}


def press_script(place: int, url: str, row: list[object]) -> str:
    """Presses what ``FIND`` saw at ``place`` of the page ``url``, if all of it is as it was."""
    return PRESS % (FOUND, place, json.dumps(url), place, json.dumps(row))


# ---- names of buttons. The rules are for honest pages: a hostile one can call its buttons what it likes, and
# its scripts do not need a press for anything.
MAX_BUTTONS, NAME = 30, 60
# Never, wherever it stands in the name.
_NEVER = re.compile(
    r"\b(?:log ?-?(?:in|on|out|off)|sign ?-?(?:me )?(?:in|up|on|out|off)|register|registration|join|password"
    r"|create (?:an? |your )?(?:new )?account|(?:un)?subscribe|agree|accept|allow|consent|i understand"
    r"|got it|confirm|approve|authori[sz]e|continue (?:with|as|to)|i am|i'm|(?:re)?send|submit|publish|apply"
    r"|upload|invite|buy|pay|purchase|check ?out|donate|add (?:to|as|an?|your|my|new|friend|comment|review)"
    r"|place (?:an? )?order|bid|(?:un)?follow|(?:up|down)?vote|react|claps?|kudos|applaud|endorse|\d stars?"
    r"|connect|delete|remove|erase|block (?:user|this|@)|chat|save|download|call|hire|upgrade|renew|redeem"
    r"|claim|verify|(?:order|book|shop|enroll?|start|try|get|reserve) (?:it )?(?:now|free|started|today)"
    r"|(?:free|your|my) trial|request (?:an?|your|to|access|info|demo|quote)|(?:un|add )friend"
    r"|friend request|(?:de|re)?activate|enable|disable|turn (?:on|off)|notify me"
    r"|(?:close|cancel|leave) (?:my |your |this |the )?(?:account|subscription|membership|group|order|booking"
    r"|plan|reservation)|leave an?|mark (?:as|all)|spam|contact (?!info|details|person|data|list)\w+"
    r"|write (?:an?|your|to|us|the)|ask (?:an?|the|for|your)|(?:make|schedule) an?|get (?:an?|the|my) \w+)\b"
    r"|^rate\b|[\U0001f44d\U0001f44e\U0001f44f\u2764\u2665\u2661]"
    r"|로그 ?(?:인|아웃)|비밀 ?번호|가입|회원 ?등록|동의(?!어)|수락|허용|승인|보내기|전송|제출|발송|결제|구매"
    r"|구입|주문하|후원|기부|장바구니|신청하|예약하|좋아요|싫어요|공감하|추천하|비추천|팔로우|구독하|투표|찜하"
    r"|신고(?! ?(?:내역|현황|목록))|차단|삭제|탈퇴|다운로드|내려 ?받기|다운 ?받기|저장(?!소)|업로드|올리기"
    r"|쓰기|작성하|등록하|남기기|달기|공유하|문의하|채팅|초대|친구 ?(?:추가|신청|맺기|요청|끊기)"
    r"|도움(?:이|은)? ?(?:안 ?)?(?:돼|되|됐|됨)|(?:응원|축하|추천|공감)해요|응원하|업그레이드|무료 ?체험|해지"
    r"|활성화|알림 ?(?:받기|켜기|끄기|신청)|스팸|다시 ?보내|재발송|견적|상담 ?(?:받기|하기)|연락하|참여하"
    r"|응모|입찰|별점 ?(?:주기|매기기)|인증(?:하기|받기| ?번호)")
# Only when it is the whole name, also with a number behind it.
_NEVER_ALONE = re.compile(
    r"(?:(?:ok(?:ay)?|yes|no|enter|continue|proceed|done|finish|start|go|begin|request|write|activate|book|order"
    r"|rate|stars?|helpful|love|haha|wow|sad|angry|care|cool|funny|thanks?|thank you|going|interested|attend"
    r"|(?:un)?pin|up|down|contact"
    r"|(?:네|예|아니[요오]|확인|계속|완료|등록|시작|참여)(?:하기|합니다)?"
    r"|좋아|비추|찜|별점|도움|슬퍼요|화나요|훈훈해요|놀라워요|웃겨요|기뻐요|감동이에요|최고[예에]요"
    r"|후속 ?강추|쏠쏠해요|흥미진진해요|분석탁월|후속기사 ?원해요)[.!? ]*(?:\(?[\d,.]+[km만천]?\)?)?)[.! ]*"
    r"|(?:yes|네|예)[, ].*|확인했.*")
# Things to do that are also things to read: "Post", but "Show post" and "추천순".
_DOES = re.compile(
    r"\b(?:(?:un|dis)?like|post|reply|comment|tweet|repost|retweet|share|message|report|flag|reserve|rent|edit"
    r"|block|mute|(?:un)?helpful|favou?rite|bookmark|wish ?list)\b"
    r"|추천|공감|구독|공유|문의|신청|예약|주문|작성|등록|수정")
_READS = re.compile(
    r"^(?:show|view|see|load|read|open|expand|collapse|hide|close|next|previous|prev|more|all|older|newer"
    r"|latest|sort|filter|back|most)\b"
    r"|(?:보기|더 ?보기|펼치기|접기|닫기|열기|목록|내역|현황|순|전체|이전|다음|글|게시물)"
    r"(?: ?\(?[\d,]+\)?)?$")
_AND = re.compile(r"\band\b|[&+/,]")
_REJECT = re.compile(
    r"(?:reject|decline|refuse|deny)(?: all| optional| (?:all )?(?:non-?essential|optional|additional))?"
    r"(?: cookies)?(?: and close)?|disagree(?: and close)?|continue without (?:accepting|agreeing|consent)"
    r"|(?:use |accept |allow )?(?:only (?:strictly )?(?:necessary|essential|required)(?: cookies)?"
    r"|(?:strictly )?(?:necessary|essential|required)(?: cookies)? only)"
    r"|(?:모두|전체|모든|선택)? ?(?:쿠키)? ?(?:거부|거절)(?:하기|합니다)?"
    r"|(?:필수|필요한) ?(?:쿠키|항목)?만(?: ?(?:허용|동의|사용|수락)(?:하기)?)?"
    r"|동의(?:하지 ?않음|하지 ?않습니다|하지 ?않고 계속| ?안 ?함)")
# Known to do nothing but show more: these may stand anywhere, "더 보기" also in a list of votes.
_EASY = re.compile(
    r"(?:(?:show|view|see|load|read|expand|open|hide|collapse) )?(?:all|more|less|next|prev(?:ious)?|older"
    r"|newer)(?: [\d,]+)?(?: (?:comments|replies|posts|reviews|results|photos|answers|items|pages?))?"
    r"|(?:[가-힣]+ )?(?:(?:더|전체|모두) ?보기|펼치기|접기|다음|이전)(?: ?\(?[\d,]+\)?)?")
# In the code of a button that shows only an icon or a number: <button class="like-btn">12</button>
_OPINION = (r"(?:btn|button|fn|on|do|is)?(?:(?:un|dis)?like(?:it)?|(?:up|down)?vot(?:e|ing)|(?:un)?helpful"
            r"|kudos|clap|reaction|react|rating|thumbs?(?:up|down)?|heart)(?:s|d|r|btn|button|count|cnt)?")
_CODE = re.compile(
    _OPINION + r"|recom(?:m|mend)?|(?:un)?follow|(?:un)?subscribe|login|logout|signin|signup|signout|register"
    r"|delete|remove|report|donate|pay|payment|checkout|purchase|buy|download|favou?rite|bookmark|share|stars?"
    r"|rate|empathy|sympathy|zzim|jjim|wish|wishlist|cart|spam|abuse")
# In the code of what it stands in only this: a "review-list" or "download-page" says nothing about a button.
_AROUND = re.compile(_OPINION + r"|poll|survey|feedback|login|signin|signup|payment|checkout")
_PAGES = re.compile(r"pages|pagination|paginator|paginate|pager|paging|tabs|tablist")
_NUMBER = re.compile(r"[\d\s.,/()-]*\d[\d\s.,/()-]*")
_WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")


def clean_name(text: object) -> str:
    """One line without what cannot be seen."""
    said = unicodedata.normalize("NFKC", str(text))
    kinds = {"Cc": " ", "Cf": "", "Co": "", "Cn": "", "Cs": ""}         # Co: the letters of icon fonts
    return " ".join("".join(kinds.get(unicodedata.category(c), c) for c in said).split())


def shown_name(names: list[str]) -> str:
    """What a person reads on it, else what a screen reader says; at most ``NAME`` characters."""
    said = [x for x in map(clean_name, names) if x]
    name = next((x for x in said if any(c.isalnum() for c in x)), said[0] if said else "")
    return name if len(name) <= NAME else name[:NAME - 3] + "..."


def _acts(name: str) -> bool:
    """Does the name say that it logs in, agrees, sends, pays, votes, deletes ...?"""
    name = clean_name(name).casefold()
    if not name or _REJECT.fullmatch(name):
        return False
    return bool(_NEVER.search(name) or _NEVER_ALONE.fullmatch(name)
                or _DOES.search(name) and (not _READS.search(name) or _AND.search(name)))


def forbidden(names: list[str], code: str = "", around: str = "") -> bool:
    """Is it never pressed? Every name of it counts, not only the shown one, then what it is called in the
    ``code``. A name of 300 characters was cut: nobody knows what else it says. One without a letter says
    nothing: a number is pressed when it is a page or a tab, a sign (an arrow, a heart) never. ``around``: the
    code of what it stands in."""
    if any(len(x) >= 300 or _acts(x) for x in names):
        return True
    words, outer = ([w.lower() for w in _WORD.findall(x)] for x in (code, around))
    if any(_CODE.fullmatch(w) for w in words) or any(
            a + b in ("login", "logout", "signin", "signup", "signout", "upvote", "downvote")
            for a, b in zip(words, words[1:], strict=False)):
        return True
    said = [x for x in map(clean_name, names) if x]
    tab, voted = "tab" in words, any(map(_AROUND.fullmatch, outer))
    if not any(c.isalpha() for x in said for c in x):
        paged = tab or "page" in words or any(map(_PAGES.fullmatch, words + outer))
        return voted or not (said and paged and _NUMBER.fullmatch(said[0]))
    return voted and not tab and not _EASY.fullmatch(shown_name(names).casefold())


def button(found: object, name: str) -> tuple[int, list[object], str]:
    """(place, what ``FIND`` said about it, why it is not pressed) of the first button with this name."""
    want, why = _key(name), "no visible button has this name"
    if _acts(name):
        return -1, [], "a button of this kind is never pressed"
    for i, row in enumerate(_rows(found)):
        if want in {_key(shown_name(row[0])), *map(_key, row[0])} - {""}:
            if not forbidden(row[0], row[1], row[3]):
                return i, row, ""
            why = "a button of this kind is never pressed"
    return -1, [], why


def _key(name: str) -> str:
    return shown_name([name]).casefold().replace(" ", "")


def _rows(found: object) -> list[list[object]]:
    return [x for x in found if len(x) == 4] if isinstance(found, list) else []


def buttons(found: object) -> list[str]:
    """The names to choose from, in the order of the page."""
    names = (shown_name(names) for names, code, jump, around in _rows(found)
             if not jump and not forbidden(names, code, around))
    return list(dict.fromkeys(x for x in names if x))[:MAX_BUTTONS]


def leaves(url: str, page: str) -> bool:
    """Is ``url`` at another host than ``page``, or without its TLS?"""
    try:
        a, b = urlsplit(url), urlsplit(page)
        return a.netloc.lower() != b.netloc.lower() or a.scheme != b.scheme and a.scheme != "https"
    except ValueError:
        return True


# The picture is drawn from the whole document, so the document must not be much larger than the picture.
CUT = f"""(() => {{ const set = (e, more) => {{ if (e) for (const [k, v] of Object.entries(more))
    e.style.setProperty(k, v, 'important'); }};
  const d = document.documentElement, most = {{overflow: 'hidden', 'max-width': '{WIDTH}px'}};
  if (d.scrollHeight > {TALLEST} || d.scrollWidth > {WIDTH}) {{
    set(d, most); set(document.body, {{...most, 'max-height': '{TALLEST}px', position: 'relative'}}); }}
  return JSON.stringify([d.scrollWidth, d.scrollHeight]); }})()"""


def frame(known: dict[str, object], limit: int) -> bytes:
    """The answer: a line of JSON with everything short (at most 64 KB), then the HTML in UTF-8 and the
    picture, each after its length in four bytes. The other side is ``webrender._frame``."""
    known = dict(known)
    page = str(known.pop("html", "")).encode("utf-8", "replace")
    png = known.pop("picture", b"")
    png = png if isinstance(png, bytes) else b""
    url = str(known.get("url", ""))
    if len(url) > SHORT["url"]:
        known |= {"url": "", "error": "the address of the page is too long"}
    line = {k: v[:SHORT.get(k, 300)] if isinstance(v, str) else v for k, v in known.items()}
    line |= {"cut": len(page) > limit}
    page = page[:limit]
    return b"".join([json.dumps(line).encode("ascii"), b"\n", struct.pack(">I", len(page)), page,
                     struct.pack(">I", len(png)), png])


def _pass_on(a: socket.socket, b: socket.socket) -> None:
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    for s, how in ((a, socket.SHUT_RD), (b, socket.SHUT_WR)):
        try:
            s.shutdown(how)
        except OSError:
            pass


def _join(client: socket.socket, path: str) -> None:
    with client, socket.socket(socket.AF_UNIX) as out:
        try:
            out.connect(path)
        except OSError:
            return
        back = threading.Thread(target=_pass_on, args=(out, client), daemon=True)
        back.start()
        _pass_on(client, out)
        back.join()


def forward(path: str = SOCK) -> int:
    """Port of the proxy on the loopback of this sandbox: every connection goes to the unix socket."""
    server = socket.create_server(("127.0.0.1", 0), backlog=64)

    def accept() -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=_join, args=(client, path), daemon=True).start()
    threading.Thread(target=accept, daemon=True).start()
    return int(server.getsockname()[1])


def start_display() -> subprocess.Popen[bytes]:
    os.makedirs(RUNTIME, 0o700, exist_ok=True)
    proc = subprocess.Popen(["/usr/bin/broadwayd", "-a", "127.0.0.1", ":5"],  # nosec B603
                            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):            # its socket for GTK is an abstract one: ask at the one for browsers
        try:
            socket.create_connection(("127.0.0.1", 8085), 1).close()
            return proc
        except OSError:
            time.sleep(0.05)
    raise RuntimeError("no display")


def to_png(surface: object) -> bytes:  # pragma: no cover - needs cairo
    """The top of what WebKit drew, on white, never larger than ``WIDTH`` x ``TALLEST``."""
    import cairo
    size = min(surface.get_width(), WIDTH), min(surface.get_height(), TALLEST)
    if min(size) < 1:
        raise ValueError("an empty picture")
    out = cairo.ImageSurface(cairo.Format.RGB24, *size)
    pen = cairo.Context(out)
    pen.set_source_rgb(1, 1, 1)
    pen.paint()
    pen.set_source_surface(surface, 0, 0)
    pen.paint()
    out.flush()
    file = io.BytesIO()
    out.write_to_png(file)
    return file.getvalue()


def open_page(url: str, product: str, seconds: float, scroll: int, picture: bool, press: list[str],
              known: dict[str, object]) -> None:  # pragma: no cover - needs WebKitGTK
    """Fills ``known`` as it goes: it is printed as it is when the time is over."""
    begin = time.monotonic()
    os.environ.update(ENV)          # before WebKit is loaded: its processes inherit it
    start_display()
    port = forward()
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("WebKit2", "4.1")
    from gi.repository import GLib, Gtk, WebKit2

    if not Gtk.init_check(None)[0]:
        raise RuntimeError("no display")
    Gtk.Settings.get_default().set_property("gtk-xft-dpi", 96 * 1024)       # unset, WebKit scales by -1/96
    ctx = WebKit2.WebContext.new_ephemeral()        # nothing is kept
    ctx.set_cache_model(WebKit2.CacheModel.DOCUMENT_VIEWER)
    ctx.get_cookie_manager().set_accept_policy(WebKit2.CookieAcceptPolicy.NEVER)
    data = ctx.get_website_data_manager()
    data.set_network_proxy_settings(WebKit2.NetworkProxyMode.CUSTOM,
                                    WebKit2.NetworkProxySettings.new(f"http://127.0.0.1:{port}", None))
    data.set_tls_errors_policy(WebKit2.TLSErrorsPolicy.FAIL)
    view = WebKit2.WebView(web_context=ctx)
    settings = view.get_settings()
    for name in OFF:
        if settings.find_property(name) is not None:
            settings.set_property(name, picture and name == "auto-load-images")
    settings.set_user_agent(f"{settings.get_user_agent()} {product}")       # says who we are, like the engine
    window = Gtk.Window(type=Gtk.WindowType.POPUP)
    window.set_default_size(WIDTH, HEIGHT)
    view.set_size_request(WIDTH, HEIGHT)
    window.add(view)
    window.show_all()

    seen = {"finished": None, "last": time.monotonic(), "pending": 0, "since": None, "busy": 0.0,
            "height": -1, "grows": True, "home": "",         # the page that was read before the first press
            "stopped": []}      # what a press started and was not opened: (which press, address, why)
    known |= {"scrolled": 0, "end": False} if scroll else {}
    known |= {"pressed": []} if press else {}
    todo = steps(scroll, picture, press)
    last, _, _ = last_steps(seconds)

    def wrong(what: object) -> None:
        known["error"] = known["error"] or str(getattr(what, "message", what))

    def run(script: str, then: object) -> None:
        def got(v: object, res: object) -> None:
            seen["busy"] = 0.0
            seen["since"] = time.monotonic()
            try:
                then(json.loads(v.evaluate_javascript_finish(res).to_string()))
            except (GLib.Error, ValueError, TypeError) as e:
                wrong(e)
                if then in (read, name_them) and not todo or then is read and not known["html"]:
                    Gtk.main_quit()
        seen["busy"] = time.monotonic()
        view.evaluate_javascript(script, -1, "osint", None, None, got)

    def at_end(got: list[int]) -> None:
        seen["grows"], seen["height"] = got[0] > seen["height"], got[0]
        known["scrolled"] += 1

    def read(got: list[object]) -> None:
        if got[0].startswith(("http://", "https://")) or not known["html"]:     # not about:blank
            known.update(url=got[0], html=got[1])
        if scroll:
            known["end"] = not seen["grows"] or got[2] <= seen["height"]
        late()
        tell(got[3])
        if "html" not in todo:
            run(FIND, name_them)

    def name_them(got: list[object]) -> None:
        known["buttons"] = buttons(got[1])
        if not todo:
            Gtk.main_quit()

    def late() -> None:
        if seen["home"] and seen["finished"] is None:
            stay("", "the page behind it was not ready in time")
            seen["finished"] = time.monotonic()         # nobody waits for it again

    def push(name: str) -> None:
        late()
        tried = {"name": shown_name([name]), "ok": False, "why": "the page stopped answering"}
        known["pressed"].append(tried)
        # from here on it cannot go to another site; what was under way before is seen in the address
        seen["home"] = seen["home"] or known["url"]

        def done(got: list[str]) -> None:
            tried.update(ok=not got[0], why=WHY_NOT.get(got[0], ""))
            tell()

        def choose(got: list[object]) -> None:
            url, found = got
            place, row, why = button(found, name)
            why = MOVED if leaves(url, seen["home"]) else why
            if why:
                tried["why"] = why
                return
            run(press_script(place, url, row), done)
        run(FIND, choose)

    def stay(uri: str, why: str) -> None:
        if len(seen["stopped"]) < 100:
            seen["stopped"].append((known["pressed"][-1], uri if len(uri) <= 1500 else "", why))
            tell()

    def tell(frames: list[str] | tuple[str, ...] = ()) -> None:
        """Puts the first of ``stopped`` that is not only a frame in the page (an advert) into ``pressed``."""
        for tried, _uri, _why in seen["stopped"]:
            if tried["ok"]:
                tried.update(why="", address="")
        for tried, uri, why in reversed(seen["stopped"]):
            if tried["ok"] and (not uri or uri not in frames):
                tried.update(why=why, address=uri)

    def draw(got: list[int]) -> None:
        def drawn(v: object, res: object) -> None:
            try:
                known["picture"] = to_png(v.get_snapshot_finish(res))
            except Exception as e:  # noqa: BLE001 - the text of the page is there all the same
                known["picture_error"] = f"{type(e).__name__}: {getattr(e, 'message', e)}"
            Gtk.main_quit()
        seen["busy"] = time.monotonic()
        fits = got[0] <= 2 * WIDTH and got[1] <= 2 * TALLEST        # else what the window shows
        region = WebKit2.SnapshotRegion.FULL_DOCUMENT if fits else WebKit2.SnapshotRegion.VISIBLE
        view.get_snapshot(region, WebKit2.SnapshotOptions.NONE, None, drawn)

    def tick() -> bool:
        now = time.monotonic()
        if seen["busy"]:
            if now - seen["busy"] > ANSWER:
                known.setdefault("picture_error", "the page stopped answering")
                Gtk.main_quit()
            return True
        ready = settled(now, seen["finished"], seen["last"]) or now - begin > last if seen["since"] is None \
            else step_over(now, seen["since"], seen["last"], seen["pending"]) and (
                seen["finished"] is not None or not seen["home"] or now - seen["since"] >= LOAD)
        if ready and (step := next_step(todo, now - begin, seen["grows"], seconds)) is not None:
            if step == "html":
                run(READ, read)
            elif step == "picture":
                run(CUT, draw)
            elif step == "end":
                run(TO_END, at_end)
            elif isinstance(step, tuple):
                push(step[1])
            else:
                run(f"(() => {{ {BOX} box.scrollTop = {int(step)}; return '[]'; }})()", lambda _got: None)
        return True

    def changed(_v: object, event: object) -> None:
        if event == WebKit2.LoadEvent.FINISHED:
            seen["finished"] = time.monotonic()
        elif event == WebKit2.LoadEvent.STARTED:
            seen["finished"] = None

    def failed(_v: object, _event: object, uri: str, error: object) -> bool:
        if seen["home"] and getattr(error, "code", 0) == WebKit2.NetworkError.CANCELLED:
            return True                         # something later took its place
        if seen["home"] and uri:                # the page is still there: only a press led nowhere
            seen["finished"] = time.monotonic()
            stay(uri, "the page behind it did not open")
            return True
        wrong(error)
        Gtk.main_quit()
        return True

    forms = (WebKit2.NavigationType.FORM_SUBMITTED, WebKit2.NavigationType.FORM_RESUBMITTED)

    def refused(action: object, uri: str) -> str:
        """Why this is not opened. WebKitGTK does not say whether it is for the page or for a frame in it:
        after a press the same holds for frames."""
        if not uri.startswith(("http://", "https://", "about:")):
            return "it is no web address"
        if not seen["home"] or uri.startswith("about:"):
            return ""
        method = action.get_request().get_http_method() or "GET"
        if method != "GET" or action.get_navigation_type() in forms:
            return "it sends a form, which is never done"
        return "it leads to another site, which was not opened" if leaves(uri, seen["home"]) else ""

    def decide(_v: object, decision: object, kind: object) -> bool:
        if kind == WebKit2.PolicyDecisionType.RESPONSE:
            supported = decision.is_mime_type_supported()
            if decision.is_main_frame_main_resource() and (supported or not seen["home"]):
                known["status"] = decision.get_response().get_status_code()
            if supported:
                return False
            if seen["home"]:
                stay(decision.get_request().get_uri() or "", "it leads to a file, which was not opened")
            else:
                known["error"] = "a file, not a page"
        else:
            action = decision.get_navigation_action()
            uri = action.get_request().get_uri() or ""
            why = refused(action, uri)
            if kind == WebKit2.PolicyDecisionType.NEW_WINDOW_ACTION:
                why = why or "it opens a new window, which was not opened"
            if not why:
                return False
            if seen["home"]:
                stay(uri, why)
        decision.ignore()
        return True

    def window_wanted(_v: object, action: object) -> None:
        if seen["home"]:
            stay(action.get_request().get_uri() or "", "it opens a new window, which was not opened")

    def requested(_v: object, resource: object, _request: object) -> None:
        def done(*_a: object) -> None:
            seen["pending"] -= 1
            seen["last"] = time.monotonic()
        seen["last"] = time.monotonic()
        seen["pending"] += 1
        resource.connect("finished", done)          # comes after "failed", too

    def refuse(_v: object, request: object) -> bool:
        request.deny()
        return True

    view.connect("load-changed", changed)
    view.connect("load-failed", failed)
    view.connect("load-failed-with-tls-errors",
                 lambda _v, uri, *_a: failed(None, None, uri, "the certificate of the site was not accepted"))
    view.connect("web-process-terminated", lambda *_a: failed(None, None, "", STOPPED))
    view.connect("resource-load-started", requested)
    view.connect("decide-policy", decide)
    view.connect("permission-request", refuse)
    view.connect("authenticate", lambda _v, request: request.cancel() or True)
    view.connect("script-dialog", lambda *_a: True)
    view.connect("run-file-chooser", lambda _v, request: request.cancel() or True)
    view.connect("create", window_wanted)
    ctx.connect("download-started", lambda _c, download: download.cancel())
    view.load_uri(url)
    GLib.timeout_add(250, tick)
    Gtk.main()


def main(argv: list[str]) -> None:
    url, product, limit, seconds, scroll, picture, press = argv
    known: dict[str, object] = {"url": "", "status": 0, "html": "", "error": ""}
    once = threading.Lock()

    def answer() -> None:
        with once:                      # never given back: the process ends in here
            with open(1, "wb", closefd=False) as out:
                out.write(frame(known, int(limit)))
            os._exit(0)                 # broadwayd and WebKit's processes end with the sandbox
    watch = threading.Timer(float(seconds), answer)         # GLib's own timers wait for what WebKit does
    watch.daemon = True
    watch.start()
    try:
        open_page(url, product, float(seconds), int(scroll), picture == "1", json.loads(press), known)
    except Exception as e:  # noqa: BLE001 - the caller reads the reason from the answer
        known["error"] = known["error"] or f"{type(e).__name__}: {e}"
    answer()


if __name__ == "__main__":  # pragma: no cover
    main(sys.argv[1:])
