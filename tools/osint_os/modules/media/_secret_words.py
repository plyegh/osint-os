"""Words for a secret with a value next to them: ``Password: ...``, ``비밀번호 ...``, ``Backup codes 1234``.

Pure functions over untrusted text that ``_secrets.forms`` has brought into one form. Accents are taken off
and letters that only look Latin (Cyrillic, Greek) are read as Latin too. What counts as a value depends on
what stands between: after ``:`` nearly everything does, after a space or a line end only what looks like one.
"""

from __future__ import annotations

import re
import unicodedata

_LOOK_ALIKE = str.maketrans(
    "аеорсухкмтвнііјѕһԁԛԝɡАВЕКМНОРСТУХІЈЅαορνυικτχεΑΒΕΖΗΙΚΜΝΟΡΤΥΧłıøđŁØ",
    "aeopcyxkmtbhiijshdqwgABEKMHOPCTYXIJSaopvuiktxeABEZHIKMNOPTYXliodLO")


def plain_letters(s: str) -> str:
    """Without accents: ``contraseña`` as ``contrasena``."""
    if s.isascii():
        return s
    bare = "".join(c for c in unicodedata.normalize("NFD", s) if not "\u0300" <= c <= "\u036f")
    return unicodedata.normalize("NFC", bare).replace("’", "'")


def look_alikes(s: str) -> str:
    return s.translate(_LOOK_ALIKE)


def _words(*rx: str) -> str:
    return plain_letters("|".join(rx))


#: what follows a colon is the secret, whatever it looks like
_PASSWORD = _words(
    r"pass[ _-]?(?:words?|wd|phrase|code)|pwd|pw|psk|passwor[td]|kennwort|codewort|wachtwoord|contraseña",
    r"senha|palavra[ -]passe|mot de passe|mdp|parola d'ordine|parola|hasło|heslo|lösenord|adgangskode",
    r"salasana|şifre|jelszó|mật khẩu|kata sandi|пароль",
    r"비밀 ?번호|비번|패스 ?워드|패스 ?코드|암호|핀 ?번호|パスワード|パスコード|暗証番号|合言葉|密码|密碼"
    r"|口令|รหัสผ่าน|पासवर्ड",
    r"كلمة (?:ال)?(?:مرور|سر)")
#: the value has to look like a code or a number
_CODE = _words(
    r"(?:verification|security|access|backup|recovery|auth(?:entication|orization)?|one[ -]?time|2fa|mfa|totp"
    r"|otp|login|sign[ -]?in|door|gate|entry|unlock|alarm|safe|locker|activation|invit(?:e|ation)|reset"
    r"|pairing|secret|private|setup|set-up|api|wi-?fi|wlan|wpa[23]?|network|encryption|signing|master)"
    r"[ _-]?(?:codes?|keys?|pins?)",
    r"인증 ?(?:번호|코드)|보안 ?(?:코드|키|번호)|확인 ?코드|(?:복구|백업) ?(?:코드|키)"
    r"|(?:개인|비밀|설정|시크릿|액세스|암호화|접근) ?키|출입 ?(?:번호|코드)",
    r"認証(?:コード|番号)|確認コード|秘密鍵|暗号化?キー|セキュリティコード|リカバリーコード",
    r"验证码|驗證碼|校验码|动态码|私钥|私鑰|密钥|密鑰|恢复码",
    r"код (?:доступа|подтверждения|безопасности)|(?:секретный|приватный|закрытый) ключ|пин-?код",
    r"c[óo]digo de (?:acceso|verificaci[óo]n|seguridad|acesso|verifica[çc][ãa]o|seguran[çc]a)"
    r"|(?:llave|clave|chave) (?:privada|secreta|de (?:acceso|acesso))",
    r"code (?:d'acc[èe]s|secret|de (?:v[ée]rification|s[ée]curit[ée]))"
    r"|cl[ée] (?:wi-?fi|priv[ée]e|secr[èe]te|wpa|api|de s[ée]curit[ée])",
    r"(?:zugangs|sicherheits|best[äa]tigungs|t[üu]r)code|(?:wlan|wi-?fi|netzwerk|geheimer"
    r"|privater)[ -]?schl[üu]ssel",
    r"toegangscode|zugangsdaten|(?:safe|lock|vault) combination|login data")
#: words with many other meanings
_WEAK = _words(r"pass|pin|secret|token|credentials?|clave|llave|chave|cl[ée]|schl[üu]ssel|key|psk|ключ"
               r"|phpsessid|cookie|sessionid")
_NAMES = (r"(?<=[a-z0-9])(?:Key|Token|Secret|Password|Passwd|Pass|Pwd)"
          r"|(?<=[A-Z0-9_])(?:PASS|PASSWORD|PASSWD|PWD|SECRET|TOKEN)|(?<=[A-Z0-9]_)KEY")
_I = re.IGNORECASE
_LABELS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("password", re.compile(rf"(?<![a-z])(?:{_PASSWORD})(?![a-z])", _I)),
    ("code", re.compile(rf"(?<![a-z])(?:{_CODE})(?![a-z])", _I)),
    ("code", re.compile(rf"(?:{_NAMES})(?![A-Za-z])")),
    ("weak", re.compile(rf"(?<![a-z])(?:{_WEAK})(?![a-z])", _I)),
)
ANY = re.compile(rf"(?<![a-z])(?:{_PASSWORD}|{_CODE}|{_WEAK})(?![a-z])", _I)

_MORE = re.compile(r"seed|phrase|frase|시드|복구|助记词|wallet|wpa|" + _NAMES, _I)

_BETWEEN = re.compile(r"(?:는|은|가|이|は|が|是|为|為)?[\"')\]*]{0,3}([^\S\n]*)"
                      r"(?:(:|=>?|-+>|→|⇒|[-–—](?=\s)|/(?=\s)|\b(?:is|ist|est|es|e|lautet)\b(?=\s))\s*"
                      r"|(\n)\s*|)[\"'\[(*]{0,3}",
                      _I)
_FURTHER = re.compile(r"(?:[ -][^\s:=→]{1,20}){1,4}\s?[:=→]\s{0,5}")       # "Password for the guests: ..."
_PARTICLE = re.compile(r"[는은가이はが是为為]")
_TOKEN = re.compile(r"[^\s\"'<>;,()\[\]{}|]+")
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://|www\.|[\w.+-]{1,64}@[\w-]{1,63}\.\w", _I)
_AMOUNT = re.compile(r"\d+(?:[.,:]\d+)*(?:st|nd|rd|th|[a-z]{1,2}|%)?", _I)      # 1st, 24h, 09:45, 500g
_PHONE = re.compile(r"0\d{1,3}-\d{3,4}-\d{4}|1[568]\d\d-\d{4}|\+\d[\d -]{6,}")
_NOTHING = frozenset((
    "none no not na n/a required needed necessary protected manager generator recovery protection settings "
    "security reset change changed forgot forgotten remember login log continue submit cancel show hide sign "
    "username user email please confirm confirmation help policy rules length strength wrong ask "
    "see free open optional repeat again expired visitor visitors weekend adult adults student season "
    "members member holder holders renewal registration information authentication verification instructions "
    "없음 없어요 필요없음 불필요 무료 문의 변경 오류 분실 keine nein ohne aucun ninguna ninguno nenhuma нет "
    "无 無 なし").split())
_GROUPS = re.compile(r"[A-Za-z0-9]{2,8}(?:[ -][A-Za-z0-9]{2,8}){1,15}(?![A-Za-z0-9])")


def code_like(tok: str, least: int = 6) -> bool:
    """Letters and digits mixed, or a sign or a change of case within: nobody writes a word that way."""
    tok = tok.strip(".,:!?*…") + ("!" if tok.endswith("!") else "")
    if len(tok) < least or not tok.isascii() or _ADDRESS.match(tok) or _AMOUNT.fullmatch(tok):
        return False
    letters, digits = any(c.isalpha() for c in tok), any(c.isdigit() for c in tok)
    return letters and (digits or bool(re.search(r"[a-z][A-Z]|\w[!@#$%^&*+=]\w", tok)))


def _number(s: str, least: int = 4) -> bool:
    """``*2580#``, ``482 913``, ``4821-9931``; no telephone number."""
    m = re.match(r"[*#]?\d(?:[ -]?\d)*", s)
    if not m or _PHONE.match(s) or re.match(r"[.,:/]\d", s[m.end():]):
        return False
    return least <= sum(c.isdigit() for c in m[0]) <= 40


def _groups(s: str) -> bool:
    """``jbsw y3dp ehpk 3pxp``: groups of the same length with letters and digits."""
    m = _GROUPS.match(s)
    parts = re.split("[ -]", m[0]) if m else []
    return len(parts) >= 3 and len({len(p) for p in parts[:-1]}) == 1 and any(
        c.isdigit() for c in m[0]) and any(c.isalpha() for c in m[0]) if m else False


def _is_value(kind: str, after: str) -> bool:
    """``after``: the text behind the label. Is a value there?"""
    if after[:1].isalpha() and not after[0].isascii() and not (
            _PARTICLE.match(after) and not after[1:2].isalpha()):
        return False                    # 비밀번호를 ..., 암호화폐
    m = _BETWEEN.match(after)
    if m is None:                       # pragma: no cover - every part of it may be empty
        return False
    told, below = bool(m[2]), bool(m[3]) or "\n" in m[0]
    rest = after[m.end():]
    if not (told or below or m[1] or after[:1].isascii()):
        return False
    line = rest.partition("\n")[0].strip()
    t = _TOKEN.match(line)
    if t is None:
        return False
    first = t[0]
    alone = not line[t.end():].strip(" .!\"'*)]}")
    bare = first.strip(".,:!?").lower()
    if _ADDRESS.match(first) or bare in _NOTHING:
        return False
    if code_like(first) or _groups(line) or kind != "weak" and _number(line):
        return kind != "weak" or told or below or code_like(first, 7) and not first.isupper()
    if kind == "weak":
        return told and (_number(line) or alone and len(bare) >= 4 and not _AMOUNT.fullmatch(first)) \
            or not told and not below and _number(line) and len(bare) >= 4 and first[:1] in "0123456789*#"
    if below:                           # a table or a form: the value is the only word, or one of them
        words = line.split()
        word = alone and first.isascii() and first.isalpha() and len(bare) >= 5
        return any(code_like(w) for w in words) or word and (first.islower() or told)
    if told:
        return kind == "password" and not re.match(r"\d+\s+[^\W\d_]{2,}", line)
    return kind == "password" and alone and first.isascii() and first.isalpha() and len(bare) >= 8


def labelled(s: str) -> str | None:
    """Kind of secret when a word for one has a value next to it."""
    one = plain_letters(s)
    for text in dict.fromkeys((one, look_alikes(one), _spaced(one))):
        for kind, rx in _LABELS:
            for m in list(rx.finditer(text))[:200]:
                after = text[m.end():m.end() + 300]
                further = kind != "weak" or m[0].lower() in ("clave", "schlussel")
                far = _FURTHER.match(after) if further else None
                if _is_value(kind, after) or far and _strict(after[far.end():]):
                    return _kind_of(m[0], after)
    return None


def _strict(value: str) -> bool:
    line = value.partition("\n")[0]
    t = _TOKEN.match(line)
    return t is not None and not _ADDRESS.match(t[0]) and (code_like(t[0]) or _number(line) or _groups(line))


def _kind_of(label: str, after: str) -> str:
    low = label.lower()
    if re.search(r"2fa|mfa|totp|otp|setup|설정", low):
        return "two_factor"
    if re.search(r"priva|개인|秘密|私|приват|закрыт|secret|секрет|시크릿|비밀 ?키", low):
        return "private_key"
    if re.search(r"token|cookie|sess", low):
        return "token"
    return "possible_key" if re.search(r"key$|키$|密钥|密鑰|ключ|schlussel", low) else "password"


def _spaced(s: str) -> str:
    """``p a s s w o r d`` as one word."""
    return re.sub(r"(?<!\S)(?:[^\W\d_] ){3,30}[^\W\d_](?!\w)", lambda m: m[0].replace(" ", ""), s)


# ---------------------------------------------------------------- a password beside a name
_ACCOUNT = re.compile(
    r"[\w.+-]{1,64}@[\w-]{1,63}\.\w|(?<![a-z])(?:user(?:name)?|login|root|admin(?:istrator)?|ssh(?!-)|rdp"
    r"|ftp|smtp|ssid"
    r"|wi-?fi|wlan|account|usuario|benutzer\w{0,8}|utilisateur)(?![a-z])|계정|아이디|와이파이"
    r"|(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])", _I)
_NAME_BEFORE = re.compile(r"(?:network|ssid|name|네트워크|이름|망|red|netz|user(?:name)?"
                          r"|id)\s{0,3}[:=]?\s{0,3}$", _I)
_MAIL_AND = re.compile(r"[\w.+-]{1,64}@[\w-]{1,63}(?:\.[\w-]{1,63}){1,4}\s?[:|]\s?(\S{6,64})")


def beside_a_name(s: str) -> bool:
    """``kim@example.org / Hunter2Xyz``, ``root@10.0.0.5 Hunter2Xyz``, ``SSID Cafe WPA2 sunflower88``."""
    if any(any(c.isdigit() for c in m[1]) and code_like(m[1]) for m in _MAIL_AND.finditer(s)):
        return True
    if re.search(r"\bwpa[23]?(?:[ /-](?:psk|personal))?\s+(?=\S*\d)(?=\S*[a-z])\S{8,63}(?!\S)", s, _I):
        return True
    if not _ACCOUNT.search(s):
        return False
    for m in re.finditer(r"[^\s\"'<>;,()\[\]{}|/]+", s):
        tok = m[0].strip(".,:/")
        if not 7 <= len(tok) <= 40 or not code_like(tok) or re.search("[:=]", tok) or "@" in tok[1:-1]:
            continue
        if all(re.search(c, tok) for c in ("[a-z]", "[A-Z]", "[0-9]")) and not _NAME_BEFORE.search(
                s[max(0, m.start() - 20):m.start()]):
            return True
    return False


BACKWARDS = re.compile(r"drowssap|esarhpssap", _I)
CARD_CODE = re.compile(r"(?<![a-z])(?:cvv2?|cvc2?|cvn)(?![a-z])\D{0,3}\d{3,4}(?!\d)", _I)
WIFI = re.compile(r"(?<![a-z])wi-?fi\s?[:;]\s?(?=[a-z][a-z0-9]{0,2}\s?:)", _I)


def may_be_label(line: str) -> bool:
    """Whether the value of ``line`` may stand below it. Quick: it is asked for every line of a page."""
    one = look_alikes(plain_letters(line))
    return any(rx.search(x) for x in (line, one, _spaced(one)) for rx in (ANY, _MORE, _ACCOUNT))


def strong(line: str) -> bool:
    """One word that nobody would write as a word: a password in a table."""
    line = line.strip()
    return len(line.split()) == 1 and code_like(line) and not re.fullmatch(r"[A-Z0-9-]+", line)
