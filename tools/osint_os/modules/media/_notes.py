"""What the media modules say: (English, Korean).

The modules log the English text with its code; Studio and the report take the Korean one from here or from
their own table. ``{...}`` is filled with untrusted values: escape on render.
"""

from __future__ import annotations

import re
from typing import Any

from ...core.entities import LogEvent
from ._common import info, warn

NOTES: dict[str, tuple[str, str]] = {
    "picture_unsupported": (
        "not a picture this module can read (JPEG, PNG, WebP, GIF, BMP or TIFF)",
        "이 모듈이 읽을 수 있는 사진이 아니에요 (JPEG, PNG, WebP, GIF, BMP, TIFF)"),
    "picture_heic": (
        "HEIC and AVIF pictures cannot be read here; save the picture as JPEG or PNG first",
        "HEIC와 AVIF 사진은 여기서 읽을 수 없어요. 먼저 JPEG나 PNG로 저장하세요"),
    "picture_too_big": (
        "the picture is too big to be opened here ({size} pixels, {need} MB of memory; at most {most} MB). "
        "Save a smaller copy and add that",
        "사진이 너무 커서 여기서 열 수 없어요 ({size} 픽셀, 메모리 {need}MB 필요, 최대 {most}MB). "
        "크기를 줄여 저장한 사본을 추가하세요"),
    "no_codes": (
        "no readable code found. A small, blurred or covered code can be missed",
        "읽을 수 있는 코드가 없어요. 작거나 흐리거나 가려진 코드는 놓칠 수 있어요"),
    "code_secret": (
        "a code holds what looks like a secret ({kind}); it was left out. Look at the picture for the rest",
        "코드에 비밀 정보로 보이는 것이 있어서 뺐어요 ({kind}). 나머지는 사진에서 확인하세요"),
    "code_wifi": (
        "a code gives access to the Wi-Fi network {network}; a password in it was not kept",
        "Wi-Fi {network}에 접속하는 코드예요. 비밀번호가 있어도 저장하지 않았어요"),
    "code_hidden": (
        "a code contains invisible or control characters; they are shown as \\u....",
        "코드에 보이지 않는 문자나 제어 문자가 있어요. \\u.... 형태로 표시했어요"),
    "code_cut": (
        "a code holds more than 4 KB; only the beginning is kept",
        "4KB보다 긴 코드는 앞부분만 저장했어요"),
    "codes_more": (
        "more than 50 codes in this picture; the first 50 are kept",
        "사진에 코드가 50개보다 많아서 처음 50개만 저장했어요"),
    "c2pa_valid": (
        "signature valid: signed by {signer} with {tool}, unchanged since. That says who signed, not that "
        "the scene is true (list of known signers of {date})",
        "서명이 유효해요. {signer}이(가) {tool}(으)로 서명했고 그 뒤로 바뀌지 않았어요. 누가 "
        "서명했는지 알려 줄 뿐, 장면이 사실이라는 뜻은 아니에요 (서명자 목록 {date})"),
    "c2pa_unknown_signer": (
        "signed, and unchanged since, but the signer is not confirmed: {reason}. The name {signer} is only "
        "what the file says (list of known signers of {date})",
        "서명이 있고 그 뒤로 바뀌지 않았지만, 서명자를 확인할 수 없어요: {reason}. {signer}(이)라는 "
        "이름은 파일에 적힌 것일 뿐이에요 (서명자 목록 {date})"),
    "c2pa_altered": (
        "the file does not match its signature: it was changed or damaged after {signer} is said to have "
        "signed it",
        "파일이 서명과 맞지 않아요. {signer}이(가) 서명했다고 적힌 뒤에 바뀌었거나 손상됐어요"),
    "c2pa_none": (
        "no C2PA signature in this file. That proves nothing: most pictures have none, and many sites remove "
        "it",
        "이 파일에는 C2PA 서명이 없어요. 이것만으로는 아무것도 알 수 없어요. 서명이 없는 사진이 대부분이고, "
        "서명을 지우는 사이트도 많아요"),
    "c2pa_remote": (
        "the file only points to a signature kept at {host}; it was not fetched",
        "서명이 파일 안에 없고 {host}에 있다고만 적혀 있어요. 가져오지 않았어요"),
    "c2pa_older": (
        "an earlier version named inside the signature does not check out ({codes})",
        "서명 안에 적힌 이전 버전은 확인되지 않아요 ({codes})"),
    "c2pa_uncovered": (
        "the signature leaves out parts of the file; a change there would not be noticed",
        "서명에 포함되지 않은 부분이 있어요. 그 부분이 바뀌어도 알 수 없어요"),
    "c2pa_time": (
        "the time of signing is what the file says; who confirmed it was not checked",
        "서명 시각은 파일에 적힌 값이에요. 누가 확인했는지는 검사하지 않았어요"),
    "c2pa_draft": (
        "the file holds a signature in an early draft form of C2PA that cannot be checked",
        "초기 초안 형식의 C2PA 서명이 있어서 확인할 수 없어요"),
    "c2pa_unsupported": (
        "this kind of file cannot be checked for a C2PA signature",
        "이 종류의 파일은 C2PA 서명을 확인할 수 없어요"),
    "video_unsupported": (
        "not a video this module can read (MP4, MOV, MKV, WebM, AVI, MPEG or WMV)",
        "이 모듈이 읽을 수 있는 동영상이 아니에요 (MP4, MOV, MKV, WebM, AVI, MPEG, WMV)"),
    "looks_alike": (
        "looks alike: {other} (distance {distance} of 64). Compare the two pictures yourself",
        "비슷해 보이는 사진: {other} (차이 64 중 {distance}). 두 사진을 직접 비교하세요"),
    "no_text": (
        "no readable text found",
        "읽을 수 있는 글자를 찾지 못했어요"),
    "text_secret": (
        "the text in the picture holds what looks like a secret ({kind}); that part was left out. Look at "
        "the "
        "picture for the rest",
        "사진 속 글자에 비밀 정보로 보이는 것이 있어서 그 부분은 뺐어요 ({kind}). 나머지는 사진에서 "
        "확인하세요"),
    "text_more": (
        "{left} more {what} were found; there were too many to keep them all",
        "{what} {left}개를 더 찾았지만 너무 많아서 모두 저장하지는 못했어요"),
    "text_end": (
        "only the first {read} characters were looked through; the {left} after them were not",
        "처음 {read}자만 살펴봤어요. 그 뒤 {left}자는 확인하지 않았어요"),
    "ocr_lang_missing": (
        "these languages are not installed for text recognition: {langs}",
        "글자 인식에 쓸 언어가 설치되어 있지 않아요: {langs}"),
    "sun_today": (
        "this place has no date, so the sun of today is shown",
        "이 장소에는 날짜가 없어서 오늘의 태양을 보여 줘요"),
    "sun_date_only": (
        "the time has no time zone, so only its date is used",
        "시각에 시간대가 없어서 날짜만 사용했어요"),
    "link_nothing": (
        "nothing can be told from the text of this link alone. It was not opened",
        "링크 글자만으로는 알 수 있는 것이 없어요. 링크는 열지 않았어요"),
    "link_target": (
        "this link leads on to an address at {host}. It was not opened",
        "이 링크 안에 {host} 주소가 들어 있어요. 링크는 열지 않았어요"),
    "link_deep": (
        "more than 5 links are packed into each other; only the outer ones were unpacked",
        "링크가 5겹보다 많이 겹쳐 있어서 바깥쪽만 풀었어요"),
    "link_secret": (
        "the address inside holds what looks like a secret ({kind}); only its site is kept",
        "안에 든 주소에 비밀 정보로 보이는 것이 있어서 사이트 이름만 저장했어요 ({kind})"),
    "link_sharer": (
        "these parts of the link can point to the person who shared or received it: {names}. Remove them "
        "before you pass the link on",
        "링크의 이 부분은 공유한 사람이나 받은 사람을 가리킬 수 있어요: {names}. 다른 곳에 전달하기 전에 "
        "지우세요"),
    "link_tracking": (
        "these parts of the link are there for counting and tracking: {names}",
        "링크의 이 부분은 방문 집계와 추적에 쓰여요: {names}"),
    "link_time_x_post": (
        "{time}: this post on X was made, from the number of the post",
        "{time}: X 게시물이 만들어진 때예요. 게시물 번호로 계산했어요"),
    "link_time_x_account": (
        "{time}: this account on X was made, from the number of the account",
        "{time}: X 계정이 만들어진 때예요. 계정 번호로 계산했어요"),
    "link_time_discord_message": (
        "{time}: this Discord message was sent, from the number of the message",
        "{time}: Discord 메시지를 보낸 때예요. 메시지 번호로 계산했어요"),
    "link_time_discord_channel": (
        "{time}: this Discord channel was made, from the number of the channel",
        "{time}: Discord 채널이 만들어진 때예요. 채널 번호로 계산했어요"),
    "link_time_discord_server": (
        "{time}: this Discord server was made, from the number of the server",
        "{time}: Discord 서버가 만들어진 때예요. 서버 번호로 계산했어요"),
    "link_time_discord_account": (
        "{time}: this Discord account was made, from the number of the account",
        "{time}: Discord 계정이 만들어진 때예요. 계정 번호로 계산했어요"),
    "link_time_discord_file": (
        "{time}: this file was put on Discord, from the number of the file",
        "{time}: Discord에 파일을 올린 때예요. 파일 번호로 계산했어요"),
    "link_time_mastodon_post": (
        "{time}: this post was made, if the site runs Mastodon; from the number of the post",
        "{time}: Mastodon을 쓰는 사이트라면 게시물이 만들어진 때예요. 게시물 번호로 계산했어요"),
    "link_time_tiktok_video": (
        "{time}: this TikTok video was made, unconfirmed: TikTok does not document its numbers",
        "{time}: TikTok 영상이 만들어진 때로 보이지만 확인되지 않았어요. TikTok은 번호의 뜻을 공개하지 "
        "않아요"),
    "link_time_uuid": (
        "{time}: an id in the link was made (UUID with a time in it)",
        "{time}: 링크 속 ID가 만들어진 때예요 (시각이 든 UUID)"),
    "link_time_ulid": (
        "{time}: an id in the link was made (ULID)",
        "{time}: 링크 속 ID가 만들어진 때예요 (ULID)"),
    "link_time_objectid": (
        "{time}: an id in the link was made, unconfirmed: it has the form of a MongoDB id, but can be a "
        "random number",
        "{time}: 링크 속 ID가 만들어진 때로 보이지만 확인되지 않았어요. MongoDB ID 모양이지만 무작위 번호일 "
        "수도 있어요"),
    "chat_unsupported": (
        "not checked: no chat export this check can read. It reads KakaoTalk and WhatsApp as a text "
        "file, Telegram as JSON (not HTML) and a mailbox as mbox",
        "확인하지 않았어요. 읽을 수 있는 대화 내보내기가 아니에요. 카카오톡과 WhatsApp은 텍스트 파일, "
        "Telegram은 JSON(HTML은 안 됨), 메일함은 mbox만 읽어요"),
    "chat_archive": (
        "not checked: archives are not opened. Unpack it and add the text or JSON file in it",
        "확인하지 않았어요. 압축 파일은 열지 않아요. 압축을 풀고 안에 든 텍스트나 JSON 파일을 추가하세요"),
    "chat_summary": (
        "{messages} messages, {people} people ({format}). The texts stay in the file",
        "메시지 {messages}개, 참여자 {people}명 ({format}). 메시지 내용은 파일에만 있어요"),
    "chat_period": (
        "from {first} to {last} ({zone})",
        "{first}부터 {last}까지 ({zone})"),
    "chat_dates_unknown": (
        "the dates are left out: the file does not show whether the day or the month comes first",
        "날짜를 뺐어요. 일과 월 중 무엇이 먼저인지 파일만으로는 알 수 없어요"),
    "chat_more": (
        "{left} more links, addresses and numbers were found; only the {kept} most frequent are kept",
        "링크, 주소, 번호를 {left}개 더 찾았지만 가장 자주 나온 {kept}개만 저장했어요"),
    "chat_more_people": (
        "{left} more people took part; only the {kept} who wrote most are kept",
        "참여자가 {left}명 더 있지만 가장 많이 쓴 {kept}명만 저장했어요"),
    "chat_secret": (
        "{count} links or names held what looks like a secret; of a link only the site is kept, a name is "
        "left out",
        "비밀 정보로 보이는 것이 든 링크나 이름이 {count}개 있어요. 링크는 사이트 이름만 저장하고 이름은 "
        "뺐어요"),
    "chat_stopped": (
        "only the beginning was read: the check stops after {limit}. The numbers are too low",
        "앞부분만 읽었어요. {limit}까지만 확인해요. 실제 수는 더 많아요"),
    "chat_damaged": (
        "the file is damaged or cut off; what could be read before that is shown",
        "파일이 손상됐거나 중간에 끊겼어요. 그 앞까지 읽은 내용만 보여 줘요"),
    "chat_long": (
        "{count} messages were too long; only their beginning was read",
        "너무 긴 메시지 {count}개는 앞부분만 읽었어요"),
    "chat_unreadable": (
        "{count} messages could not be read and are missing here",
        "메시지 {count}개는 읽을 수 없어서 빠졌어요"),
}

#: ``kind`` of a code whose content is left out
SECRETS: dict[str, tuple[str, str]] = {
    "two_factor": ("key of a two-factor login", "2단계 인증 키"),
    "private_key": ("private key", "개인 키"),
    "possible_key": ("possibly a key or a password", "키나 비밀번호일 수 있음"),
    "recovery_phrase": ("recovery phrase of a wallet", "지갑 복구 문구"),
    "password": ("password, or an address with a password", "비밀번호 또는 비밀번호가 든 주소"),
    "login": ("login or device link", "로그인 또는 기기 연결"),
    "token": ("access token", "접근 토큰"),
    "esim": ("activation code of a SIM", "eSIM 활성화 코드"),
    "pairing": ("pairing code of a device", "기기 연결 코드"),
    "health": ("health certificate", "건강 증명서"),
    "id_document": ("identity document", "신분증"),
}

#: ``reason`` of the result ``unknown_signer``, and other words that stand in a note
REASONS: dict[str, tuple[str, str]] = {
    "not_listed": ("not on the list", "목록에 없음"),
    "no_list": ("there is no list on this computer", "이 컴퓨터에 목록이 없음"),
    "revoked": ("the certificate was withdrawn", "인증서가 취소됨"),
    "expired": ("the certificate was not valid at that time", "그 시점에 인증서가 유효하지 않음"),
    "invalid": ("the certificate is not fit for signing", "서명에 쓸 수 없는 인증서"),
    # words in the notes of media.chat_export
    "seconds": ("45 seconds", "45초"),
    "messages": ("1 million messages", "메시지 100만 개"),
    "utc": ("UTC", "세계 표준시(UTC)"),
    "local": ("time of the phone or computer that made the file", "파일을 만든 휴대폰이나 컴퓨터의 시각"),
    "mbox": ("mailbox", "메일함"),
    # what the note text_more counts
    "kind_email": ("e-mail addresses", "이메일 주소"),
    "kind_url": ("links", "링크"),
    "kind_phone": ("phone numbers", "전화번호"),
    "kind_username": ("user names", "사용자 이름"),
    "kind_ip": ("IP addresses", "IP 주소"),
    "kind_domain": ("domains", "도메인"),
    "kind_geo": ("positions", "좌표"),
    "kind_crypto_address": ("wallet addresses", "지갑 주소"),
    "kind_fields": ("labelled lines", "이름표가 붙은 항목"),
    "kind_dates": ("dates", "날짜"),
    "kind_other": ("clues of other kinds", "그 밖의 단서"),
    "kind_hops": ("mail servers on the way", "거쳐 온 메일 서버"),
    "kind_auth": ("results of sender checks", "발신자 확인 결과"),
    "kind_header": ("addresses in the header", "헤더에 있는 주소"),
    "kind_header_chars": ("characters of long headers", "긴 헤더의 글자"),
    "kind_body_chars": ("characters of the message text", "본문 글자"),
    "kind_links": ("links whose text names another site", "글자와 다른 곳으로 가는 링크"),
}


def text(code: str, lang: str = "en", **values: Any) -> str:
    """One pass over the template: values are never read as a format string."""
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m[1], "")), NOTES[code][lang == "ko"])


def part() -> LogEvent:
    """Goes with every note that names something left out: a report then says that the answer is not whole."""
    return warn("only a part of what is in the file was kept; the file itself has the rest", "partial")


def say(code: str, *, warning: bool = False, **values: Any) -> LogEvent:
    return (warn if warning else info)(text(code, **values), code)
