"""What media.codes, media.signature, media.frames and the "looks alike" links say: (English, Korean).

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
    "ocr_lang_missing": (
        "these languages are not installed for text recognition: {langs}",
        "글자 인식에 쓸 언어가 설치되어 있지 않아요: {langs}"),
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

#: ``reason`` of the result ``unknown_signer``
REASONS: dict[str, tuple[str, str]] = {
    "not_listed": ("not on the list", "목록에 없음"),
    "no_list": ("there is no list on this computer", "이 컴퓨터에 목록이 없음"),
    "revoked": ("the certificate was withdrawn", "인증서가 취소됨"),
    "expired": ("the certificate was not valid at that time", "그 시점에 인증서가 유효하지 않음"),
    "invalid": ("the certificate is not fit for signing", "서명에 쓸 수 없는 인증서"),
}


def text(code: str, lang: str = "en", **values: Any) -> str:
    """One pass over the template: values are never read as a format string."""
    return re.sub(r"\{(\w+)\}", lambda m: str(values.get(m[1], "")), NOTES[code][lang == "ko"])


def say(code: str, *, warning: bool = False, **values: Any) -> LogEvent:
    return (warn if warning else info)(text(code, **values), code)
