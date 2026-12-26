"""Crypto-address modules (passive; no wallet software, no keys, no node).

* ``person.crypto_address`` — **offline** validation: Base58Check (Bitcoin P2PKH/P2SH,
  Litecoin, Dogecoin, Tron, Bitcoin testnet), Bech32/Bech32m SegWit (BIP-173/BIP-350:
  ``bc``/``tb``/``ltc``) and Ethereum EIP-55 mixed-case checksums (Keccak-256 implemented here,
  ``hashlib.sha3_256`` is the NIST variant and gives different digests). Adds block-explorer
  links as attributes (never fetched).
* ``person.btc_explorer`` — public Esplora JSON API (``mempool.space``, falling back to
  ``blockstream.info``) for a *valid Bitcoin mainnet* address: confirmed balance, received/sent
  totals and transaction counts only. No transaction lists, no clustering, no address-label or
  "abuse report" databases.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import AsyncIterator
from typing import Any

from ...core.entities import Entity, Finding
from ...core.module import Context, Module, ModuleError
from ._common import as_dict, fetch_json, mk, opt
from ._common import info as note
from ._links import catalog_tools, path_quote

# ---------------------------------------------------------------- Keccak-256 (Ethereum flavour)
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)  # fmt: skip
# rotation offsets, index x + 5*y
_ROT = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)
_M64 = (1 << 64) - 1


def _rol(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a: list[int]) -> list[int]:
    for rc in _RC:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol(a[x + 5 * y], _ROT[x + 5 * y])
        a = [
            b[i] ^ (~b[(i % 5 + 1) % 5 + 5 * (i // 5)] & b[(i % 5 + 2) % 5 + 5 * (i // 5)]) for i in range(25)
        ]
        a[0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    """Original Keccak-256 (pad10*1 with domain byte 0x01), as used by Ethereum."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    msg.extend(b"\x00" * (-len(msg) % rate))
    msg[-1] |= 0x80
    st = [0] * 25
    for off in range(0, len(msg), rate):
        for i in range(rate // 8):
            st[i] ^= int.from_bytes(msg[off + 8 * i : off + 8 * i + 8], "little")
        st = _keccak_f(st)
    return b"".join(st[i].to_bytes(8, "little") for i in range(4))


def eip55(addr_hex40: str) -> str:
    """EIP-55 checksummed form of a 40-hex-digit address (without 0x)."""
    low = addr_hex40.lower()
    h = keccak256(low.encode()).hex()
    return "0x" + "".join(
        ch.upper() if ch.isalpha() and int(h[i], 16) >= 8 else ch for i, ch in enumerate(low)
    )


# ---------------------------------------------------------------- Base58Check
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_IDX = {c: i for i, c in enumerate(_B58)}
_B58_VERSIONS: dict[int, tuple[str, str, str]] = {
    0x00: ("bitcoin", "mainnet", "p2pkh"),
    0x05: ("bitcoin", "mainnet", "p2sh"),
    0x6F: ("bitcoin", "testnet", "p2pkh"),
    0xC4: ("bitcoin", "testnet", "p2sh"),
    0x30: ("litecoin", "mainnet", "p2pkh"),
    0x32: ("litecoin", "mainnet", "p2sh"),
    0x1E: ("dogecoin", "mainnet", "p2pkh"),
    0x16: ("dogecoin", "mainnet", "p2sh"),
    0x41: ("tron", "mainnet", "account"),
}


def b58decode_check(s: str) -> bytes | None:
    """Payload (version byte + hash) of a Base58Check string, or None if malformed/bad checksum."""
    if not 20 <= len(s) <= 50:
        return None
    n = 0
    for ch in s:
        i = _B58_IDX.get(ch)
        if i is None:
            return None
        n = n * 58 + i
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw
    if len(raw) < 5:
        return None
    body, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(body).digest()).digest()[:4] != chk:
        return None
    return body


# ---------------------------------------------------------------- Bech32 / Bech32m (BIP-173/350)
_B32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_B32_IDX = {c: i for i, c in enumerate(_B32)}
_BECH32_CONST, _BECH32M_CONST = 1, 0x2BC830A3
_BECH32_HRPS: dict[str, tuple[str, str]] = {
    "bc": ("bitcoin", "mainnet"),
    "tb": ("bitcoin", "testnet"),
    "ltc": ("litecoin", "mainnet"),
    "tltc": ("litecoin", "testnet"),
}


def _polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: list[int], frombits: int, tobits: int) -> list[int] | None:
    acc = bits = 0
    out: list[int] = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & maxv)
    if bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return out


def segwit_decode(addr: str) -> dict[str, Any] | None:
    """Decode a SegWit address; None if invalid (checksum, variant, program length, case mix)."""
    if not 8 <= len(addr) <= 90 or any(ord(c) < 33 or ord(c) > 126 for c in addr):
        return None
    if addr.lower() != addr and addr.upper() != addr:
        return None
    a = addr.lower()
    pos = a.rfind("1")
    if pos < 1 or pos + 7 > len(a):
        return None
    hrp = a[:pos]
    try:
        data = [_B32_IDX[c] for c in a[pos + 1 :]]
    except KeyError:
        return None
    const = _polymod(_hrp_expand(hrp) + data)
    if const not in (_BECH32_CONST, _BECH32M_CONST) or not data:
        return None
    ver = data[0]
    prog = _convertbits(data[1:-6], 5, 8)
    if prog is None or ver > 16 or not 2 <= len(prog) <= 40:
        return None
    if ver == 0 and (len(prog) not in (20, 32) or const != _BECH32_CONST):
        return None
    if ver != 0 and const != _BECH32M_CONST:
        return None
    kind = {(0, 20): "p2wpkh", (0, 32): "p2wsh", (1, 32): "p2tr"}.get((ver, len(prog)), f"witness_v{ver}")
    return {"hrp": hrp, "witness_version": ver, "program_length": len(prog), "type": kind, "canonical": a}


# ---------------------------------------------------------------- classification
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def classify(value: str) -> dict[str, Any]:
    """Offline validation result for a crypto-address string."""
    v = value.strip()
    if _ETH_RE.match(v):
        body = v[2:]
        checksummed = eip55(body)
        if body == body.lower() or body == body.upper():
            chk = "absent (single case)"
            valid = True
        else:
            valid = v == checksummed
            chk = "valid EIP-55" if valid else "INVALID EIP-55 checksum (typo or tampered address)"
        return {
            "chain": "ethereum/evm",
            "network": "mainnet or any EVM chain",
            "type": "account",
            "encoding": "hex",
            "valid": valid,
            "checksum": chk,
            "canonical": checksummed,
        }
    sw = segwit_decode(v)
    if sw is not None:
        chain, net = _BECH32_HRPS.get(sw["hrp"], ("unknown", "unknown"))
        return {
            "chain": chain,
            "network": net,
            "type": sw["type"],
            "valid": chain != "unknown",
            "encoding": "bech32" if sw["witness_version"] == 0 else "bech32m",
            "witness_version": sw["witness_version"],
            "canonical": sw["canonical"],
            "checksum": "valid",
            **({} if chain != "unknown" else {"reason": f"unknown human-readable part {sw['hrp']!r}"}),
        }
    payload = b58decode_check(v)
    if payload is not None:
        meta = _B58_VERSIONS.get(payload[0])
        if meta is None or len(payload) != 21:
            return {
                "valid": False,
                "encoding": "base58check",
                "checksum": "valid",
                "reason": f"unknown version byte 0x{payload[0]:02x} / length {len(payload)}",
            }
        chain, net, kind = meta
        return {
            "chain": chain,
            "network": net,
            "type": kind,
            "encoding": "base58check",
            "valid": True,
            "checksum": "valid",
            "canonical": v,
        }
    return {"valid": False, "reason": "not a valid Base58Check, Bech32/Bech32m or EIP-55 address"}


def explorer_links(info: dict[str, Any]) -> dict[str, str]:
    if not info.get("valid"):
        return {}
    a = path_quote(str(info["canonical"]))
    chain, net = info.get("chain"), info.get("network")
    if chain == "bitcoin" and net == "mainnet":
        return {
            "mempool.space": f"https://mempool.space/address/{a}",
            "blockstream.info": f"https://blockstream.info/address/{a}",
            "blockchair": f"https://blockchair.com/bitcoin/address/{a}",
        }
    if chain == "bitcoin":
        return {"mempool.space": f"https://mempool.space/testnet/address/{a}"}
    if chain == "litecoin" and net == "mainnet":
        return {
            "litecoinspace.org": f"https://litecoinspace.org/address/{a}",
            "blockchair": f"https://blockchair.com/litecoin/address/{a}",
        }
    if chain == "dogecoin":
        return {"blockchair": f"https://blockchair.com/dogecoin/address/{a}"}
    if chain == "tron":
        return {"tronscan": f"https://tronscan.org/#/address/{a}"}
    if chain == "ethereum/evm":
        return {
            "etherscan": f"https://etherscan.io/address/{a}",
            "blockscout": f"https://eth.blockscout.com/address/{a}",
            "blockchair": f"https://blockchair.com/ethereum/address/{a.lower()}",
            "basescan": f"https://basescan.org/address/{a}",
            "arbiscan": f"https://arbiscan.io/address/{a}",
            "polygonscan": f"https://polygonscan.com/address/{a}",
            "bscscan": f"https://bscscan.com/address/{a}",
        }
    return {}


class CryptoAddress(Module):
    name = "person.crypto_address"
    title = "Crypto address check (offline)"
    title_ko = "암호화폐 주소 검사 (오프라인)"
    description = (
        "Validates Bitcoin (Base58Check, Bech32/Bech32m), Litecoin, Dogecoin, Tron and Ethereum "
        "(EIP-55) addresses offline and adds block-explorer links. No network."
    )
    description_ko = (
        "비트코인, 라이트코인, 도지코인, 트론, 이더리움 주소의 체크섬을 오프라인으로 검사하고 블록 "
        "탐색기 링크를 만듭니다."
    )
    category = "person"
    input_types = frozenset({"crypto_address"})
    output_types = frozenset({"crypto_address"})
    level = "passive"
    hosts = ()
    timeout = 10.0
    catalog_refs = ()
    volatile_attrs = ("*",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        info = classify(entity.value)
        upd = mk(
            "crypto_address",
            entity.value,
            self.name,
            crypto=info,
            explorer_links=explorer_links(info),
            catalog_tools=catalog_tools("crypto_address", 10),
        )
        if upd is not None:
            yield upd


# ---------------------------------------------------------------- passive explorer lookup
_EXPLORERS = {
    "mempool.space": "https://mempool.space/api/address/",
    "blockstream.info": "https://blockstream.info/api/address/",
}


def _count(v: Any) -> int | None:
    return v if isinstance(v, int) and not isinstance(v, bool) and 0 <= v < 10**18 else None


def _stats(d: Any) -> dict[str, int | None]:
    d = as_dict(d)
    funded, spent = _count(d.get("funded_txo_sum")), _count(d.get("spent_txo_sum"))
    return {
        "tx_count": _count(d.get("tx_count")),
        "received_sat": funded,
        "sent_sat": spent,
        "balance_sat": funded - spent if funded is not None and spent is not None else None,
    }


class BtcExplorer(Module):
    name = "person.btc_explorer"
    title = "Bitcoin address balance (public explorer)"
    title_ko = "비트코인 주소 잔액 (공개 탐색기)"
    description = (
        "Confirmed balance, received/sent totals and transaction count for a valid Bitcoin "
        "mainnet address from the public mempool.space (fallback blockstream.info) API."
    )
    description_ko = (
        "mempool.space(실패하면 blockstream.info)에서 비트코인 주소의 확정 잔액, 입출금 합계, 거래 "
        "수를 조회합니다."
    )
    category = "person"
    input_types = frozenset({"crypto_address"})
    output_types = frozenset({"crypto_address"})
    level = "passive"
    hosts = ("mempool.space", "blockstream.info")
    rate_per_host = 0.5
    timeout = 60.0
    catalog_refs = ()
    volatile_attrs = ("btc_explorer.source",)
    # address of the first Bitcoin block, part of the program
    probe = ("crypto_address", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa")

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        info = classify(entity.value)
        if not (info.get("valid") and info.get("chain") == "bitcoin" and info.get("network") == "mainnet"):
            mk_info = mk("crypto_address", entity.value, self.name, crypto=info)
            if mk_info is not None:
                yield mk_info
            yield note("btc_explorer: not a valid address of the Bitcoin main network, nothing asked",
                       "not_a_name_there")
            return
        addr = str(info["canonical"])
        first = str(opt(ctx, self.name, "explorer", "mempool.space"))
        order = [first] if first in _EXPLORERS else []
        order += [h for h in _EXPLORERS if h not in order]
        last_err: ModuleError | None = None
        for host in order:
            try:
                f = await fetch_json(
                    ctx, _EXPLORERS[host] + path_quote(addr), what=host, max_bytes=200_000, not_found_ok=False
                )
            except ModuleError as e:
                last_err = e
                continue
            if f is None:  # not reached: not_found_ok=False raises on 404
                continue
            d = as_dict(f.data)
            got = d.get("address")
            if isinstance(got, str) and got.lower() != addr.lower():
                raise ModuleError(f"{host}: response is for a different address")
            chain, pool = _stats(d.get("chain_stats")), _stats(d.get("mempool_stats"))
            bal = chain["balance_sat"]
            if bal is None:         # a balance of nothing would look like an answer
                last_err = ModuleError(f"{host}: the answer has no balance in the form we know")
                continue
            summary = {
                "source": host,
                **chain,
                "balance_btc": f"{bal / 1e8:.8f}",
                "mempool_tx_count": pool["tx_count"],
                "mempool_delta_sat": pool["balance_sat"],
                "evidence": f.evidence.sha256,
            }
            yield f.evidence
            upd = mk("crypto_address", entity.value, self.name, crypto=info, btc_explorer=summary)
            if upd is not None:
                yield upd
            return
        raise last_err or ModuleError("no explorer available")
