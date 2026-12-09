"""Infra modules (role ⑥): domain / IP / web."""

from __future__ import annotations

from ...core.module import Module
from .asn import CymruAsn
from .certspotter import CertSpotter
from .crtsh import CrtSh
from .dns import DnsRecords
from .http_fingerprint import HttpFingerprint
from .otx_pdns import OtxPassiveDns
from .ptr import ReverseDns
from .rdap import Rdap
from .subfinder import Subfinder
from .theharvester import TheHarvester
from .urlscan import Urlscan
from .wayback import Wayback

MODULES: list[type[Module]] = [
    DnsRecords,
    CrtSh,
    CertSpotter,
    Rdap,
    CymruAsn,
    ReverseDns,
    Wayback,
    Urlscan,
    OtxPassiveDns,
    HttpFingerprint,
    Subfinder,
    TheHarvester,
]
