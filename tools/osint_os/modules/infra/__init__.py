"""Infra modules (role ⑥): domain / IP / web."""

from __future__ import annotations

from ...core.module import Module
from .asn import CymruAsn
from .certspotter import CertSpotter
from .crtsh import CrtSh
from .crtsh_cert import CrtShCertificate
from .dns import DnsRecords
from .dnsrecon import DnsRecon
from .gdelt_news import GdeltNews
from .gleif import Gleif, OrgRegistryLinks
from .hashlookup import Hashlookup
from .http_fingerprint import HttpFingerprint
from .internetdb import InternetDb
from .otx_pdns import OtxPassiveDns
from .ptr import ReverseDns
from .rdap import Rdap
from .ripestat import RipeStat
from .shodan_host import ShodanHost
from .theharvester import TheHarvester
from .tor_relay import TorRelay
from .urlscan import Urlscan
from .wayback import Wayback
from .waymore import Waymore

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
    TheHarvester,
    CrtShCertificate,
    Gleif,
    OrgRegistryLinks,
    Hashlookup,
    ShodanHost,
    InternetDb,
    Waymore,
    DnsRecon,
    GdeltNews,
    RipeStat,
    TorRelay,
]
