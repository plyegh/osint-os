"""Person modules (role ⑦): usernames, e-mail addresses, accounts, phone numbers, crypto
addresses and keywords.

Policy §6: no breach/leak-database lookups, no face recognition, never log in to third-party
services with credentials.
"""

from __future__ import annotations

from ...core.module import Module
from .crypto import BtcExplorer, CryptoAddress
from .email_domain import EmailDomain
from .github import GitHubProfile
from .gitxray import GitXray
from .gravatar import Gravatar
from .keyword import KeywordLinks
from .pgp import OpenPgpKey
from .phone import PhoneNumber
from .username_tools import Maigret, Sherlock

MODULES: list[type[Module]] = [
    GitHubProfile,
    Gravatar,
    OpenPgpKey,
    Maigret,
    Sherlock,
    EmailDomain,
    PhoneNumber,
    CryptoAddress,
    BtcExplorer,
    KeywordLinks,
    GitXray,
]
