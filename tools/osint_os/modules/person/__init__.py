"""Person modules (role ⑦): usernames, e-mail addresses, accounts, phone numbers, crypto
addresses and keywords.

Policy §6: no breach/leak-database lookups, no face recognition, never log in to third-party
services with credentials.
"""

from __future__ import annotations

from ...core.module import Module
from .bluesky import Bluesky
from .crypto import BtcExplorer, CryptoAddress
from .email_domain import EmailDomain
from .github import GitHubProfile
from .gitxray import GitXray
from .gravatar import Gravatar
from .keybase import Keybase
from .keyword import KeywordLinks
from .mastodon import Mastodon
from .own_page import GitHubSite, PageLinksModule
from .pgp import OpenPgpKey
from .phone import PhoneNumber
from .sanctions import Sanctions
from .username_tools import Maigret
from .wikidata import Wikidata

MODULES: list[type[Module]] = [
    GitHubProfile,
    GitHubSite,
    PageLinksModule,
    Keybase,
    Gravatar,
    OpenPgpKey,
    Maigret,
    EmailDomain,
    PhoneNumber,
    CryptoAddress,
    BtcExplorer,
    KeywordLinks,
    GitXray,
    Sanctions,
    Wikidata,
    Bluesky,
    Mastodon,
]
