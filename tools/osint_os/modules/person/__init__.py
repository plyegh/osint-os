"""Person modules (role ⑦): usernames, e-mail addresses, accounts.

Policy §6: no breach/leak-database lookups, no face recognition, never log in to third-party
services with credentials.
"""

from __future__ import annotations

from ...core.module import Module
from .email_domain import EmailDomain
from .github import GitHubProfile
from .gravatar import Gravatar
from .pgp import OpenPgpKey
from .username_tools import Maigret, Sherlock

MODULES: list[type[Module]] = [GitHubProfile, Gravatar, OpenPgpKey, Maigret, Sherlock, EmailDomain]
