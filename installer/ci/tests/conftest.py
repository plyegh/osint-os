"""Fixtures for the install-tool / osint-update harness (role 9); helpers: harness_installer.py
(a uniquely named module, because tools/tests has its own conftest.py in the same pytest run)."""
from __future__ import annotations

import pytest
from harness_installer import HttpsServer


@pytest.fixture
def https_server(tmp_path):
    d = tmp_path / "tls"
    d.mkdir()
    srv = HttpsServer(d)
    yield srv
    srv.close()
