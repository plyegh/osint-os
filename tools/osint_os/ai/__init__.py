"""AI gateway (role 11): PolicyGateway, osint-gatewayd, osint-mcp, provider adapters, chat.

Kept import-light on purpose: ``osint-mcp`` (runs as ``osint-ai``) imports only
``osint_os.ai.client`` / ``tools`` / ``mcp_server`` and never the engine.
"""
