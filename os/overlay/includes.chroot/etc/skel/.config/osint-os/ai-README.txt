OSINT OS - AI agent CLIs (Claude Code, Codex)
=============================================

Start them ONLY like this:

    osint ai claude
    osint ai codex

The first start downloads the program and asks for your password.

These commands run the pinned CLI as the separate, unprivileged user "osint-ai"
(home /var/lib/osint-ai). That user cannot read your home directory, your cases,
your keyring or the approval database, cannot use sudo, and its network access
is limited by the firewall (HTTPS + DNS only, no local services). Its only way
to OSINT tools is the "osint" MCP server, which goes through the policy gateway:
passive by default, and direct/active steps need YOUR approval in Studio or
with "osint approvals".

Why there is no Claude Code / Codex configuration in your own home:
an agent started as YOUR user would run its shell commands as you. Its
permission rules would then be advisory only - a prompt-injected agent could
approve its own requests, read every case and your API keys, or click your
approval dialogs. OSINT OS therefore ships no agent configuration for the
investigator account (security review M-5). If you run "claude" or "codex"
directly anyway, nothing restricts what they can do as you.
