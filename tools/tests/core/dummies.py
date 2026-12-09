"""Dummy modules used by runtime / CLI tests."""
from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from osint_os.core.entities import Entity, Finding, LogEvent, Relation
from osint_os.core.module import Context, Module, ModuleError


class GoodModule(Module):
    name = "test.good"
    title = "Good"
    description = "yields an entity, a relation and evidence"
    category = "infra"
    input_types = frozenset({"domain"})

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        ev = await ctx.save_evidence(b"raw evidence bytes", url="https://api.example.org/x",
                                     content_type="text/plain")
        ip = Entity("ip", "93.184.215.14", attrs={"evidence": [ev.sha256], "asn": ["AS1"]})
        yield ip
        yield Relation(entity.id, ip.id, "resolves_to")
        yield Relation(entity.id, "domain:sub.example.net", "subdomain_of")   # stub endpoint
        yield LogEvent("info", "done")


class CrashModule(Module):
    name = "test.crash"
    title = "Crash"
    description = "raises"
    category = "infra"
    input_types = frozenset({"domain"})

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        yield Entity("keyword", "before crash")
        raise RuntimeError("boom")


class SlowModule(Module):
    name = "test.slow"
    title = "Slow"
    description = "times out"
    category = "infra"
    input_types = frozenset({"domain"})
    timeout = 0.2

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        await asyncio.sleep(10)
        yield Entity("keyword", "never")


class ExpectedErrorModule(Module):
    name = "test.expected"
    title = "Expected"
    description = "ModuleError"
    category = "infra"
    input_types = frozenset({"domain"})

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        raise ModuleError("API said no")
        yield  # pragma: no cover


class DirectModule(Module):
    name = "test.direct"
    title = "Direct"
    description = "level direct"
    category = "infra"
    input_types = frozenset({"domain"})
    level = "direct"

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        yield Entity("keyword", "direct ran")


class ActiveModule(Module):
    name = "test.active"
    title = "Active"
    description = "level active"
    category = "infra"
    input_types = frozenset({"domain"})
    level = "active"

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        yield Entity("keyword", f"active ran in_scope={ctx.in_scope(entity)}")


class EgressModule(Module):
    name = "test.egress"
    title = "Egress"
    description = "contacts an undeclared host"
    category = "infra"
    input_types = frozenset({"domain"})
    hosts = ("api.example.org",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        await ctx.http.get("https://evil.example.net/")
        yield Entity("keyword", "never")


class SecretModule(Module):
    name = "test.secret"
    title = "Secret"
    description = "needs a key"
    category = "infra"
    input_types = frozenset({"domain"})
    requires_secrets = ("demo_key",)

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        yield Entity("keyword", "has key" if ctx.secret("demo_key") else "no key")


class EmailOnly(Module):
    name = "test.emailonly"
    title = "Email"
    description = "not for domains"
    category = "person"
    input_types = frozenset({"email"})

    async def run(self, ctx: Context, entity: Entity) -> AsyncIterator[Finding]:
        yield Entity("keyword", "email")


ALL = [GoodModule, CrashModule, SlowModule, ExpectedErrorModule, DirectModule, ActiveModule,
       EgressModule, SecretModule, EmailOnly]
REGISTRY = {m.name: m for m in ALL}
