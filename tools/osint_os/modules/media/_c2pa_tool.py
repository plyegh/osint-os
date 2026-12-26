"""osint-c2pa: checks the C2PA signature (Content Credentials) inside one file (c2pa-python).

Usage: ``osint-c2pa FILE SIGNERS.pem TSA.pem``, all in the current directory; the lists hold the accepted
issuers of signers and of time stamps and may be empty. Prints one JSON object. Runs in the engine's sandbox
without network, in its own environment (c2pa-python only), and imports nothing from osint_os: installer/
copies this file. It reports what the library found; media.signature gives it a name.
"""
import json
import re
import sys

NAME = "osint-c2pa"
MAX_CODES = 60
MAX_TEXT = 300
_AI = "digitalSourceType"


def settings(signers, tsa):
    """Nothing may be fetched: no manifest, no revocation list, no identity document. The sandbox has no
    network either."""
    anchors = [{"trust_uri": f"osint-os:{kind}", "trust_kind": kind, "trust_anchors": pem}
               for kind, pem in (("manifest", signers), ("tsa", tsa)) if "BEGIN CERTIFICATE" in pem]
    return {"version": 1,
            "trust": {"anchors": anchors},
            "core": {"allowed_network_hosts": [], "decode_identity_assertions": False,
                     "max_decompressed_manifest_size_in_mb": 32},
            "verify": {"verify_after_reading": True, "verify_trust": True, "verify_timestamp_trust": True,
                       "ocsp_fetch": False, "ocsp_fetch_should_override": False,
                       "remote_manifest_fetch": False}}


def cut(v):
    return v[:MAX_TEXT] if isinstance(v, str) else None


def dicts(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []


def obj(v):
    return v if isinstance(v, dict) else {}


def codes(v):
    return sorted({cut(x["code"]) for x in dicts(v) if isinstance(x.get("code"), str)})[:MAX_CODES]


def actions(manifest):
    """(what was done, declared source types) from the actions the signer states."""
    done, sources = [], []
    for a in dicts(manifest.get("assertions")):
        if not str(a.get("label", "")).startswith("c2pa.actions"):
            continue
        for x in dicts(obj(a.get("data")).get("actions")):
            done.append(cut(x.get("action")))
            sources.append(cut(x.get(_AI)))
    return [list(dict.fromkeys(x for x in v if x))[:20] for v in (done, sources)]


def summary(store):
    active = store.get("active_manifest")
    manifest = obj(obj(store.get("manifests")).get(active))
    results = obj(store.get("validation_results"))
    own = obj(results.get("activeManifest"))
    older = [obj(d.get("validationDeltas")) for d in dicts(results.get("ingredientDeltas"))]
    sig = obj(manifest.get("signature_info"))
    infos = dicts(manifest.get("claim_generator_info"))
    done, sources = actions(manifest)
    version = manifest.get("claim_version")
    return {"found": True, "state": cut(store.get("validation_state")),
            "success": codes(own.get("success")), "failure": codes(own.get("failure")),
            "informational": codes(own.get("informational")),
            "older_failure": codes([x for d in older for x in dicts(d.get("failure"))]),
            "issuer": cut(sig.get("issuer")), "common_name": cut(sig.get("common_name")),
            "time": cut(sig.get("time")), "serial": cut(sig.get("cert_serial_number")),
            "tool": cut(infos[0].get("name")) if infos else None,
            "tool_version": cut(infos[0].get("version")) if infos else None,
            "generator": cut(manifest.get("claim_generator")), "title": cut(manifest.get("title")),
            "claim_version": version if version in (1, 2) else None,
            "actions": done, "source_types": sources, "ingredients": len(dicts(manifest.get("ingredients"))),
            "manifests": len(obj(store.get("manifests")))}


def check(path, signers, tsa):
    import c2pa

    context = c2pa.Context.from_dict(settings(signers, tsa))
    with open(path, "rb") as fh:
        try:
            reader = c2pa.Reader(None, fh, context=context)
        except c2pa.C2paError as e:
            said = str(e)
            if said.startswith("ManifestNotFound"):
                return {"found": False}
            if said.startswith("Remote"):       # only a link; its host is shown, never opened
                host = re.search(r"https?://([^/\s?#@]{1,253})(?:[/\s?#]|$)", said)
                return {"found": False, "remote": host[1] if host else ""}
            return {"found": None, "error": cut(said)}
        with reader:
            store = json.loads(reader.json())
    if not isinstance(store, dict) or not store.get("active_manifest"):
        return {"found": None, "error": "no active manifest"}
    return summary(store)


def main(argv):
    args = argv[1:]
    if args[:1] == [NAME]:          # the launcher of installer/ passes the command name first
        args = args[1:]
    if args == ["--help"]:          # the installer's test: the library loads
        import c2pa  # noqa: F401
        print(f"usage: {NAME} FILE SIGNERS.pem TSA.pem")
        return 0
    if len(args) != 3 or any(a.startswith("-") or "/" in a for a in args):
        print(f"usage: {NAME} FILE SIGNERS.pem TSA.pem", file=sys.stderr)
        return 2
    try:
        lists = []
        for name in args[1:]:
            with open(name, encoding="utf-8") as fh:
                lists.append(fh.read(4_000_000))
        result = check(args[0], *lists)
    except (OSError, ValueError, RecursionError) as e:
        print(f"{NAME}: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
