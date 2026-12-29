# 07 — Settings → Security status

```
Settings
┌──────────────────┬───────────────────────────────────────────────────────────────┐
│ Security status ◀│ Security status                    Last check 14:00 [Re-check] │
│ Network          │ ◆ 1 item needs attention                                      │
│ AI providers     │ ───────────────────────────────────────────────────────────── │
│ Case defaults    │ ✓ Firewall (nftables)        OK         default deny inbound  │
│ Appearance       │ ✓ Listening services         OK         none                   │
│ Tools            │ ✓ AppArmor                   OK         34 profiles enforced   │
│ About            │ ! Updates & vulnerabilities  Attention  2 High (fix available) │
│                  │                                         How to fix ▸           │
│                  │ ✓ VM guest integration       OK         clipboard/shares off ¹ │
│                  │ ✓ Network mode               OK         Tor · exit verified    │
│                  │ ? Audit integrity            Unknown    no case open           │
└──────────────────┴───────────────────────────────────────────────────────────────┘
```
¹ Clipboard sharing that the user turned on (1.1.0): `! Attention  clipboard shared with the host`, not a problem. Running without
that choice: `✕ Problem`.

State = shape + word + colour (✓ OK success, ! Attention warning, ✕ Problem danger,
? Unknown muted). The worst state drives the TopBar shield.
AI providers page: one card per provider, key field shows "Key stored in keyring" — never
the key; [Replace key…] [Test connection].
