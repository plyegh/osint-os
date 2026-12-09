# 04 — Graph + Inspector

```
┌────┬──────────────────────────────────────────────────────────┬────────────────────────┐
│    │ [Graph | Table]  ⤢ F  + -  ↻ L  ⌕ Ctrl+F  Hide H          │ Inspector | AI         │
│    │                                                          │ (globe) Domain          │
│    │          (cert)──issued_for──(globe) mail.example.com     │ example.com      ⧉ copy │
│    │                 ╲                │                       │ Untrusted · collected   │
│    │   (globe)═════(GLOBE example.com)═══resolves_to══(ip)     │ ─────────────────────── │
│    │      ╲            ║ selected (accent ring)  203.0.113.7  │ Attributes              │
│    │     (org) ACME   (email) admin@…        ╲               │  registrar  Example Reg │
│    │                                          (asn) AS64500   │  created    2011-03-02  │
│    │                                                          │ Sources  crt.sh, rdap   │
│    │ ┌Legend──────────────┐                                   │ Evidence 3 ▸            │
│    │ │(globe) Domain   12 │                                   │ Relations               │
│    │ │(ip)    IP        4 │                                   │  resolves_to  2 ▸       │
│    │ │(cert)  Certif.   7 │       ┌ 23 new results ↑ ┐        │ Notes  + Add note       │
│    │ └────────────────────┘       └──────────────────┘        │ [ Pivot… P ]            │
├────┴──────────────────────────────────────────────────────────┴────────────────────────┤
│ Running · 4/9 modules ▓▓▓▓░░░░░ · 37 entities · level ≤ PASSIVE · Tor: off · UTC        │
└──────────────────────────────────────────────────────────────────────────────────────────┘
```
Non-neighbours of the selection are dimmed to 35 %. Right-click / P → PivotMenu (same rows
as 03, for the entity's type). Double-click = Inspector, never a run.
