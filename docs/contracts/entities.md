# Entity model

Code: `tools/osint_os/core/entities.py` (authoritative).

* **Entity** `{type, value, attrs, sources, tags, first_seen, last_seen, trust}`; id is
  `"<type>:<normalized value>"` (deterministic → natural de-duplication across modules/runs).
* Types: `domain ip netblock asn url email username account person organization phone
  certificate technology file image geo hash crypto_address keyword aircraft vessel`.
  `aircraft` is the ICAO 24-bit address (6 hex digits), `vessel` an MMSI (9 digits) or `imo:` + 7 digits;
  both are detected only with a prefix (`icao:`, `mmsi:`, `imo:`); with the type set to `vessel`, 7 digits with a right check digit are an IMO number.
  `domain` covers sub-domains (link them with `subdomain_of`).
* **Relation** `{src, dst, kind, source, attrs, ts}`; kinds are a closed set (see code).
* **Evidence** — raw bytes stored content-addressed (`sha256`) under the case; immutable.
  Every entity a module emits from fetched content SHOULD reference the evidence sha256 in
  `attrs["evidence"]` so reports can prove where each fact came from.
* **trust**: everything from collection is `untrusted`. Only analyst-created entities are
  `analyst`. The AI gateway wraps untrusted values so models treat them as data.
* Normalisation: domains lower-case IDNA without trailing dot, IPs canonical, ASNs `AS123`,
  URLs scheme+host lower-cased without fragment, emails lower-case, usernames lower-case
  without leading `@`, geo `lat,lon` with 6 decimals.

## Merge rule (case store)
Same id → `attrs` shallow-merged (new keys win, lists unioned), `sources`/`tags` unioned,
`first_seen=min`, `last_seen=max`. Relations are unique on `(src, kind, dst)`.
Exception (1.2.0): the lists `repos`, `languages` and `posts` are replaced, not unioned; see "What an account shows of itself".

## Facts of one file (0.4.0)
What only one mail says about an address (role, "forgeable") is an attribute of the relation, not of the shared entity.

## Who says that two profiles belong together (1.1.0)
Relations `links_to` and `mentions` from links between profiles and pages carry
* `certainty`: `both_ways` (each side links to the other, a proof at Keybase that worked at its last check, or a link that the Mastodon
  server of the profile has verified) or `one_way` (only the
  side that holds the link says so). Left out where nothing is known yet: `person.github` leaves it out for the owner's `github.io` site,
  which `person.github_site` reads. The same user name alone is no such relation.
  Studio and the report put the two values into words; any other value is ignored.
* `via`: where the link was (`link`, `redirect`, `mailto`, `github-profile`, `github-social-accounts`, `github-readme`, `keybase-proof`; since
  1.2.0 `github-repo`, `mastodon-address`, `mastodon-profile`, `mastodon-copy`, `mastodon-moved`); `page`:
  address of the page that has it; `marked`: `rel=me` or `redirect`; `proof`, `proof_broken`: Keybase.
  * `github-repo`: the home page of a repository of their own, not of a fork; `repo` has its name.
  * `mastodon-address`: from the `url` that was entered to the account at this address; no `certainty`.
  * `mastodon-profile`: a link in the fields of the profile. `mastodon-moved`: the account it has moved to. `mastodon-copy`: the account itself, when
    only the copy that another server keeps of it was read.
* `checked_by` (1.2.0): the server that says it has verified the link, at the time in `verified_at`. We did not repeat that check. Without it,
  `both_ways` was seen in what this program read itself, except for the proofs of Keybase.

When an AI opens a page (`web.page`), the engine compares its links with the accounts and addresses of the case and sets `links_to` with
`certainty` (ai-gateway.md, `ties`). When both sides link, the relation that was there becomes `both_ways` too.

`named_by_account` is an attribute of the **`url` entity**, not of the relation: the address of the account that names this page as its own.
`person.page_links` reads it to see whether the page links back to that account. `other_profiles` (`url`): how many linked profiles were
left out because they look like those of other people.

## What an account shows of itself (1.2.0)
Attributes of `account`, as they were at one time. All of it is text of strangers.

| Attribute | Content | From | On merge |
|---|---|---|---|
| `repos` | at most 15 of `{name, description, homepage, language, stars, pushed, fork}`, own ones before forks | `person.github` | replaced |
| `languages` | at most 5, the most used first | `person.github` | replaced |
| `readme` | the first 1,500 characters of the README on the profile, as plain text | `person.github` | replaced |
| `posts` | at most 20 of `{date, text, url, media}`, 300 characters of text; `media`: number of files | `person.mastodon` | replaced |
| `fields` | at most 20 of `{name, value, verified_at}` | `person.mastodon` | unioned: a changed field stands beside the old one |

An answer without repositories or posts leaves the old list as it was. Times are UTC.
Posts are not read when the owner opted out of being found or indexed (`opted_out_of_search`), nor of a suspended account.

## Files with the same name (0.4.0)
A `file`/`image` entity is named after the file. Investigator input carries `attrs.sha256`; a second file with the same name
but other content becomes `name (sha256:<first 8 hex>)`, so two files never share attributes.
