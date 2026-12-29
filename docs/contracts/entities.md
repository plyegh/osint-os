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
  `analyst`. Every answer of the AI gateway says that these values are data.
* **sources**: names of modules, `input` (typed in to start a check, by a person or an AI: `trust` tells which) or `ai` (1.2.0: put there by an AI
  with a conclusion, trust `untrusted`). An item with only these two is no contact in the findings, and without the trust `analyst` it does not
  count as given by the case (ai-gateway.md). Studio and reports call `ai` "written by an AI".
* Normalisation: domains lower-case IDNA without trailing dot, IPs canonical, ASNs `AS123`,
  URLs scheme+host lower-cased without fragment, emails lower-case, usernames lower-case
  without leading `@`, geo `lat,lon` with 6 decimals.

## Merge rule (case store)
Same id → `attrs` shallow-merged (new keys win, lists unioned), `sources`/`tags` unioned,
`first_seen=min`, `last_seen=max`. Relations are unique on `(src, kind, dst)`.
Relations that several sources report (1.5.0; `resolves_to subdomain_of hosted_on belongs_to uses_technology name_server mail_handled_by
registered_by issued_for has_email`): `source` and the attributes are those of the most current report. In front is what a source itself answered,
then the word of a third party (`via`), last a record of the past (it has `seen` or `last_seen`; of two the newer one). Reports with neither are merged.
Of one module only the most current report is kept; a relation that an older version had mixed from several is taken apart by its `via`
(`urlscan` -> `infra.urlscan`).
The others are kept as `other_sightings: {module: attrs}`. So a module that passes on an old observation must set `seen` or `last_seen`.
Of a relation that came with an imported archive, `other_sightings` has the names `imported:<module>`. The first report from this computer takes the front, whatever
the archive says, and what stood there goes below `imported:<module>`, too. While `ts` is not later than the import, all of it is the sender's. Who counts sources leaves
the `imported:` ones out (`leads`), or says that they are the sender's (`findings`).
Exception (1.5.0): `claimed_by` of an account (the page or account that says it is theirs) is a text while one says so and a **list** when several
do. Whoever reads it must take both forms.
Exception (1.2.0): the lists `repos`, `languages`, `posts` and `fields` are replaced, not unioned; see "What an account shows of itself".

## Facts of one file (0.4.0)
What only one mail says about an address (role, "forgeable") is an attribute of the relation, not of the shared entity.

## Who says that two profiles belong together (1.1.0)
Relations `links_to` and `mentions` from links between profiles and pages carry
* `certainty`: `both_ways` (each side was seen to link to the other, or a proof at Keybase that worked at its last check) or `one_way` (only the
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
* `checked_by` (1.2.0): the server that says it has verified the link, at the time in `verified_at`. We did not repeat that check, and
  anybody can run a server that says so: the relation stays `one_way` until the other page was read here and links back. So `both_ways` was always
  seen in what this program read itself, except for the proofs of Keybase.

When an AI opens a page (`web.page`), the engine compares its links with the accounts and addresses of the case and sets `links_to` with
`certainty` (ai-gateway.md, `ties`). When both sides link, the relation that was there becomes `both_ways` too.
Links of visitors (`rel=ugc`) and paid ones do not count, `nofollow` counts only on a profile, and a claim that came with an imported archive does not
make `both_ways`.

`named_by_account` is an attribute of the **`url` entity**, not of the relation: the address of the account that names this page as its own.
`person.page_links` reads it to see whether the page links back to that account. `other_profiles` (`url`): how many linked profiles were
left out because they look like those of other people.

## Names on a certificate (1.5.0)
`certificate`: `names` (as written, `*.` kept, at most 100), `san_dns_count` (all of them), `site_count` (registrable domains, roughly).
`infra.crtsh` leaves the two counts out: crt.sh lists only the names below the domain asked, and the common name.
On merge the three belong together: a report with `san_dns_count` has read the whole certificate and replaces them, reports without it add their names up. Those that came
with an imported archive are replaced by the first report that has names.
`domain`: `certspotter: {other_sites, other_site_count, fewest_on_one}` and `crtsh: {other_sites}`: at most 10 sites that share a certificate with this
domain, those on the certificates with the fewest first. Few suggest one operator, many a hosting company or CDN; the note `shared_certificate` says so.
These other sites do not become entities on their own (`infra.crtsh_cert` adds them, when somebody looks at the certificate).

## What an account shows of itself (1.2.0)
Attributes of `account`, as they were at one time. All of it is text of strangers.

| Attribute | Content | From | On merge |
|---|---|---|---|
| `repos` | at most 15 of `{name, description, homepage, language, stars, pushed, fork}`, own ones before forks | `person.github` | replaced |
| `languages` | at most 5, the most used first | `person.github` | replaced |
| `readme` | the first 1,500 characters of the README on the profile, as plain text | `person.github` | replaced |
| `posts` | at most 20 of `{date, text, url, media}`, 300 characters of text; `media`: number of files | `person.mastodon` | replaced |
| `fields` | at most 20 of `{name, value, verified_at}` | `person.mastodon` | replaced |

An answer without repositories or posts leaves the old list as it was. Times are UTC.
Posts are not read when the owner opted out of being found or indexed (`opted_out_of_search`), nor of a suspended account.

## The nearest town of a place (1.7.0)
`core/places.py`: `near(lat, lon)`, `near_value("lat,lon")`, `words(near, ko=)`. The list of towns is part of the system (`data/places.bin`, GeoNames,
CC BY 4.0): no position is sent anywhere for this, and nothing may ask a service for it on its own.
* `near` stands **beside** `attrs` of a `geo` item, in `Case.entity()` (item card, `osint show`, `entity_get`) and in the answer of `detect`. It is looked up when
  the item is read and never stored: old items have it, a newer list counts at once, and no module, file or imported case can set it. An attribute
  with the name `near` is only something that a source said. Lists (`entities()`, `graph()`), findings and exports are without it; a report with the appendix of
  all values has it as a line.
* `{name, name_ko?, region, region_ko?, country, km, direction?, also?, country_unclear?, note}`. `country`: ISO code as GeoNames gives it, also where that is
  disputed. `km`: to the centre of the town. `direction` (`n ne e se s sw w nw`, left out below 1 km): where the place lies as seen from the town.
  `also`: at most two more towns that are about as near, `{name, region, country, km, direction?, ...}`. `country_unclear`: one of them is in another country.
* The file is compared with the SHA-256 in `core/places.py` when it is loaded; another file is not used.
* Farther than 50 km from every town: `{none_within_km: 50, note}`. No `near` at all: the value is no position, or the list cannot be read.
* The list has centres and no borders, the world as of 2015 and South Korea as of 2026. So say "near", never "in", and do not take it for an address.
  In a large city the nearest name can be that of a quarter or of a suburb. Korean names only for South Korea.
* The rule for photos of private persons (ai-gateway.md) is the same as for the coordinates: the place is not followed or reported.

## Files with the same name (0.4.0)
A `file`/`image` entity is named after the file. Investigator input carries `attrs.sha256`; a second file with the same name
but other content becomes `name (sha256:<first 8 hex>)`, so two files never share attributes.
The same bytes are one item: a picture that an AI takes from a web page (1.6.0, ai-gateway.md, "Files of web pages") and that is in the case already gets one
more `derived_from` relation to a `url`, no second item. Such an item has no `path`: its bytes are the evidence of `web.page` with its `sha256`. `url` is the address
of the file, `source_url` the page that shows it. The ending of its name is that of the content.
