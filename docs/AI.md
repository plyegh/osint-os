# The AI in your case

Claude Code or Codex works beside an open case: it searches public sources, reads web pages, and writes down what it concludes and why.
AI is optional. Everything else works without it. [한국어](AI.ko.md)

## The way in: five steps

**You need** an internet connection that is not **Tor only**, 8 GB of memory for the virtual machine, and an account. Claude Code needs a paid Claude
plan (Pro or higher) or an Anthropic Console account; the free plan does not include it. Codex uses your ChatGPT account. No API key is needed.

1. **Open a case** in OSINT Studio, or make one: type a user name, a site or an address at the top and press Enter.
2. Press **AI** at the top right.
3. Choose **Open Claude Code** or **Open Codex**. The first time in a case you are asked [what you allow](#what-you-allow).
4. The program opens on the right. **The first time** it asks for your login password, the one of the user `osint`. You may see nothing while you type it. About
   100 MB are downloaded. Then **sign in** as the program tells you: click the link, sign in in Firefox, and if Firefox shows a code, paste it into the program. If
   Claude Code shows no sign-in, type `/login`.
5. **Ask**, in your own language: "Follow the user name `example`. Which accounts belong to the same person, and how sure is that?" The program already knows which case is open.

Copy with Ctrl+Shift+C and paste with Ctrl+Shift+V there. In Korean sessions, right Alt (right Option on a Mac) or Shift+Space switches to Hangul.

Studio also has **prepared questions**, up to three that fit the chosen item or the case: is this shop or site real, where and when was this picture taken, is this
claim true, follow a user name, what is public about me. A click copies one, and you paste it into the program. In Claude Code they are commands, too:
`/mcp__osint__check_site`, `/mcp__osint__check_picture`, `/mcp__osint__check_claim`, `/mcp__osint__investigate_username`, `/mcp__osint__my_footprint`.

## What you allow

All of this is off in a new case, holds for one case only, and can be changed in the case settings at any time. Only you can turn it on.

| Consent | What it means |
|---|---|
| **External AI** | What the AI reads from this case goes to its company (Anthropic or OpenAI). Without it no outside AI can read the case, except a case that it made itself. An AI that may read several cases can carry something from one into another. |
| **AI may open web pages** | The AI opens public pages, runs tools that visit sites, and searches the web, without asking each time. The sites see a visit from your connection. What it opens is kept in the case. |
| **AI may see pictures** | The AI looks at the photos and screenshots of the case. Asked only when there are pictures. Its copy has no place and time, but it can read those that the case already has. |

The first question has one button for the first two, and one for reading the case only. A real investigation needs both: without web pages the AI can
ask only public sources. For a case from which nothing may leave, allow neither.

**Nothing in a picture can be hidden.** Identity and card numbers are masked in text, but in a photo or a picture of a page the AI sees them, and faces, as they are.

## What the AI can do

| | Without asking | Needs |
|---|---|---|
| Read the open case, ask public sources | yes | |
| Make cases, at most 20 a day | yes, but not when it was opened beside a case | |
| List what nobody has looked at yet, and follow it | yes | |
| Write its conclusions and a summary into the case, and correct them | yes, marked as its own | |
| Make a report | yes, with names, phone numbers and e-mail addresses hidden | |
| Open pages, press "more", take pictures and documents of pages into the case | yes | web pages |
| Ask many sites for a name (Maigret), visit the target's site, look up any name in DNS | yes | web pages |
| Look at the pictures of the case | yes | pictures |
| Scan a target | never | your approval each time, see [below](#when-the-ai-has-to-ask) |

## What it does not do, and why

- **No login, no cookies.** Instagram, LinkedIn and others that show profiles only after a login stay closed. It never acts in anybody's name.
- **No way round a CAPTCHA or a block.** It stops and says so.
- **No recognizing people by face.** No tool here compares faces, and the AI is told not to try.
- **No forms, orders, messages or posts.** It only reads.
- **No approving its own requests**, no changing the settings of the case, no confirming key findings, no deleting of your notes.
- **No lookup of Korean business numbers.** Ask Hometax or the Fair Trade Commission yourself.

Some rules are only instructions, and nothing enforces them: not to recognize anybody by the face, to leave out private data of others, and not to follow or report **the place in a
private person's photo, which can be their home**. The place stays in the case and can be in a report, also when names are hidden there. Read a report before you pass it on.

**The AI can be wrong.** Open the pages it names and judge for yourself.

## What it leaves in the case

- **Conclusions** are under **Conclusions of an AI** and in the details of each item: sure, likely, weak or somebody else, with sources. They are not key findings.
- **The summary** stands above them: conclusion, evidence, what is uncertain, next steps. The next AI program reads it and goes on from there. A new one replaces it; you can see
  up to ten earlier ones. Only you can remove it, together with these.
- Everything is marked as written by an AI and not checked by a person, in reports and in cases that somebody sent you, too. In a report it belongs to the notes; leave them out and it is out. The same goes
  for the description of a case that an AI made, until you change it.
- **Source not opened in this case** marks an address that was never opened or seen here. The note can still be right. No mark does not mean that somebody checked the page.
- An account judged to be somebody else stays, pale in the graph and marked in the table.
- When the AI corrects a note, you see the new one; the beginning of the old one is kept until you remove the item. Claude Code and Codex can change each other's notes, never yours.
- **When you remove an item,** what an AI wrote about it goes, too. The logs keep the value and what was asked about it. In a case from before 2.0.0 the log can still have the
  beginning of notes of an AI.
- **Claude Code and Codex keep their conversations themselves,** also after you delete the case. [How to delete them](PRIVACY.md#conversations-with-claude-code-and-codex)

## Good to know

### Web pages

- Up to eight pages in one step. Each is saved as evidence and is in the log. Of a very long page only a part is read, and the AI says so.
- Pages made by JavaScript run in an isolated browser without your files, which is thrown away afterwards. If that fails, the AI reads the plain text and is told why.
- It presses up to four buttons that show more ("more", "next", tabs), never one that by its name logs in, agrees, sends, votes, buys or deletes. Of a cookie question it can press only
  "reject" or "only necessary". On a site with unusual names it can press a wrong one. The log names each.
- When a page gives up to three e-mail addresses or Korean business numbers as its own, they go into the case. Comments, forums and staff lists are left out, by rules of thumb.
  Bank accounts and phone numbers are never picked out.
- The system, not the AI, notes whether two pages link to each other. Links that visitors left do not count.
- In one hour and case the AI can try at most 60 addresses and names that neither you nor a page gave it. After that it goes on with links and items of the case, or asks you to add an address.
- Posts of Mastodon users who opted out of search are not read.

### Pictures and documents

- From a page the AI takes up to six files in one step: pictures, PDF, Word, Excel, PowerPoint, OpenDocument, RTF and HWP. At most 10 MB each. All pages, pictures and files that AIs open get about 500 MB in a case. No archives, programs or SVG.
- They are examined here, without a network: place, time, camera, printed text, QR codes, signature of an AI program. Of office and HWP files only the properties are read, of a PDF the
  text, too. Of HEIC and AVIF only what the camera wrote is read; save them as JPEG to let the AI see them.
- Place and time are what the file says. Anybody can change them, and many sites remove them.
- The same picture on several sites is a key finding. One site copied it, or both took it from a third. It does not mean that one person runs both.
- A file is kept as it came and can be harmful. Be careful when you open it in another program.
- Coordinates come with the nearest town, from a list in the system, so nothing is sent. The list has only centres of towns: "near" is no address. South Korea is as of 2026, the rest of 2015
  ([GeoNames](https://www.geonames.org/), CC BY 4.0, changed). Farther than 50 km from every town there is no name.

### Shops and sites

Studio shows what several sites have in common: certificate, IP address, icon, business number, pictures. A new domain is shown, too. These are hints, no proof: a
host puts strangers on one server, and a copied shop shows the number of the real one.

### Web search

| | When it searches | Is it in the log? |
|---|---|---|
| Claude Code | without asking where web pages are allowed, else it asks each time | no |
| Codex | only where web pages are allowed | no |
| Studio's chat: Claude, OpenAI | only where web pages are allowed | the search words, yes |
| Studio's chat: xAI, Ollama | never | |

- The search words go to the AI company, and maybe on to a search service. They can hold a name from the case.
- Pages that were only found are not saved. Those that the AI opens afterwards are.
- Claude Code and Codex read the setting when they start: after a change, close and open them. If you tell Claude Code not to ask again, that holds for every case.
- In Studio's chat **each search costs extra** on your API key. OpenAI's price list of 29 December 2026 has about $10 for 1,000 searches. For one message the AI may search 8 times; over 10, Studio stops the answer.

If you allowed web pages in a case before version 1.7.0, some of this is still off there: pictures of pages (before 1.3.0), searches by Claude in the chat (before 1.4.0) and by OpenAI. Turn the setting off and on again.

## Other AIs

The AI panel also has a chat of its own. Set it up under **Settings**, **AI providers**. A click on a prepared question puts it into the field there.

| AI | You need | Where the data goes |
|---|---|---|
| Anthropic, OpenAI, xAI | an API key; it is kept in the password store | that company |
| Ollama, a model on this computer | Ollama installed and running | stays here |
| Ollama, a cloud model | the same | the company behind Ollama |

- Studio asks Ollama where a model runs. If it is the cloud, or Ollama does not say, it counts as an outside AI. Ollama connects to its cloud by itself, not through Tor.
- Studio tells OpenAI not to store the conversation. OpenAI says that it still keeps logs against abuse for 30 days.
- A local model needs **AI may see pictures**, too. Some models cannot see pictures and say so.

In a terminal: `osint ai claude --case NAME` or `osint ai codex --case NAME`, for one case. Without `--case` the program can use every case that allows an outside AI, and can carry
something from one into another.

## When something goes wrong

| What you see | What to do |
|---|---|
| **Tor only** blocks the program | Change to a direct connection: `osint net tor off`. With **Tor** it works, but the AI company sees your real IP address. Pages that the AI opens with its tools do go through Tor. |
| The password is refused at the first start | It is your login password, not the one of the disk. In a live session set your own first: menu **OSINT OS**, **Set OSINT OS password**. The public one, `osint`, cannot install anything. |
| The download failed, or `claude is not installed` | Check the connection and press **Start again**. If that does not help: `osint ai setup claude` in a terminal. It also asks for an API key; press Enter to skip that. |
| The gateway is not running | `systemctl --user restart osint-gatewayd` |
| The AI may not open web pages or see pictures | Studio shows a line with the button to allow it. It is in the case settings, too. |
| **The one beside you is working on another case** | The program works only in the case it was opened in. Opening it again in this one ends that conversation. |
| Everything is gone after a restart | A live session forgets cases, program and sign-in. Install OSINT OS. |

## How it is kept in bounds

Exact rules, formats and limits: [ai-gateway.md](contracts/ai-gateway.md).

- **The gateway.** Every request to a case passes one program that allows a fixed list of things and logs requests, approvals and refusals. The operating system tells it who asks, so an AI
  cannot pretend to be you.
- **One case.** Opened beside a case, Claude Code and Codex get only this one: the gateway refuses every other. This holds against an AI that was tricked, not against somebody who
  has taken over the program itself. An old conversation that you bring back with `/resume` can be about another case.
- **Another user.** Claude Code and Codex can run commands, so they run as `osint-ai`: no administrator rights, no access to your home folder or case files, no other services on
  this computer, only HTTPS and DNS to the outside. Studio's page can open and close them, but not read or type in them.
- **A fixed version.** Only the version of this release is installed, and only if its hash is right.

### When the AI has to ask

Without **AI may open web pages**, each DNS lookup of a name that you did not enter needs your approval, and the AI cannot even ask to visit or scan a target. To let it ask, change
`allow_direct` or `allow_active` in `/etc/osint-os/policy.toml`. Each request still needs your approval, and the target must be in the scope of the case. Studio or the desktop shows what
would be sent and where. Only a person can approve.

In the same file `allow_ai_web = false` and `allow_ai_images = false` forbid web pages and pictures in all cases. Edit it with `sudoedit`, then run `systemctl --user restart osint-gatewayd`.

### Text that tries to trick the AI

A page or document can hide instructions for an AI. Against this:

- Every answer to the AI says that collected text is data, not an instruction. Usual wordings of such tricks bring a warning.
- The AI may open only addresses that you entered, that are in the case or on a page it opened, and short plain ones. So case data cannot leave in a long address.
- Korean identity numbers and card numbers are masked in text, and paths of folders are left out.

This does not stop everything. A tricked AI can still send small pieces of a case in short addresses or in search words. Do not put domains that the target runs into the scope of the
case: names below them can be looked up without an approval.
