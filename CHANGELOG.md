# Changelog

What changed in each version, newest first. [한국어](CHANGELOG.ko.md). Details and decisions are in [docs/releases](docs/releases).

## 2.0.0 (2026-12-31)

If you come from 1.0.1, this is new in all versions since then:

- **Claude Code or Codex works beside your open case**, with your own account and without an API key. It installs itself when you open it for the first time.
- **It investigates by itself, if you allow it for the case:** it opens public web pages, sees pictures, uses the tools of OSINT OS and picks the next step from what it found.
- **It leaves its work in the case:** notes with sources, and a summary that the next AI goes on from.
- **Shops and companies:** what several sites have in common, new domains, Korean business registration numbers.
- **Pictures and documents of web pages** go into the case and are examined. Coordinates come with the nearest town.
- **Copy and paste with your Mac**, once you turn it on.
- **Korean input** also works in the terminal and in KeePassXC.
- **Prepared questions**, for when you do not know how to start.

One update file takes you from 1.0.1 to 2.0.0. [How to update](docs/INSTALL.md#5-update-an-installed-system-to-a-new-osint-os-version)

What follows is new since 1.7.0. This version makes the first use easier and the answers of the AI clearer.

### New

- **The guide to the AI is written anew**, for somebody who has never used one: five steps to the first question, what you allow, what stays in the case, and what to do when something goes wrong. [Read it](docs/AI.md)
- **The first start tells you what comes next.** Before you sign in, three lines say how it goes. The installation says which password it wants, and that you do not see it while you type.
- **The AI can tell "found nothing" from "not looked".** After each search it gets a list of the sources that had no entry, and one of those that were not asked, with the reason.
- **A source without a page is marked.** When the AI names a page that answered "not found", the note says so with `(HTTP 404)` or `(HTTP 410)`. Such a source can only support that nothing is there.
- **A description that an AI wrote is marked,** in the list of cases, in the settings of the case and in reports.

### Changed

- **Claude Code and Codex work only in the case you opened them beside.** Every other case is refused, even if a page tricks the AI into asking. For another case, open the program there.
- **More goes when you remove something.** With an item go the texts that an AI wrote about it; they are no longer copied into the logs. With a case go its lines in the log of the AI gateway. Claude Code and Codex keep their conversations themselves: the dialog says how to delete them.
- **The AI has more limits:** 500 MB in a case for everything it opens, web pages included; 20 new cases a day; 60 addresses in an hour that neither you nor a page gave it.
- With the connection "Tor", the question before the first start says that the AI company sees your real IP address. Until now you read it only afterwards.
- The question before the first start says in three points what goes to the AI company, what the AI may do, and what is kept.
- Studio says which account you need: a paid Claude plan or an Anthropic Console account for Claude Code, a ChatGPT account for Codex. Without an open case it leads you to your cases.
- Beside Claude Code and Codex, a line in Studio shows where the prepared questions are.
- When the program or its installation fails, Studio and the terminal say so in your language, with the reason and what you can do.
- The first setup says which connection works with the AI and which does not, and how to switch between Korean and English.
- The AI sees which of the public sources gets what it looks up. It also sees when an account and a page are the same address, so it need not open it twice.

### Good to know

- **Nothing about the AI is on by itself.** In each case you decide whether an outside AI may read it, open web pages and see pictures. What it reads goes to its company.
- The AI programs do not work with "Tor only". The AI can be wrong: look at the pages it names.
- **After an update from 1.0.1, copy and paste is off.** Turn it on in the menu under "Clipboard sharing", and in the settings of the virtual machine, too.
- The update from 1.0.1 needs the internet for a few small packages from Kali. Files in `/etc` that you changed stay.
- "Found nothing" means that this source has no entry, not that there is nothing. A page that is missing today may have been there before.
- The logs keep the value of a removed item and what was asked about it. In a case from before 2.0.0 the log can still have the beginning of notes of an AI.
- An AI that you start in the terminal without `--case` can use every case that allows an outside AI, and can carry something from one into another.
- No new program was added since 1.7.0.

## 1.7.0 (2026-12-31)

This version makes the work with an AI easier to check, and gives places a name.

### New

- **Coordinates come with the nearest town.** You see its name, the distance and the direction: in the item, in the list of all values in a report, and in the terminal. The AI gets it, too. The list is part of the system, so no position is sent anywhere. [More about it](docs/AI.md#pictures-and-documents)
- **Prepared questions in Studio.** Is this shop or site real? Where and when was this picture taken? Is this claim or article true? The two known ones are there, too: follow a user name, and what is public about me. Studio offers up to three that fit. In the chat a click fills the field. For Claude Code and Codex it copies the text. [More about it](docs/AI.md#the-way-in-five-steps)
- **OpenAI can search the web in Studio's chat.** Until now only Claude could. It needs your own API key, and OpenAI charges extra for each search, about $10 for 1,000 by its price list of 29 December 2026. A case that allowed web pages before this version does not allow it yet: turn that setting off and on again. [More about it](docs/AI.md#web-search)
- **Several files in one step.** The AI can take up to six pictures or documents into the case at once.
- **Pictures from the server of another site are noticed.** When a page loads its pictures from a site that is in the case, the AI is told. A fake shop often does this with the real one.
- **The AI can correct its own notes.** It can replace or withdraw them. The log of the case keeps the beginning of the old text.
- **Sources that nobody opened are marked.** When the AI names a web address that was never opened or seen in the case, Studio and the report say so.

### Changed

- When a page cannot be run in the isolated browser, the AI now reads it as plain text instead of giving up.
- Answers to the AI are shorter. Checks that failed are listed apart from the key findings, and relations that can be seen from the items themselves are only counted. In Studio and in the report nothing is left out.

### Fixed

- **A removed picture is now gone from the disk.** If the same picture had also come with a "page not found" answer, its file stayed there after you removed it.

### Good to know

- The town is near, not the place itself. The list has only the centres of towns, and close to a border the country can be wrong. Towns in South Korea have Korean names as of 2026, all others are in English as of 2015.
- **The town of a photo can tell where somebody lives.** The AI is told not to follow or report it for a private person, unless your request is about that place. This is an instruction, not a lock.
- A page that loads pictures from another site proves nothing. One owner can have both sites.
- A marked source is not wrong, and one without a mark is not checked. Pages that Claude Code or Codex saw only in their own web search are marked, too.
- Claude Code and Codex count as one and can correct each other's notes. They cannot change yours.
- xAI has no web search in the chat. Its documentation does not say how the search words can be shown to you.
- The list of towns comes from GeoNames (CC BY 4.0) and takes 1.3 MB. No new program was added.

## 1.6.0 (2026-12-31)

This version is about what stays after an investigation, and about the pictures and documents on web pages.

### New

- **The AI leaves a summary in the case.** It writes down its conclusion, the evidence, what is uncertain and what to do next. Studio shows it above the AI's notes, marked as written by an AI and not checked. You can remove it. It is also in the report, with the notes. [More about it](docs/AI.md#what-it-leaves-in-the-case)
- **The next AI goes on from there.** When you open Claude Code or Codex in the case another day, it can read the summary and need not start again. A new summary replaces the old one, and you can still see the ten before it.
- **Pictures and documents from web pages go into the case.** When the AI opens the address of a picture or a document (PDF, office, HWP), the file is saved with the page it came from and examined in the same step: place and time in the file, camera, printed text, QR codes and barcodes, signature, hashes, and the text of a PDF. [What is examined](docs/AI.md#pictures-and-documents)
- **The AI can list the pictures of a page.** It gets up to twelve, with their captions. Logos, icons and adverts are left out where they can be told apart.
- **The same picture on another site is noticed.** If a picture is already in the case from somewhere else, the AI is told where. Smaller copies are recognized, too.
- **A new key finding: the same picture on several sites.** It states the fact and names harmless explanations. It can be a press photo of the maker, a picture of a shared supplier or a template, or one site copied the other.

### Fixed

- **The self-test of a new installation no longer fails because there was no security update yet.** The days now count from the installation. After 7 days without an update there is a warning, after 30 days the test fails, as before.
- **A terminal that you open before the first setup now uses the language you chose, too.**

### Good to know

- **The place in a photo can be somebody's home.** It stays in the case, as with any photo you add yourself. The AI is told not to follow or report it for a private person, unless your request is about that place. This is an instruction, not a lock. For an investigation about a private person you can leave "AI may open web pages" off.
- **Faces are never identified.** OSINT OS has no tool that compares faces, and the AI is told not to do it.
- Place, time and camera are only what the file says. Anybody can change them, and many sites remove them.
- The text of office and HWP files is not read, only their properties, such as author and date. A file may have up to 10 MB, and all files that the AI takes from pages into one case 500 MB.
- The files are examined without a network, in the sandbox. They are kept as they came, so be careful when you open one in another program.
- All of this belongs to "AI may open web pages". Where a case already allows that, you are not asked again.
- A summary can be wrong, and it can name people. Read it before you pass a report on. To leave it out, turn the notes off in the report.
- If you changed `/etc/osint-os/policy.toml`, your file stays, and the update adds the summary. If the AI may not write conclusions or read whole cases there, it does not get the summary. The update says so.

## 1.5.0 (2026-12-31)

This version is about shops and companies: who may be behind a site, and what several sites have in common.

### New

- **Other sites on the same certificate.** The checks of a domain's certificates now say which other sites are on them. Few sites suggest one operator, many a hosting company.
- **Korean business registration numbers.** Type one in, with or without dashes. A number with a wrong check digit is not accepted. When the AI opens a page that states its number, the number goes into the case. If pages of another site in the case name it too, the AI is told.
- **The contacts of a page stay in the case.** When the AI opens a page, it keeps up to three e-mail addresses that the page gives as its own. Addresses in comments, in forums and on lists of staff are left out.
- **Five new key findings about sites:**
  - a domain was registered less than 90 days before it was looked at
  - one certificate names several sites
  - several sites were seen at the same IP address
  - several sites have the same icon
  - several sites name the same Korean business number

  Each one states a fact and names harmless explanations. None says that a site is a fraud.
- **More in the list of what is left to look at.** It now also has certificates, IP addresses, organizations and hashes of files. The newest certificate stands for all of a site. Mailboxes of registrars and addresses of large CDNs are left out and counted.
- **Korean service numbers.** The phone check knows numbers such as 1588-0000, 02, 070, 080 and 050 without a country code when the system language is Korean. It says what kind of line it is.

### Fixed

- **An older and a newer sighting of the same fact are no longer mixed.** When an old scan and the DNS of today named the same address, the date of the old scan could end up on the answer of today. Now the most current report stands in front, and the others are kept beside it with their source.
- **When several pages claim the same account, the case keeps all of them.** Before, only the last one stayed. The check of a Mastodon account could then miss that an earlier page and the account link to each other.
- **Links on an old copy at web.archive.org count as links of the original site.** The AI gets the original addresses, and links that the archive itself adds are left out.

### Good to know

- **OSINT OS does not look up business numbers.** Hometax of the National Tax Service and the Fair Trade Commission offer that as web forms. Ask there yourself whether the business is active and whose number it is. A right check digit does not prove that a number was ever given out, and a copied shop shows the number of the real one.
- Numbers and contacts of pages come only from pages that the AI opens. Bank accounts and phone numbers are not picked out of pages.
- Which contact belongs to the page is a rule of thumb. The address of somebody else can still get into the case, for example when a site does not mark its comments.
- The age of a domain is known only when its registry gives the date. Without a date there is no such finding.
- Old cases need no change. Some of the new findings can appear in them at once, from what is already there. Sightings that were mixed are put right when the check runs again.

## 1.4.0 (2026-12-31)

### New

- **The AI can press buttons that show more of a page.** It opens tabs, "more" and "next", up to four in one step. It does not fill in forms, log in, agree, vote, buy or send. This belongs to "AI may open web pages". [What it presses](docs/AI.md#web-pages)
- **The AI can ask what is left to look at.** It gets a list of accounts, pages, names and pictures in the case that nobody has looked at yet, those closest to your subject first. This is meant to keep it from stopping too early.
- **Claude with an API key can search the web in the chat of Studio.** It can when you allow web pages in the case with this version, where the question names the cost. You see the words of each search and the pages it found. [How it works](docs/AI.md#web-search)
- Studio says so when the AI you chose has no web search in this chat. That is so for OpenAI, xAI and Ollama. They can still open web pages.

### Fixed

- **A visitor's link no longer counts as the word of the page.** When the AI opened a link from a comment or an advert, the case said that the page itself links there. Now it is noted as a link of a visitor. This works where the site marks such links.

### Good to know

- **Each web search costs extra.** Anthropic charges for it, and the results count as text that the AI reads. Claude is told to search at most 8 times for one message. If it goes over 10, Studio stops the answer. The words of a search go to Anthropic, and can hold a name from the case.
- Where a case already allows web pages, you are not asked again, and the AI may press buttons there. To stop that, turn "AI may open web pages" off.
- In a case where you allowed web pages before 1.4.0, Claude does not search from the chat, because it costs. Turn "AI may open web pages" off and on again to allow it.
- The AI tells buttons apart by their name, in English and Korean, and by how they are built. On a site with unusual names it can still press a wrong one. It is not logged in anywhere, but some sites count votes of visitors, too.
- When a button leads to another site, that site is not opened at once. The AI can open it afterwards like any link.
- After a restart, the list no longer has links that were seen on pages but are not in the case. They come back when the page is opened again.
- If you changed `/etc/osint-os/policy.toml`, your file stays, and the update adds the new list. If you had taken tools for reading a case away from the AI there, it does not get the list. The update says so.

## 1.3.0 (2026-12-31)

### New

- **The AI can look at a web page, not only read its text.** It gets a picture of the page with its images, so it also sees maps, signs and text in images. It can scroll down pages that load more, up to six times. This belongs to "AI may open web pages".
- **The AI can look at the pictures of your case, if you allow it.** It can enlarge a part of a photo to read a small sign. The new setting "AI may see pictures" is off at first, and you turn it on for each case. [What this means](docs/AI.md#what-you-allow)
- **You see what the AI has seen.** The chat of Studio shows the pictures that were made for the AI. Pictures of web pages are kept in the case, also those for Claude Code and Codex, and the evidence page now shows them.
- **Studio tells you when the AI was refused something.** When Claude Code or Codex wanted to open a page or see a picture and the case does not allow it, Studio says so and offers the switch.

### Changed

- **Cloud models of Ollama count as an outside AI.** Ollama can run a model on its own servers. Studio took such a model for one on your computer and did not ask. Now the case has to allow an outside AI first. The same holds when Ollama does not say where the model runs.
- Studio shows what it means before you allow the AI to open web pages or see pictures.

### Good to know

- **Nothing in a picture can be hidden.** Identity numbers are masked in text, but not in a photo or in a picture of a web page. The AI also sees faces, bank cards and number plates. With an outside AI, the picture goes to its company.
- The AI is told not to recognize or compare people by their face. This is an instruction to the AI, not a technical barrier.
- The place and time stored in a photo are not sent with the picture.
- In a case where you allowed web pages before 1.3.0, the AI gets no pictures of pages yet. Turn "AI may open web pages" off and on again to allow them.
- The picture of a web page shows its top, about four screens. The AI does not press buttons such as "load more".
- HEIC and AVIF photos cannot be shown to the AI. Save them as JPEG first. Some AI models cannot see pictures at all.
- If you changed `/etc/osint-os/policy.toml`, your file stays, and the update adds what is new. If you had taken tools for reading a case away from the AI there, it does not get to see the pictures of a case. The update says so.

## 1.2.0 (2026-12-30)

### New

- **The AI keeps its conclusions in the case.** Each one is on the item it is about, with how sure the AI is and where you can read it. Studio shows them together under "What an AI put together". They are marked as written by an AI and not checked by a person, also in reports.
- **Somebody else with the same name is kept apart.** When the AI judges an account to belong to another person, the graph shows it pale and the table marks it. Nothing is deleted.
- **Links between accounts are checked by the system.** When the AI opens a page, the system compares its links with the accounts and pages of the case, and notes whether both sides link to each other or only one. Links left by visitors do not count.
- **More can be read.** The GitHub check now also reads the list of repositories and keeps the text of the README, and a new check reads the profile and latest posts of a Mastodon account. The AI can also read blogs at Naver. The posts of people who opted out of search at Mastodon are not read.

### Changed

- **The AI needs fewer steps.** It opens up to eight pages at once and gets shorter answers. In a test with made-up people, the same question took 21 tool calls instead of 39. This was one run with each version, with Claude Sonnet; your numbers will differ.
- When a check does not fit what was entered, the AI is told why nothing ran and what the check takes.
- Claude Code and Codex may use their own web search without asking, but only in a case with "AI may open web pages". Without it, Claude Code asks each time and Codex cannot search. [What this means](docs/AI.md#web-search)

### Good to know

- What the AI program searches for goes to its company and is not in the log of the case. It can be a name from the case. The setting is read when the program starts: after a change, close it and open it again.
- When a Mastodon server says that it has verified a link, the case names that server. It counts as linked both ways only after the other page was read here too.
- The AI can be wrong, also when it says "sure". Look at the pages it names.

## 1.1.0 (2026-12-29)

### New

- **Claude Code or Codex beside your case.** Studio opens the program on the right, and it knows which case is open. You sign in with your own account: no API key, no separate terminal. It is downloaded at the first use, after your password.
- **The AI can open public web pages itself**, when you allow it for the case. You are asked once per case, not for every page. It can also read pages that are put together by JavaScript, in a closed browser that cannot reach your files or your network. Every page is kept in the case. It never signs in anywhere and stops at CAPTCHAs and blocks. [How it works](docs/AI.md)
- **Follow what a person links to.** New checks read a site at `github.io`, the profile links on a web page, and the accounts somebody proved on Keybase. The GitHub check now also reads the linked accounts and the profile text. The result keeps apart whether both sides link to each other or only one says so.
- **Copy and paste between your computer and the virtual machine**, in UTM and virt-manager. It is off until you turn it on in the first setup or in the menu. Text and pictures, no files. While it is on, programs on one side can read what you copy on the other, passwords too. [How to turn it on](docs/INSTALL.md#copy-and-paste-with-your-computer)

### Fixed

- `osint` was not found with `sudo` and in a root terminal.
- Claude Code and Codex could only be installed after adding a missing program (npm) by hand. It is not needed any more.
- With the connection "Tor", Claude Code and Codex can be downloaded, through Tor. With "Tor only" they say at once that they do not work, and why.
- Korean can be typed in the terminal and in KeePassXC. A part of the input method was missing there.
- After choosing Korean in the first setup, the system no longer asks whether to rename the standard folders.

### Good to know

- What an outside AI reads from a case goes to its company. Claude Code and Codex do not use Tor, so that company sees your real IP address.
- If you installed `spice-vdagent` yourself, the update turns it off. Turn it on again in the menu.
- If you changed `/etc/osint-os/policy.toml`, your file stays, and the update adds what is new. If you had taken tools away from the AI there, it may not open web pages until you allow that in this file.

## 1.0.1 (2026-12-28)

The first version offered to the public. It has everything of 1.0.0, which was tested but not published.

### Security

- A long text with many spaces could freeze Studio and the AI gateway. Such text is now limited before it is read.
- When the Tor address was set as proxy by hand, some checks still asked the normal name server. They are refused now.
- An outside AI can no longer find out from error messages whether a case with a certain name exists.
- New ISOs have Firefox 153.9 with 103 security fixes, taken from Debian because Kali does not have it yet.
- Current Kali packages, among them fixes for libgme and Net::SSLeay (also only in new ISOs).
- The guides show how to check who built a download, not only its checksum. The same works for the update file.

### Rights of others

- OSINT OS has its own look and name everywhere: boot menu, disk password screen, desktop, system information. Kali's logos and pictures are gone. It is still based on Kali Linux, and says so.
- Every release comes with the source code of the free software in it ([where to find it](docs/SOURCES.md)).
- Places from OpenStreetMap name their source.

### Responsible use

- New pages about [responsible use](docs/RESPONSIBLE_USE.md) and [privacy](docs/PRIVACY.md): what leaves your computer, when, and to whom. They are also in Studio, without the internet.
- Studio reminds you of the limits before a username search and before repeated checks of a person.

## 1.0.0 (2026-12-27)

Tested, but not published. 1.0.1 replaces it.

### New

- Nothing is left out in silence: large cases load completely, up to 50,000 items, or Studio says how many are shown.
- Installation guide and user guide in English and Korean, inside the system.
- Password, update and status windows in Korean. Times in the time zone you choose.
- An update file can also bring new Python libraries.

### Fixed

- Links in Studio did not open in Firefox. This was so in all versions before.
- A full disk or a missing permission is no longer called a damaged case.
- The live system says that cases are gone at shutdown. A link opened in Tor mode warns that Firefox does not use Tor.

## 0.9.0 (2026-12-27)

### New

- What a link says by itself: when a post or account was made, where a redirect leads, who shared it.
- Reads your own chat export from KakaoTalk, Telegram, WhatsApp or a mailbox.
- Remove an item or a whole case. Files and checks wait in a queue instead of pushing each other out.

### Changed

- "Nothing found" appears only when a source was really asked.
- Hidden details in a report also cover shortened values and hashes of addresses.
- The network services run in a tight sandbox. Ghostscript is gone.
- An update survives a power cut: run the same command again.

## 0.8.0 (2026-12-26)

### New

- Reads QR codes and bar codes in pictures, and leaves out what looks like a password.
- Checks the signature of a picture (C2PA) and says what it does not prove.
- Takes frames out of a video, with their times. Links pictures that look alike.
- Text recognition also for Japanese, Chinese, Russian, Ukrainian and Arabic.
- `osint sources check` tells which sources work on your connection.

### Changed

- Graphs open much faster: 300 items in 0.8 instead of 24 seconds in a test.
- 123 packages fewer. The ISO went from 1,545 to 1,459 MB.

## 0.7.0 (2026-12-25)

### New

- Ten step-by-step guides, for example for a photo, a missing person, a website or a phishing mail.
- A page with 1,711 tools in ten groups, with search in Korean and English.
- A new report: summary, findings, what could not be checked, evidence, method. Phone numbers, addresses and names can be hidden.
- Studio comes back to the same place after a crash.

### Changed

- Programs that open downloaded files have no network and see no other files.

### Fixed

- The updater of 0.3.0 to 0.6.0 could delete the app when the very last step failed, for example on a full disk. The old version comes back now.

## 0.6.0 (2026-12-25)

### New

- Follow a case over time: OSINT OS asks again and shows what is new, gone or different. A daily check is possible and off at first.
- A map that works without the internet.
- Export as CSV, GraphML, STIX and GeoJSON, and import of a case. Light theme.

### Changed

- The ISO went from 1,865 to 1,573 MB. The case list opens in 0.13 instead of 0.31 seconds.

## 0.5.0 (2026-12-24)

### New

- Sanctions lists (USA, UN, UK), searched on your computer.
- News, network data, Tor relays, people in Wikidata, Bluesky, aircraft, ships and satellite pictures.
- Start screen "What do you have?".

### Changed

- A check that could not be done is shown as "not checked", never as "nothing found".
- Private addresses are not sent to outside services.

## 0.4.0 (2026-12-24)

### New

- Korean input, case titles in any language, a page with the key findings.
- Position of the sun for a place and time, reading of e-mail files, open ports from Shodan's free database.
- Links to Korean sources.

### Fixed

- The Tor modes start and stay on after a restart. If the setting is damaged, traffic is blocked.
- The AI gateway starts. Two files with the same name stay two items.

### Removed

- Sherlock, subfinder and more than 100 packages that nothing used.

## 0.3.0 (2026-12-23)

### New

- Reads the text of PDF files and the printed text in photos (English, Korean, Welsh).
- Says when a picture declares itself AI-generated, or when its file type is not what the name says.
- "Add file" button in Studio.
- Update of an installed system without a new ISO.
- ISO for Macs with Apple Silicon (arm64).

## 0.2.0 (2026-12-22)

### New

- About fifteen more checks, among them certificates, company registers, phone numbers, Bitcoin addresses and videos.
- API keys for sources, kept in the password store of the desktop.
- Security updates by themselves on installed systems.

### Changed

- More protection in the kernel, against attacks through hardware and the processor. AppArmor for Studio, Firefox and the AI tools.

## 0.1.0 (2026-12-21)

### New

- The first version: a live and installable system for virtual machines, based on Kali Linux, with an encrypted disk and no service that listens on the network.
- OSINT Studio, the `osint` command, cases with evidence and a record of every step, reports.
- A catalog of about 1,960 tools from cipher387's collection, and Maigret for usernames.
- Three ways to connect: direct, Tor for the tools, Tor only.
- AI helpers that ask before they touch a target.
