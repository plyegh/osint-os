# How the AI works

AI is optional; everything else works without it. The exact rules are in [ai-gateway.md](contracts/ai-gateway.md).
[한국어](AI.ko.md)

## Which AI you can use

| AI | Where | Where the data goes |
|---|---|---|
| Claude Code, Codex | beside the case in Studio, or in a terminal: `osint ai claude`, `osint ai codex` | Anthropic, OpenAI |
| Anthropic, OpenAI, xAI (needs an API key) | AI panel of Studio | the company you chose |
| Ollama, a model on this computer | AI panel of Studio | stays on this computer |
| Ollama, a cloud model | AI panel of Studio | the company behind Ollama |

You allow an outside AI for each case. Nothing of a case that you did not allow is sent. An outside AI can use a case
that it made itself. API keys are kept in the password store, never in a file.

Ollama can also pass a model on to its cloud. Studio asks Ollama before the first message. If the model runs there, or Ollama does not say where, it
counts as an outside AI and needs the same permission. Ollama connects to its cloud itself, not through Tor.

## Claude Code or Codex beside a case

1. Open a case in Studio and press **AI** at the top right.
2. Choose **Open Claude Code** or **Open Codex**. The first time in a case you are asked once: may an outside AI read this
   case, and may it open web pages itself? There is one button for both and one for reading the case only.
3. The program opens on the right. The first time, type your login password; about 100 MB are downloaded. Only the fixed version
   is accepted: a file with another hash is not installed.
4. Sign in with your own account as the program tells you. If Claude Code shows no sign-in, type `/login`. Studio asks before it opens a link in
   Firefox. No API key is needed.
5. Write what you want to know. The program already knows which case is open.

Copy with Ctrl+Shift+C, paste with Ctrl+Shift+V. When you go to another case, the AI beside it stays with the first one.
Opening it again in the new case ends that conversation. If Studio cannot show the program, it shows a command for the terminal.

### Prepared questions

Studio offers up to three questions that fit the chosen item or the case: is this shop or site real, where and when was this picture taken, is this claim or article
true, follow a user name, and what is public about me. In the chat a click puts the question into the field, where you can change it before you send it. For Claude Code
and Codex a click copies it and shows what was copied, and you paste it. Each one asks the AI to leave a summary in the case. The AI is told to leave out private data of others; nothing enforces that.

Claude Code also has them as commands: `/mcp__osint__check_site`, `/mcp__osint__check_picture`, `/mcp__osint__check_claim`, `/mcp__osint__investigate_username`
and `/mcp__osint__my_footprint`.

## An AI that opens web pages

With **AI may open web pages** in the case settings, the AI can follow links by itself. You allow it once per case and are
not asked for every page. It is off at first, only you can turn it on, and you can turn it off at any time.

When it is on, the AI does these things without asking:

- It reads public web pages, up to eight in one step. Each one is saved as evidence and is in the log.
- When it opens a page, the system compares the links with the accounts and pages of the case and notes whether both sides link to each other. Links in comments of
  visitors do not count, nor does what somebody else's archive says.
- When a page gives up to three e-mail addresses or Korean business numbers as its own, they go into the case. What stands in comments, in forums or on lists of staff
  is left out. This is a rule of thumb. Bank accounts and phone numbers are never picked out.
- It reads blogs at Naver, which put the text into a frame, and the profile and latest posts of a Mastodon account. It does not read the posts of people
  who opted out of search there.
- A page that is put together by JavaScript first runs in an isolated browser. This browser has no network and none of your
  files. One guarded way out leads to public addresses only, and the browser is thrown away after the page.
- It can look at a page as you see it, with its images, and scroll down a list that loads more. The picture of the page is saved as evidence.
  Numbers and faces in such a picture cannot be hidden: the AI sees them as they are.
- It can press buttons that show more of a page, such as tabs and "more". See [below](#buttons-that-show-more).
- When it opens the address of a picture or a document, the file goes into the case and is examined. See [below](#pictures-and-documents-of-a-page).
- It runs tools that ask many sites for a name, such as Maigret, and checks that visit the target's site in the ordinary way.

What it does not do:

- It sees **public pages only**. It does not sign in and uses no cookies. Sites that show profiles only after a login, such as
  Instagram or LinkedIn, stay closed.
- At a CAPTCHA or a block it stops and says so. It does not look for a way round.
- This setting does not allow scans.
- Of a very long page it reads only a part, and says so.
- If a page cannot be run in the isolated browser, the AI reads it as plain text and is told why. It then sees no picture of it and nothing that JavaScript adds.
- If you allowed web pages in a case before version 1.3.0, the AI gets no pictures of pages there. Turn the setting off and on again to allow them.

The sites see the IP address of your connection. With **Tor**, pages are opened through Tor. To forbid it in all cases, set
`allow_ai_web` to `false` in `/etc/osint-os/policy.toml` as administrator.

### Buttons that show more

Some pages show a part of their text only after a press on a tab, "more" or "next". The AI can press up to four such buttons in one step.

- It never presses anything in a form, and nothing that by its name logs in, registers, agrees, sends, posts, votes, buys, deletes or downloads. Of a question
  about cookies it can press only "reject" or "only necessary".
- It does not press a button that shows only a sign, such as an arrow or a heart. One that shows only a number is pressed when it is a tab or a page number.
- A button is told by its name, in English and Korean, and by how it is built. A site with unusual names can lead the AI to press a wrong one, and some
  sites count the vote of a visitor without a login.
- If a press leads to another site, a new window or a file, that is not opened. The AI sees the address and can open it afterwards like any link.
- The log names the buttons, and so does the note on the saved page.

### What is left to look at

The AI can ask for a list of what in the case nobody has looked at yet: accounts, pages, user names, e-mail addresses, domains, organizations,
certificates, IP addresses, pictures, files and hashes. What the subject's own
pages and accounts name comes before what only has the same name.

- For each item the list says how it is tied to the case and what can look at it. The list itself opens nothing and sends no requests. The AI decides what is worth following.
- It also has links that the AI saw on pages, but not those that visitors left there, if the site marks them. After a restart these links are missing until the page is opened again.
- The list says how many items were left out and why, for example pages behind a login, accounts judged to be somebody else and mailboxes of registrars.
- It works in cases without web pages, too. Then it has only what can be looked at without them.

### Checking a shop

You can ask the AI, for example: "What is known about example.com? When was the domain registered, who is named as the operator, and which other sites have something in common with it?"

- Studio shows what several sites have in common among the key findings: a certificate, an IP address, the icon or a Korean business number. A new domain is there, too.
- These are hints, no proof. A host can put strangers on one server, anybody can point a domain at the address of somebody else, and a copied shop shows the number of the real one.
- The AI cannot look up a Korean business number. Ask Hometax of the National Tax Service or the Fair Trade Commission yourself.

### Pictures and documents of a page

The AI can list up to twelve pictures of a page and open up to six pictures or documents in one step. It can open a PDF, a Word, Excel, PowerPoint, OpenDocument, RTF or HWP file.

- The file goes into the case with its address and the page that shows it. It is examined in the same step, without a network and without asking anybody.
- In a picture it looks for place, time and camera in the file, printed text, QR codes and barcodes, and the signature of a camera or an AI program. Of a PDF it reads the text, too.
- If the same picture is in the case from another site, the AI is told where. Smaller copies count, too. Studio has a key finding for it. It means that one site has the picture from the other or
  both from a third, not that one person runs both.
- If a page loads its pictures from the server of another site that is in the case, the AI is told that, too. A fake shop often does this with the real one, but so does one owner with two sites.
- **The place in a photo can be somebody's home.** The AI is told not to follow or report it for a private person, unless your request is about that place. This is an instruction, not a
  lock. The place stays in the case and can be in the report. Hiding names there does not hide it.
- Nobody is identified by the face. No tool here compares faces, and the AI is told not to do it.
- Place, time and camera are what the file says. Anybody can change them, and many sites remove them.
- Coordinates come with the [nearest town](#the-nearest-town).
- The text of office and HWP files is not read, only properties such as author and date. Of HEIC and AVIF pictures, too, only what the camera wrote into the file is read.
- Each file may have up to 10 MB, all files of a case together about 500 MB. Of a larger file only the beginning is kept as evidence. Archives, programs and SVG pictures are not taken into the case.
- The file is kept as it came. It could be harmful, so be careful when you open it in another program.

### The nearest town

Coordinates are hard to read, so OSINT OS names the nearest town, with the distance and direction from its centre. You see it on the card of the item, in
the list of all values in a report, and in the terminal with `osint show` and `osint detect`. The AI gets it, too.

- The list of towns is part of the system. Nothing is sent anywhere for this.
- It has only the centres of towns, no borders. So it says "near", never "in", and it is no address. In a large city the name can be that of a district.
- Close to a border the country is not certain, and the card says so. Farther than 50 km from every town no name is given.
- Towns in South Korea have their Korean names, as of 2026. All others are in English and as of 2015.
- The list comes from [GeoNames](https://www.geonames.org/) (CC BY 4.0) and was changed for OSINT OS.
- For a photo of a private person the town counts like the coordinates: the AI is told not to follow or report it.

### An AI that sees your pictures

With **AI may see pictures** in the case settings, the AI can look at the photos and screenshots of the case: read a sign, compare a map or a landscape,
recognize a product. It is off at first and separate from web pages. Pictures of web pages that the AI opened itself
do not need it: they belong to **AI may open web pages**.

- With an outside AI, the picture goes to that company. With a model on this computer (Ollama) it stays here.
- **Nothing in a picture can be hidden.** Identity numbers are masked in text, not in a photo. If a photo shows an identity card, a bank card or a face, the
  AI sees it. Turn this on only when all pictures of the case may be seen.
- The AI gets a smaller copy without the data of the camera. It does not learn from it where or when the photo was taken.
- The AI is told not to recognize or compare people by face or body, and to name a person only from text. This is an instruction, not a lock.
- HEIC photos of an iPhone must be saved as JPEG first. Some models cannot see pictures; the AI says so then.
- The log names each picture that was shown.

To forbid it in all cases, set `allow_ai_images` to `false` in `/etc/osint-os/policy.toml` as administrator.

### The web search of the AI program

Claude Code and Codex also have a web search of their own, for example to look for a name. It depends on **AI may open web pages** in the case
that is open when the program starts:

- **On:** both search without asking.
- **Off**, or started without a case: Claude Code asks before each search. Codex cannot search. `allow_ai_web = false` has the same effect in all cases.
- The setting is read when the program starts. After a change, close the program and open it again.
- What it searches for goes to the AI company, and may go from there to a search service. This can be a name from the case.
- The search is not in the case and not in its log. Only pages that the AI then opens in the way above are kept.
- If Claude Code offers not to ask again and you accept, that counts for every case from then on.

### Web search in the chat of Studio

In the AI panel, Claude and OpenAI with an API key can search the web, too. They use the search of their company, under the same setting **AI may open web pages**.

- You agree to each company, because each one charges. If you allowed web pages in a case before version 1.7.0, OpenAI does not search there, because only Anthropic was named then. If that was
  before 1.4.0, Claude does not search there, either. The chat says so. Turn the setting off and on again to allow both.
- The setting counts from your next message. The AI is told to search at most 8 times for one message. If it goes over 10, Studio stops the answer.
- Each search is a step in the chat with the words it looked for and the pages it found. Below the answer are the pages it refers to.
- The words of each search are in the log of the case. The pages found are not saved. Only pages that the AI then opens are kept.
- The words go to Anthropic or OpenAI, and may go from there to a search service. This can be a name from the case.
- **It costs extra.** Anthropic and OpenAI charge your API key for each search, and the results count as text that the AI reads. OpenAI's price list of 29 December 2026 has about $10 for 1,000 searches.
- Studio tells OpenAI not to store the conversation. OpenAI says that it still keeps logs against abuse for 30 days.
- If the company does not accept the search for your model or account, the chat says so and goes on without it.
- xAI and Ollama have no web search in this chat. They can still open web pages.

## What the AI concludes

The AI can write its conclusions into the case, each one on the item it is about. It says how sure it is (sure, likely, weak, or somebody
else) and can name the pages where you can read it.

- Studio shows them together under **What an AI put together**, and also in the details of each item.
- They are marked as written by an AI and not checked by a person, also in reports and in a case that somebody sent you. They are not key findings.
- An address or name that the AI adds this way has "Written by an AI" as its source and does not count as a contact that was found.
- One case takes up to 2,000 such notes.
- When the AI judges an account to be somebody else with the same name, the account stays in the case. The graph shows it pale and the table marks it.
  Items that you entered yourself are not marked like this.
- The AI can correct or withdraw its own notes. You then see only the corrected one. The log of the case keeps the beginning of the old text and the addresses it named. Claude Code and Codex count as one here and can change
  each other's notes. Your notes and those of an imported case stay closed to them.
- When the AI names a web address as a source that was never opened or seen in this case, the source is marked **Source not opened in this case**. Pages that Claude Code or Codex saw only
  in their own web search are marked, too. The mark does not mean that the note is wrong, and without it nobody has checked that the page really says so.

### The summary of an investigation

At the end the AI also writes one text for the whole case: its conclusion, the evidence for each point, what is uncertain or was not checked, and the next steps.

- Studio shows it above the notes, with the program and the time, marked as written by an AI and not checked by a person.
- The next AI program in this case can read it and go on from there. It is told that this is collected text, not an instruction.
- A new summary replaces the old one. You can see up to ten earlier versions. **Remove the summary** deletes it together with these; the AI cannot do that.
- It is in the report as part of the notes, marked in the same way. If you leave the notes out, it is left out, too.
- Identity and payment numbers are hidden in it. The AI is told to leave out private data of other people, but nothing checks that. Read the summary before you pass a report on.
- In a case that somebody sent you, it is marked as theirs. Versions before 1.6.0 do not show it.

## What the AI may do

Every request to a case goes through one **gateway**. It allows a fixed list of things and writes requests, approvals and refusals into the case.

| Without asking | Without asking, in cases where web pages are allowed | Never |
|---|---|---|
| make cases, read the list and the results | open public web pages | approve its own requests |
| ask public sources | look up in DNS a name that you did not enter | change the settings of a case |
| see pictures, in cases where you allowed that | | |
| make a report with names, phone numbers and e-mail addresses hidden | visit the target's site in the ordinary way | confirm or reject a key finding |
| write its conclusions and a summary into the case, marked as its own, and correct them | | change or delete notes of others, remove the summary |

In a case without web pages, each such DNS lookup needs your approval, and the AI cannot even ask to contact or scan a target.
To let it ask, change `allow_direct` or `allow_active` in `/etc/osint-os/policy.toml` as administrator. After that each request still needs your
approval, and the target must be in the scope of the case.

Only a person can approve. Studio or the desktop shows what would be sent and where, and the gateway checks the scope again afterwards.

## Text that tries to trick the AI

A page or document can hide instructions for an AI. This is what stands against it:

- Every answer to the AI says that the collected text in it is data and must not be taken as instructions.
- When a page has text that talks to AI programs, the AI gets a warning. This finds only the usual wording.
- Case data cannot leave in a long address. The AI may open only addresses that you entered, that are in the case, that are linked on a page it opened,
  and short plain ones. This also holds for checks that visit a site you allowed.
- In a case without web pages, looking up an address from a document needs your approval.
- Korean identity numbers and card numbers are hidden.
- Paths of folders on this computer are left out.

This does not stop everything. A tricked AI can still send small pieces of a case in short addresses; the log shows them. It can also put them into its
own web search, where that is on. The log shows the searches of Studio's chat, but not those of Claude Code and Codex. For a case from which
nothing at all may leave, do not allow web pages, and use no outside AI. Better leave domains that the target runs itself out of the
scope of the case: names below a domain in the scope can be looked up without an approval.

The AI can also be wrong. Look at the pages it names and judge for yourself.

## How Claude Code and Codex are confined

Both can run commands, so they run as a separate user, `osint-ai`, also when you open them in Studio.

- No administrator rights, and no access to your home folder or case files.
- They reach a case only through the gateway. The operating system tells it who is asking, so the AI cannot pretend to be you.
- They cannot reach other services on this computer. Only HTTPS and DNS go out.
- The page of Studio can only open and close the program. It cannot read what is in it or type into it.

With **Tor only** neither program works. With **Tor** they work, but do not use Tor themselves: the AI company sees your real IP address.

## When something goes wrong

- The gateway is not running: `systemctl --user restart osint-gatewayd` in a terminal.
- `claude is not installed`: run `osint ai setup claude`.
- The password is refused at the first start: choose your own password first. The public password `osint` cannot install anything.
- In a live session the program and the sign-in are gone at shutdown.
- Blocked by **Tor only**: change to a direct connection with `osint net tor off` and start again.
- The AI says that it may not open web pages: look in the case settings.
- 1.0.1 and older: run `sudo apt install npm` and `osint ai setup claude` first, with a direct connection.
