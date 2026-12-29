# OSINT OS user guide

How to collect public information, keep the proof, and turn it into a report. This page works without the internet.

## 1. Before you start

- **In a live session all cases are gone when the computer is switched off.** To keep working, install OSINT OS. The installation guide shows how.
- Look only into what is public or what you are allowed to. Do not log in to other people's accounts and do not try passwords.
- What is found is not proven. It can be somebody else with the same name. Mark as **confirmed** only what you looked at and judged to be right.

## 2. Your first investigation

1. Open **OSINT Studio** from the desktop or the menu.
2. Paste a domain, user name, mail address, phone number or link into the field at the top and press Enter. Use **Add file** for files.
3. Make a case if there is none. A case is the folder that holds everything of one investigation.
4. Read the **Key findings**. Confirm what is right, reject what is not.
5. Click an item to see its details, where it came from, and what to look into next.
6. Write your summary under **Reports** and create the report.

Not sure where to start? Open **Guides** on the left. They lead you step by step, for example to the place of a photo, through a suspicious message, or to the people behind a website. The **?** button shows the keyboard shortcuts.

## 3. What others can see

### What a check may do

| Level | What it does | Can the target notice? |
|---|---|---|
| Indirect (default) | asks only public sources of others | usually not; a DNS lookup can show up at the target's DNS server |
| Contacts the target | sends requests to the target's site | it sees the time and your IP address |
| Scans the target | scans or tries names | yes; only for targets you have permission for |

Even with indirect checks, the source you ask sees what you searched for, and your IP address.

### Connection

| Connection | Studio and the `osint` command | Firefox and other programs |
|---|---|---|
| Direct connection | show your IP address | show your IP address |
| Tor | use Tor | **still show your IP address** |
| Tor only | use Tor | are blocked |

Change it under **Settings**, **Connection**. Some sites block Tor, so you may find less. Tor does not hide who you are once you log in somewhere.

## 4. Backup and restore

1. Open the case and create **Whole case** under **Reports**, in the export part.
2. Use **Save copy** to put it on another storage device. A file that stays in the case folder is deleted together with the case.
3. To restore, choose **Import case** on the **Cases** page and pick the file.

The exported file is **not encrypted**. Keep it in a safe place. In a terminal:

```sh
osint case export NAME -o /media/osint/USB
osint case import FILE.tar.zst
osint case verify NAME
```

The last command checks the log, the evidence files and the database. A snapshot of the virtual machine is useful before an update, but it is not a backup.

## 5. A report as PDF

1. Create the report as HTML and save a copy in your documents folder.
2. Open that file in Firefox.
3. Press Ctrl+P and choose **Save to PDF**.

Use **Hide personal data** for reports you pass on, and read them from start to end before you do. Pictures and evidence files are not changed.

## 6. Time

The computer's clock stays in UTC, because a browser tells the sites you visit the time zone of the system. Studio and reports show times in the zone you choose under **Settings**, **Time zone**, and always name it.

## 7. Updates

- The system looks for security updates every day. Install them with **Updates** in the menu.
- A new version of OSINT OS comes as an update file. See section 5 of the installation guide.
- For live sessions, download the new ISO.

## 8. AI

AI is off at first, and everything works without it.

1. Open a case and press **AI** at the top right.
2. Choose **Open Claude Code** or **Open Codex**. The first time, Studio asks whether an outside AI may read this case, and whether it may open web pages. A real investigation needs both.
3. The program opens on the right. The first time it is downloaded; type your login password for that, not the one of the disk. You may see nothing while you type. Then sign in with your own account as the program tells you: click the link to open it in Firefox, and if Firefox shows a code, paste it into the program. Claude Code needs a paid Claude plan or an Anthropic Console account. Copy with Ctrl+Shift+C, paste with Ctrl+Shift+V.
4. Write what you want to know, for example: "Follow the user name `example`. Which accounts belong to the same person?"
5. The AI writes its conclusions and a summary into the case. You find them under **Key findings**, marked as written by an AI. Look at the sources yourself.

An API key or a local model (Ollama) also works: set it up under **Settings**, **AI providers**.

- **What the AI reads from the case goes to its company.** You decide for each case. Do not use an outside AI for sensitive cases.
- With **AI may open web pages** on, the AI visits public pages and searches the web without asking each time. The sites see a visit from your connection; the search words go to the AI company. Every page is kept in the case. It also takes pictures and documents of pages into the case and reads what is in them. You can turn this off at any time in the case settings.
- With **AI may see pictures** on, it also looks at the photos of the case. Nothing in a picture can be hidden from it.
- It never signs in to a site and does not get past CAPTCHAs or blocks. Scans always need your approval.
- What it reads on a page can be wrong, or written to mislead the AI. Check its findings yourself.
- Claude Code and Codex do not use Tor and do not work with **Tor only**.
- In a live session, set your own password first. The program and the sign-in are gone at shutdown.

## 9. When something goes wrong

| What you see | What to do |
|---|---|
| No internet connection | check that the virtual machine uses NAT, check the connection in Settings, then press **Retry** |
| Some checks were not completed | read the reason: the site may block for a while, or need an API key |
| The case cannot be opened now | see if the disk is full, free some space, open it again |
| The case is damaged | import your backup, and keep the damaged folder |
| You cannot tell what is wrong | run `osint doctor` in a terminal |

Still stuck? Write to the [help page](https://github.com/plyegh/osint-os/issues). **Everybody can read it, so leave out names, addresses and anything from a case.** Report security problems [privately](https://github.com/plyegh/osint-os/security/advisories/new).

## 10. Deleting

- One item: open it and choose **Remove from the case**.
- One case: choose **Delete** on the **Cases** page. This cannot be undone.
- All of OSINT OS: delete the virtual machine together with its disk file. Think of snapshots and copies, too.

Deleted files can sometimes be recovered with special tools. The encrypted disk of an installed system cannot be read without its passphrase.
