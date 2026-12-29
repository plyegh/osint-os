# Privacy

The project runs no server for OSINT OS and receives no data from your system. There is no usage tracking.

## What stays on your computer

Cases, evidence, reports, settings and the record of what was done. API keys are in the password store of the desktop.
An installed system can encrypt the whole disk; the easy installation always does. A live session forgets everything at
shutdown, unless you started it with persistence.

## What leaves your computer, and when

| When | Who receives something | What |
|---|---|---|
| You start a check | The sources you chose, listed with every check | What you search for and your IP address. With Tor: the address of a Tor exit instead of yours |
| You allow a check that contacts the target | The target | Your request and your IP address |
| Repeated checks (off by default) | The same sources | The same again, at the times you chose |
| Updates and the daily security check | Kali, Debian, CISA, FIRST (EPSS), OSV | Your IP address; OSV and EPSS also the packages and vulnerability numbers asked about |
| You allow an outside AI for a case | The AI company you chose | Your questions, and those results of the case that the AI reads. Where you allow it, also pictures of the case |
| You start Claude Code or Codex | npm (the download, once); then Anthropic or OpenAI | npm: your IP address. The AI company: your account and your real IP address, also with the connection "Tor" |
| Claude Code or Codex uses its own web search. Without asking only where you let the AI open web pages; otherwise Claude Code asks first and Codex cannot | Anthropic or OpenAI, and possibly a search service they use | The search words. They can hold names from the case |
| Claude or OpenAI with an API key searches the web in Studio's chat. Only in cases where you let the AI open web pages | Anthropic or OpenAI, and possibly a search service they use | The search words. They can hold names from the case. The log of the case has them, too |
| You let the AI open web pages in a case | The sites it opens, and the servers their pages load from | The address of the page, your IP address or that of a Tor exit. The AI can also take pictures and documents of pages into the case; what it reads in them goes to its company |
| You turn on clipboard sharing in a virtual machine | Your own computer (the host) | What you copy in OSINT OS. Programs in OSINT OS can also read what you copy on the host |
| You open a page in Firefox | The website | What every browser sends. Firefox does not use Tor unless you choose "Tor only" |
| The clock is set | Time servers of the network or of Debian | Your IP address |

Every source has its own privacy terms. The project does not see these requests and cannot delete anything there.

## People in your cases

When you collect information about people, you decide why and how. In many countries this makes you responsible for it
under data protection law. A report can hide phone numbers, email addresses and other details before you pass it on.

## Downloads and help

Downloads, issues and security reports are on GitHub, under GitHub's privacy statement. Issues are public: write nothing
about a case or a person there.
