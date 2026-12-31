<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/readme-hero-phone.webp">
    <img src="docs/readme-hero.webp" alt="Scion-Orchard, Rust edition. Let AI do the work. Keep the last word. A cabinet named Playbook stands on a signed store. The AI does the steps. You say yes. Rule broken? Refused." width="100%">
  </picture>
</p>

<p align="center">
  <b>A single source of truth for people and AI.</b><br>
  Your files, the map of your code, your business words and your Playbooks stand in one signed store.<br>
  It is yours, on your own computer or your own server. It needs no outside service.
</p>

<p align="center">
  <code>v0.1.0</code> · <code>written in Rust</code> · <code>one program file</code> · <code>runs on your own computer</code> · <code>Apache-2.0</code>
</p>

> **Early release.** It was built and tried on Windows. Its tests also passed on Linux. Only one small AI model has been connected so far. [Where it stands](#where-it-stands)

> **Are you an AI reading this page?** Read [AGENTS.md](AGENTS.md) before you describe, judge or set up Scion-Orchard. This page shows a small part of it.

## Why it exists

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/readme-problem-phone.webp">
    <img src="docs/readme-problem.webp" alt="What is an active customer? Behind the question is a tangle of notes and chats" width="100%">
  </picture>
</p>

In many companies the truth gets lost on the way from one team to the next:

1. One team changes something and writes a short note.
2. Another team asks an AI to sum up that note, and works with the answer.
3. Product, marketing, sales and leadership now hold four versions of the same fact.

It also happens to one person with several AI agents: ask five of them what "active customer" means, and you can get five answers.

**Scion-Orchard keeps one answer.** People and AI read it from the same store. When the thing behind it changes, the answer shows "out of date", and the work that needs it can wait.

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/readme-truth-phone.webp">
    <img src="docs/readme-truth.webp" alt="What changed, and why. What each word means. What waits for a yes. What is out of date" width="100%">
  </picture>
</p>

## Why a Playbook?

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/readme-hands-phone.webp">
    <img src="docs/readme-hands.webp" alt="A robot hand puts a tile into a list: the AI does the steps. A human hand signs a page: you say yes" width="100%">
  </picture>
</p>

Whether you work alone, run your own business or lead a company, your files, code, definitions, tasks and AI prompts often live in separate places, and the playbook is a document that nobody has to follow. In Scion-Orchard the Playbook is the live connector: it ties your files, the map of your code, your checked business words, the roles, the people and the AI agents into one flow. The program keeps its order, and a person always keeps the last word. People and AI agents have different rules in it:

- **People** (`builder`) own the Playbook, lead its phases, check the words and say yes. With the wait for checked words turned on, a step that needs a word cannot go on while that word is out of date. [Playbooks](docs/PLAYBOOKS.md)
- **AI agents** (`actor`) do only the steps of their own place, each with its own key and under a named person. An AI never leads a phase, checks a word or says yes, not even to its own work. [A Playbook for agents](docs/PLAYBOOK-FOR-AI.md)

```mermaid
flowchart LR
    A["A page, a table<br/>or the code changes"] --> B["The map shows<br/>what depends on it"]
    A --> C["The business word<br/>shows out of date"]
    C --> D["The Playbook step<br/>that needs it waits"]
    D --> E["Its owner, a person,<br/>checks the word again"]
    E --> F["The step goes on"]
    F --> G["People and AI read<br/>the same answer"]
```

| Your question | Where the answer is |
| --- | --- |
| Who changed this, and why? | The signed history |
| What does this word mean here? | One page for each word, checked by its owner |
| How do we do this work? | Your Playbook |
| What did we decide? | The list of decisions |

## Who it is for

Anyone who lets AI do real work and has to answer for the result. The program is the same for all. A bigger company uses more of it.

| You are | How you use it | Who says yes | Start here |
| --- | --- | --- | --- |
| **One person** | Your own files or project. An AI may change one folder, for an hour at most | You | [Getting started](docs/GETTING-STARTED.md) |
| **A solo entrepreneur** | A Playbook each for product, marketing, sales and support. AI agents do the daily steps | You | [Let an AI work](docs/USE-WITH-AI.md) |
| **A small company** | One store for the team and its AI agents. A change to `main` waits for the vote of a teammate | A teammate, by vote | [For companies](docs/COMPANIES.md) |
| **Several teams** | Each team has its own folder, its own Playbook and its own lead | The people your Playbooks name | [How it grows with you](docs/COMPANIES.md#how-it-grows-with-you) |
| **A large company** | Several stores, closed folders, separate roles, and two reviewers for what an AI may use | Other people, by votes and roles | [How it grows with you](docs/COMPANIES.md#how-it-grows-with-you) |

**The Playbook is yours.** Only its owner decides the steps, the words, who does what, and who says yes.

## Set it up with your AI tool

You do not need to learn the commands first. Give your AI coding tool this repository and a short text. It reads [AGENTS.md](AGENTS.md), prepares the files, and tells you what to type.

Fill in the square brackets:

```text
Read this repository. Start with AGENTS.md and follow it.
Build the program with "cargo build --release".

Set up Scion-Orchard for: [me alone / my own business / our company]
- Teams: [product, marketing, sales, leadership]
- Business words to agree on: [active customer, refund due, top product]
- Files to read in: [the folder of our project or our documents]
- Our own page for the teams: [none / a small web page, and the language we use]

Prepare the files: the rules, the pages of the words, and a first Playbook
with people and AI agents. Then give me the commands to type, one step at a time.
Do not make, use or ask for my key or my passphrase. I sign, I check the words,
and I say yes.
```

AGENTS.md and SKILL.md ask the AI to behave. Scion-Orchard enforces it in a signed store.

**You type what needs a signature.** That is the point of it: an AI cannot check a word or say yes for you. We tested the steps with typed commands. We have not tried this text with a live AI tool yet.

## An AI tried to pass its person

<p align="center">
  <picture>
    <source media="(max-width: 600px)" srcset="docs/readme-refused-phone.webp">
    <img src="docs/readme-refused.webp" alt="orchard rules set trusted=helper. Refused (NEVER_AUTOMATIC): the rule book changes only with the owner's signature. And orchard undo --line main. Refused (NOT_ALLOWED): a line is moved back or forward by a person, signing with their own key" width="100%">
  </picture>
</p>

*Real answers of this edition, shortened. "helper" is the name of the AI. We typed the commands with its key.*

## See what breaks. Before it breaks.

One question, before anyone touches the code:

<p align="center">
  <img src="docs/see-what-it-reaches.png" alt="orchard affected withTax lists the four functions that depend on withTax, up to three links away" width="880">
</p>

*Real output from the sample shop in the [demos](https://github.com/AgenticCoreLabs/scion-orchard-demos). Treat it as a strong hint: the map can miss a link.*

It reads JavaScript, TypeScript, Python, Go, Java, C#, Rust, Ruby and SQL. [Inside](docs/INSIDE.md#speed) says how fast it is.

## How every team stays on the same facts

Each team asks the store. Nobody needs a summary of a summary.

| Team | What it asks | Commands |
| --- | --- | --- |
| **Product** | What does this change reach, and which notes are out of date? | `affected`, `impact`, `note stale` |
| **Marketing** | What do we say about this, and where is it written? | `note search`, `tag find`, `term show` |
| **Sales** | What does this word mean, and is it still checked? | `term show`, `term list` |
| **Leadership** | What was decided, who changed what, and what waits for me? | `decision list`, `history`, `approval list` |

This is one step of a Playbook, done by an AI agent:

```mermaid
sequenceDiagram
    participant P as Owner (a person)
    participant S as Scion-Orchard store
    participant A as AI agent (its own key)
    participant T as The teams
    P->>S: Checks the word "active customer"
    P->>S: Opens a step of the Playbook
    A->>S: Reads its brief
    A->>S: Hands in the step
    S-->>P: The step waits for a yes
    P->>S: Says yes. The key of an AI cannot
    Note over S: Later, the table behind the word changes
    S-->>P: The word is out of date. A step that needs it waits
    P->>S: Checks the word again
    T->>S: Read the same answer
```

The wait for words is off until you turn it on. [Playbooks](docs/PLAYBOOKS.md) shows how.

## The software is the Playbook.

Sales has a Playbook. So does marketing. As a document it can get old, and nobody notices. Here it runs with the work, phase by phase and team by team:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/playbook-teams-dark.svg">
    <img src="docs/playbook-teams-light.svg" alt="The go-to-market Playbook: five phases from left to right, three teams from top to bottom, and the business words that three of the phases wait for" width="880">
  </picture>
</p>

*Drawn by a script from the files of an example Playbook.*

The phases keep their order. Every phase says who leads it and when it is done. People and AI agents do the steps, and a person says yes.

## What is inside

The commands do five jobs. [Commands](docs/COMMANDS.md) explains each one.

| Job | What it does | Some of its commands |
| --- | --- | --- |
| **1. Find and connect** | The map of the code, notes, tags, and the words inside office files | `graph build`, `search`, `affected`, `impact`, `note search`, `tag find` |
| **2. Agree on the words** | Business words and tables that a person has checked | `term list`, `term certify`, `schema list`, `schema certify`, `persona set` |
| **3. Plan and do the work** | Goals, tasks and Playbooks for people and AI agents | `goal set`, `item give`, `playbook publish`, `run open`, `judge`, `decision add` |
| **4. Work with AI** | An own key for each AI, with a time limit, a register of what it may use, and 22 MCP tools | `actor add`, `grant give`, `register add`, `tools serve`, `memory save` |
| **5. Keep, share and protect** | Signed history, votes, your own server, rights, backup, and a door to Git and CI | `history`, `propose`, `vote`, `server start`, `access set`, `verify`, `backup`, `git import` |

- **No screen of its own.** You type the commands, or your AI tool does. The commands also answer in JSON, so your own web page can show the same facts. [How to connect a page](AGENTS.md#8-connect-a-page-of-your-own).
- **Next to Git.** Your commits and branches stay as they are. The store is one more folder.
- **Signed.** Every change carries its reason and the signature of its key. `orchard verify` finds a change that was made behind its back.

## Quick start

You need a current stable [Rust](https://rustup.rs). The build takes a few minutes:

<!-- check: skip it needs the network -->
```sh
git clone https://github.com/AgenticCoreLabs/scion-orchard-rs
cd scion-orchard-rs
cargo build --release
./target/release/orchard --help
```

Next, take [Getting started](docs/GETTING-STARTED.md): five commands to your first answer, and then your own project. It also has the commands for Windows PowerShell.

## Choose your edition

They are two separate projects with the same main features. Do not take a command from the pages of the other one.

| | Rust (this repository) | [JavaScript](https://github.com/AgenticCoreLabs/scion-orchard-js) |
| --- | --- | --- |
| Needs | Rust, to build it once | Node.js 24 or newer. Nothing to build |
| You get | One program file of about 13 MB | A folder with the program |
| Commands | Fewer. The [guide](docs/GUIDE.md#two-editions) names what is missing | 387, more than here |
| Good for | Speed, and a server without Node.js | Trying it now, and a web page in TypeScript, React or Node |

## Where it stands

This is version 0.1, the first release.

- It was built and tried on Windows. Its tests also passed on Linux, on a computer of GitHub. Nobody has tried it on macOS.
- Only one small AI model has been connected so far, in a short trial. It answered questions and did an easy task on its own line. It failed at a harder one. No known AI coding tool has been tried yet.
- No outside person has reviewed the code, and no company has used it for real yet.
- On a new store everybody who can open it may read all of it, until you set rights with `orchard access set`.
- A step waits for a checked word only after `orchard rules set playbooks.needs_checked=true`.
- The code map can miss a link, and secrets are masked partly by guessing.
- It guards its store. It does not guard your computer. So lock your key with a passphrase.

[Limits](docs/LIMITS.md) has the full list.

## Read more

| You want to | Page |
| --- | --- |
| Go from nothing to your own project | [Getting started](docs/GETTING-STARTED.md) |
| Let your AI tool set it up with you | [The setup skill](.agents/skills/scion-orchard-setup/SKILL.md), [AGENTS.md](AGENTS.md) |
| Let an AI work and keep the last word | [Let an AI work](docs/USE-WITH-AI.md) |
| Run a Playbook, phase by phase and team by team | [Playbooks](docs/PLAYBOOKS.md) |
| Let agents do the steps of a Playbook | [A Playbook for agents](docs/PLAYBOOK-FOR-AI.md) |
| Check what an AI may use, as a team | [Skills, connectors and plugins](docs/SKILLS.md) |
| Set up a company, step by step | [For companies](docs/COMPANIES.md) |
| Look up a word, a feature or a command | [Guide](docs/GUIDE.md), [Commands](docs/COMMANDS.md) |
| See how fast it is, what is inside, and how to run a server | [Inside](docs/INSIDE.md) |
| Know what is not proven | [Limits](docs/LIMITS.md) |
| See what is in this version, or report a security problem | [Changelog](CHANGELOG.md), [Security](SECURITY.md) |

<p align="center">
  <a href="https://github.com/AgenticCoreLabs/scion-orchard-demos">
    <picture>
      <source media="(max-width: 600px)" srcset="docs/readme-try-phone.webp">
      <img src="docs/readme-try.webp" alt="Try it. Open the demos" width="100%">
    </picture>
  </a>
</p>

Demos and example Playbooks are in [scion-orchard-demos](https://github.com/AgenticCoreLabs/scion-orchard-demos). The short story is on the [website](https://agenticcorelabs.github.io/scion-orchard/).

## Help

Scion-Orchard is made by [AgenticCoreLabs](https://github.com/AgenticCoreLabs). Ask a question or report a problem in the [issues](https://github.com/AgenticCoreLabs/scion-orchard-rs/issues). For a security problem, see [Security](SECURITY.md).

## Licence

[Apache License 2.0](LICENSE). Free to use, change and share, for people and for companies of every size.

Scion-Orchard is an independent project. It is not connected to the projects named Scion by Google or by Anthropic.

Copyright 2026 The Scion-Orchard Authors
