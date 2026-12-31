# Guide

The words Scion-Orchard uses, how it works, and everything it does. New here? Take [Getting started](GETTING-STARTED.md) first. [Commands](COMMANDS.md) explains every command, and the short list is [at the end](#every-command).

## The words

| Word | What it means here |
|---|---|
| Store | The folder where Scion-Orchard keeps everything: every version of every file, the records and the logs |
| Line | A line of work with a name, such as `main` or `work`. Git calls it a branch |
| Guarded line | A line that takes a change only after other people approved it |
| Change | One step of a line: files, a reason, and the signature of the key that made it |
| Key | Your signature. Each person has their own; an AI has its own too |
| Piece | One thing of the knowledge graph: a function, a class, a heading, a file |
| Contract | What a piece shows to the outside: its name, inputs and outputs |
| Door | The one place where every change is checked before it is stored |
| AI actor | An agent: an AI with its own key, which belongs to a named person |
| Helper | A sub-agent: it helps an agent inside one step, and the agent answers for it |
| Builder | A person who works in a store |
| Business word | A word such as "active customer", with its meaning on one page, an owner, and the tables and code that hold it |
| Playbook | The plan of a team's work, in phases and pieces of work. A phase can [wait for a checked word](PLAYBOOKS.md) |
| Skill, Connector, Plugin | Things a company gives its AI: instructions, a set of tools, a bundle of both. Scion-Orchard brings none; it keeps a [register](SKILLS.md) of which AI may use which |

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="one-door-dark.svg">
    <img src="one-door-light.svg" alt="A person or an AI brings a change to one door. It is stored, or it waits for votes and a signature. The map of the code is built from the store and gives the answers" width="880">
  </picture>
</p>

- **One door.** Every change, from a person or an AI, passes the same checks before it is stored.
- **Signed history.** Each change keeps its reason and the signature of the key that made it. So do votes, rights, rules, and each undo and redo. The logs are chained. `verify` checks every signature, and it finds a changed row.
- **A map that stays close.** The map of the code is built from your files and stays on your computer. It can be built again at any time.
- **No built-in AI.** Scion-Orchard has no model and no screen. You bring your own tools.

## What it does

| Area | In short |
|---|---|
| Files and history | Every change is a signed record with its reason, and every content is stored once. Undo, redo, side lines, shelf, bisect, and stored conflicts. Work of one line is brought to another by offering it there (`propose`); there is no command named `merge` |
| Next to Git | `git import` brings in the files of a Git folder as they are now, as one change. `git compare` and `git bundle` go the other way. The JavaScript edition can also bring in the whole history and answer a `git clone` |
| Rights | Who may read and write which store and folder. Shares with an end date. Files marked as restricted. A search or an answer of the code map does not show what the asker may not read |
| Safety | A secret-looking value is masked before it is stored. A leaked file can be hidden and purged without breaking the history. The logs are chained, so a changed row is found |
| Server | One store can be served to clones over the network. Only a person who may read the whole store can make a clone, and closed files stay on the server. See [For companies](COMPANIES.md#separate-computers) |
| Notes | Links between notes, tags on any file, notes marked as stale when their code changes. The words inside Word, PowerPoint and Excel files, and the text fields of pictures, films, sound and subtitles. Nothing is seen or heard |
| Map of the code | Functions, classes and links for JavaScript, TypeScript, Python, Go, Java, C#, Rust, Ruby, SQL, Markdown, HTML and CSS, and the top keys of JSON and YAML files |
| People and AI | An AI has its own key and belongs to a named person. It works for a limited time, on its own line. A register says which Skills, Connectors and Plugins each AI may use |
| Work | Items given from person to person, boards, goals, and [Playbooks](PLAYBOOKS.md) with a record of every run |
| Search | `search` finds a piece by its name and a file by its words. With `--loose` any of the words may match |

## Using it with an AI tool

[Let an AI work](USE-WITH-AI.md) sets it up step by step. This part is the background.

An AI tool that can run commands on your computer types the commands and reads the answers. They are plain text, or JSON with `--json`.

Know what that means: the answers go wherever that AI runs. Scion-Orchard cannot see what a tool does with what a command printed. For your own projects that is your choice.

`orchard tools serve` gives an AI tool a set of 22 tools over MCP. `orchard tools list` prints them all. Every tool reads only what the person behind the AI may read. A tool runs only when your own Connector in the register lists it.

## Two editions

There are two separate projects with the same main features and the same store format. Each can check a store that the other made.

| | JavaScript | Rust |
| --- | --- | --- |
| Best for | Trying it now, with nothing to build | Speed, and one program file of about 13 MB |
| Needs | Node.js 24 or newer | Rust, to build it |
| Map of the code | Finds more links | Finds fewer links, answers faster |
| Git | Brings in the whole history, answers a `git clone` | Brings in the files as they are now |
| An AI uses a tool that writes | A person is asked first | Not asked first. `main` still waits for you |
| A right on one folder, over the server | Works with a link: `link pull` and `link push` | Not over the server. Works on the computer where the store is |
| Help in the terminal | A page for each command | One list of all commands. [Commands](COMMANDS.md) explains each one |
| Where | [scion-orchard-js](https://github.com/AgenticCoreLabs/scion-orchard-js) | This repository |

The JavaScript edition has more commands. More than a quarter of its commands are not here, or have another name. The main ones that this edition does not have:

- `git serve` and `cache serve`, and the import of a whole Git history
- `store add` and `store list`: the list of all stores of a company. Here `brain context` answers from one store, and `store links` compares two
- `server link`, `link pull` and `link push`: work on one folder from another computer
- `line list`, `named add` and `pick`: lists of lines, named versions, and taking one single change
- `cleanup`, `tidy`, `sweep` and `health`: upkeep
- `person forget`: removing the facts of a person who left
- `card add`, `releasecard draft` and `lens show`: cards for features and releases, and views per role
- `asset add`: the store for design files. Only their edit locks are here

## Every command

[Commands](COMMANDS.md) explains every command: what it does, who may use it, and its options. This short list is what `orchard --help` prints:

<!-- check: help -->
```text
Core & Working Folder:
  init --name NAME --class code|internal|notes
  key make|show|list|add|change|revoke|spare|handover|take | handover stop|list
  rules show | rules set KEY=VALUE ...
  read [--line L] --reason TEXT [--replace] [--no-gitignore]
  checkout [VERSION] [--folder F] [--force]
  status | history | diff | undo | redo
  blame <path> | shelf save|list|apply|drop | bisect start|good|bad|status|reset
  folder add [--line L] | propose --from LINE [--to L] --reason TEXT [--break-glass TEXT]
  proposal list|show|change|withdraw|tick | vote <proposal> yes|no | review <change> ok|not-ok [--note TEXT]
  conflict show|write <proposal> | revert <change> [--line L]
  readers list | readers review [<id>] [--until DATE] [--remove] [--reason TEXT] [--all]   (the regular reviews)
  asset lock <path> [--minutes N] --reason TEXT | asset unlock <path> --reason TEXT | asset locks   (edit locks of design files)
  publish release PATH --item WORD --why TEXT | publish approve|withdraw|list | audit anchor|check | verify | backup | restore | repair plan|lines
  admin summary | secret list | outbound log | alerts

Knowledge Graph, Notes & Search:
  graph build|rebuild|status|measure
  search <query> | explain <piece> | trace <piece> | affected <piece> | impact <change> | context <piece>
  schema list|show|certify|uncertify [<table>]   (the database tables and what they mean)
  term list|show|certify|uncertify [<term>]   (the business words: a page each under terms/, checked by its owner)
  note links|stale|search | tag add|list|find | file words <path>

Governance, Access & AI Actors:
  access show|set|check|history|log | restricted add|remove|list | builder add|list|show|off|on
  team add|list|member | tree show|propose|gaps|top | hr fact|view | persona list|show|set   (who belongs where)
  hidden list | hidden read <content-id> --out NEW-FILE   (an admin with a vault key: key make NAME --with-vault)
  invite create [--team T --function F --manager P --ttl 24h] | list | approve <id> --name NAME [--also KEY] | end <id>
  join <token> [--as KEY-NAME] [--server URL]   (a new person makes their own key and asks to be let in)
  company setup FILE [--yes] | company show   (fit this store to your company from one file)
  offboard <person> --reason TEXT [--login SUBJECT --denylist FILE] [--redact-card]   (a leaver loses everything)
  approval list | show <id> | decide <id> yes|no --reason TEXT
  share give PERSON PATH [--until DATE] [--pass] [--reason TEXT] | share list|inbox|pass|ask|confirm|end
  hide <id> | purge <id> [--ask] | hold set|narrow|end|list
  actor define|add|show|off|list | grant give|end|check|list | tool log
  register add|review|waiting|list|show|check|allow|take|picks|deny|undeny|denied|remove | register reviewers|reviewer-give|reviewer-take
  sign <proposal> | sign list|show|refuse|tries

Work, Goals & Fractal Items:
  goal set|close|replace|list | item add|give|ask|agree|plan|start|hand|accept|return|decline|end|show|chain|list
  board [--person P] | cycles

Playbooks, Runs & Workspace:
  playbook check|publish|list|show|derive|score|retire|owner-set | playbook reviewers|reviewer-add|reviewer-remove
  teamplace list|fill|clear|empty | run open|list|show|brief|notes|stop|resume|close
  piece open|list|show|note|give|check|return | judge <piece> [--yes|--no] --reason TEXT | artifact save|list|show
  decision add|list | lesson add|list
  session event|list|show | workspace save|list|show|edit|delete|restore|pin|use|expire|handover | memory save|edit|delete

MCP, Network Sync, Git, CI, Brain & MyFiles:
  tools list|serve | server start [--jwks FILE] [--denylist FILE]|status|limits | remote add|list|remove
  clone <folder-or-address> <into> | fetch | push | sync [status] | cache add|list|remove | seed make|list|use|remove
  git import|compare|commit|map|bundle | ci changes|export|fetch|record|results
  brain explain|context | store links | myfiles [open|add] | model add|list|remove | ask <question> [--dry-run]

Global Options:
  --store DIR   --folder DIR   --keys DIR   --key NAME   --json   --debug   --help   --version
```
