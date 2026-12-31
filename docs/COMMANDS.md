# Commands

Every command of this edition: what it does, who may use it, and its options. New here? Take [Getting started](GETTING-STARTED.md) first. The words, such as line, key and guarded, are in the [Guide](GUIDE.md).

A command that is not on this page does not exist in this edition.

- [How to write a command](#how-to-write-a-command)
- [Options of every command](#options-of-every-command)
- [Exit values](#exit-values) and [error codes](#error-codes)
- [Roles and rights](#roles-and-rights)
- [Start, keys and rules](#start-keys-and-rules)
- [Files and history](#files-and-history), with [what checkout writes](#what-checkout-writes-and-what-it-does-not)
- [Offers, votes and reviews](#offers-votes-and-reviews)
- [Safety and upkeep](#safety-and-upkeep)
- [Map of the code, words and notes](#map-of-the-code-words-and-notes)
- [Rights and people](#rights-and-people)
- [AI actors](#ai-actors)
- [Goals and tasks](#goals-and-tasks)
- [Playbooks and runs](#playbooks-and-runs)
- [Servers, Git and CI](#servers-git-and-ci)
- [Questions and models](#questions-and-models)

## How to write a command

- A word in capitals stands for your own text: `orchard blame PATH` becomes `orchard blame src/prices.js`.
- What stands in square brackets can be left out.
- Options may stand before or after the other words.
- A text with spaces needs quotes: `--reason "the first version"`.
- An id is long. Copy it from the command that printed it.

A refusal says what was refused and why, and then the next step.

Seven commands for every day:

<!-- check: skip a list to look at; Getting started runs these commands -->
```sh
orchard status                              # what did I change since the last read?
orchard read --reason "a clear reason"      # sign it and bring it in
orchard history                             # who changed what, and why
orchard affected withTax                    # what depends on this function?
orchard propose --from helper --reason "…"  # bring the work of a side line to main
orchard proposal list                       # what waits for a yes?
orchard verify                              # is the store still as it was signed?
```

## Options of every command

| Option | Environment variable | What it is |
| --- | --- | --- |
| `--store DIR` | `ORCHARD_STORE` | The folder of the store |
| `--folder DIR` | `ORCHARD_FOLDER` | Your working folder. Without it: the folder you are in |
| `--keys DIR` | `ORCHARD_KEYS` | The folder of your key files. Without it: `.orchard/keys` in your home folder |
| `--key NAME` | `ORCHARD_KEY` | Which key signs: its name, or the path of a `.pem` file |
| | `ORCHARD_KEY_PASSPHRASE` | The passphrase of your key file. There is no option for it, because others could read it on the command line |
| `--json` | | Prints the answer as JSON, for a program |
| `--debug` | `ORCHARD_DEBUG=1` | Says more about a fault |
| `--help` | | Prints the short list of all commands. A few commands have a help text of their own |
| `--version` | | Prints the version |

Many commands take `--reason TEXT`. The reason stays in the signed record. Where a command needs a second signer, `--also KEY` names the other key on this computer.

## Exit values

| Exit | What it means |
| --- | --- |
| 0 | Done |
| 1 | Refused. The input, or who asks, is not right |
| 2 | Not now, or nothing found. Something changed meanwhile, a conflict waits, a server is busy, or a search has no answer |
| 3 | Damaged. Stored data failed a check |
| 4 | A fault inside Scion-Orchard |

## Error codes

| Code | Exit | What it means | What to do next |
| --- | --- | --- | --- |
| `FAULT` | 4 | A fault inside Scion-Orchard, not a mistake of yours | Run `orchard verify`, and report the fault with its message |
| `BAD_ENCODING` | 3 | Stored bytes are not in the fixed form | Run `orchard repair plan` |
| `BAD_ID` | 1 | This is not a valid id for what you asked | Copy the id again from the command that printed it |
| `CAS` | 2 | Something changed since you read it | Read the newest state and try again |
| `BUSY` | 2 | Another program is writing to the store | Wait a moment and try again |
| `READ_ONLY` | 1 | The store is open for reading only | Open it for writing, or ask its owner |
| `DAMAGED` | 3 | Stored data failed its check | Run `orchard repair plan` |
| `NO_STORE` | 1 | This folder holds no store. Nothing was made | Give the right folder, or run `orchard init` |
| `EXISTS` | 1 | It is there already, and is never overwritten | Choose another name or folder |
| `USAGE` | 1 | The command did not get what it needs | Read the message and correct the command |
| `UNKNOWN` | 1 | This change, line, key or entry does not exist | List what is there and use one of those names |
| `BAD_PATH` | 1 | A path breaks the path rules, or does not fit the files that are there | Correct the path that the message names |
| `NOT_LOCAL` | 1 | The bytes of a file are not in this store | Fetch them from the store that holds them |
| `NO_CHANGE` | 1 | The change touches no file | Change, add or delete a file first |
| `NO_REASON` | 1 | There is no reason | Say in a sentence why |
| `NEEDS_REASON` | 1 | The reason is too short | Write a longer one |
| `TOO_BIG` | 1 | Something is larger than a limit of the store | Make it smaller, or ask the owner to raise the limit |
| `SECRET` | 1 | An open secret was found. Nothing was stored | Take the secret out, or store the file with `orchard read`, which masks it |
| `NOT_ALLOWED` | 1 | This key may not do this | Ask the person that the message names, or the owner |
| `NEVER_AUTOMATIC` | 1 | This needs the owner, or two admins | Ask them to sign it |
| `STALE` | 2 | What you acted on has changed since you looked | Look again, and repeat it on what is there now |
| `BAD_SIGNATURE` | 1 | A signature is false, or a key file does not open | Use the right key and the right passphrase |
| `KEY_UNSAFE` | 1 | A key file is kept in an unsafe place | Move it to your own key folder, outside every project |
| `DIRTY` | 1 | Your folder holds changes, or something that is in the way. Nothing was written | Read your changes in first, or move them away. See [checkout](#what-checkout-writes-and-what-it-does-not) |
| `HIDDEN_CONTENT` | 1 | This content was hidden or purged here | Take the hidden text out, or ask an admin |
| `STAYS_INSIDE` | 1 | This may not leave the company. Nothing was sent | Ask the owner. The message names the rule |
| `OFFLINE` | 2 | The server, or the AI model, did not answer | See that it runs, and that its address is right: `orchard remote list` for a server, `orchard model list` for a model |
| `OVERLOAD` | 2 | The server is at one of its limits and took nothing | Wait and try again, or send less |
| `ON_HOLD` | 1 | A legal hold stands on this | See `orchard hold list`, and ask an admin |
| `PLAYBOOK_RULE` | 1 | The folder of a Playbook breaks a rule | `orchard playbook check FOLDER` lists every problem |
| `WAITS` | 1 | This waits for a yes, a checked word or a time | The message says for what. `orchard proposal list` shows the changes that wait |
| `BAD_FORMAT` | 3 | The store is newer than this program | Use a newer Scion-Orchard |

## Roles and rights

A key can have roles and rights. The owner gives them with `key add` and `key change`.

| Role | What it is for |
| --- | --- |
| `owner` | Whoever made the store. May do nearly everything alone |
| `admin` | People, hiding, legal holds. For the weightiest things two admins are needed |
| `auditor` | Reads the overviews and logs, such as `admin summary` and `alerts`. Changes nothing |
| `reviewer` | Checks new entries of the register |
| `maintainer` | May add a working folder of a guarded line |

| Right | What it is for |
| --- | --- |
| `code` | The second yes on code. It counts from the moment two people have it |
| `hr` | Facts about people, and leavers |
| `door-ci` | For the key of a CI machine: it reports results |
| `publish` | The second yes on a release |
| `publish-third` | The third yes, for the kinds that the rule `publish.third_for` names |

To release something, a person needs a right for its class, such as `release-notes`. The refusal names the exact right.

**Write a role or a right exactly as it stands here.** The program takes any word, and a word with a typing mistake gives nothing.

Below, "admins" means the owner or an admin. Commands that change something need a key of this store. Who may read what is under [Rights and people](#rights-and-people).

## Start, keys and rules

| Command | What it does |
| --- | --- |
| `init --name NAME --class CLASS` | Makes a new, empty store. Your key becomes its owner. The class is `code`, `internal` or `notes`. Only a `code` store can send files out with `git bundle` and `ci export` |
| `key make NAME` | Makes a key file. It never overwrites one. Set `ORCHARD_KEY_PASSPHRASE` first, so that the file is locked. `--with-vault` makes a second key, which an admin needs to hide files |
| `key show [NAME]` | Shows the id, the public part and the place of a key |
| `key list` | Lists the keys of the store, with person and roles |
| `key add KEY` | Lets a key into the store. `KEY` is the public part, or the name of a key file here. Options: `--name`, `--person`, `--kind person`, `machine` or `actor`, `--role`, `--right`, `--vault`. By the owner or two admins (`--also`) |
| `key change KEY-ID` | Changes what a key may do: `--give-role`, `--take-role`, `--give-right`, `--take-right`. `--role` and `--right` set the whole list. By the owner |
| `key revoke KEY-ID --reason TEXT` | Ends a key for good. What it signed before stays valid. By the owner or two admins. The owner's own key cannot be revoked |
| `key spare KEY` | Registers a spare key for the owner. Keep it away from your daily computer |
| `key handover KEY-ID` | Offers the ownership of the store to another key. Only one offer can be open |
| `key take [HANDOVER-ID]` | The other person accepts. **They are the owner at once** |
| `handover stop [ID]` | Takes an open offer back. By admins |
| `handover list` | Lists all offers, open and past |
| `rules show` | Shows every rule of the store and its value |
| `rules set KEY=VALUE` | Changes one or more rules. By the owner |

Rules to know first:

| Rule | At the start | What it does |
| --- | --- | --- |
| `trusted` | empty | Whose changes land at once. `trusted=owner` if you work alone |
| `lines.guarded` | `main` | Lines that need votes |
| `votes.required` | 2 | How many yes votes a change needs |
| `votes.deadline_ms` | 86400000 | How long a vote stays open, in thousandths of a second. This is 24 hours |
| `reason.min_chars` | 8 | The shortest reason |
| `secrets.mode` | `mask` | Masks a secret. With `hold`, a read that finds a secret is refused as a whole |
| `undo.per_hour` | 5 | More undos than this in one hour need the owner |
| `playbooks.needs_checked` | `false` | With `true`, a phase waits for its checked words |

## Files and history

| Command | What it does |
| --- | --- |
| `read --reason TEXT` | Reads your folder in as one signed change. On a guarded line it waits for votes, unless you are trusted. Newer work of others is kept and put together with yours. `--line L` reads into another line and starts it if it is new. `--no-gitignore` reads what `.gitignore` leaves out |
| `read --replace --reason TEXT` | **Careful:** the line gets the files of your folder, whatever others changed since your last checkout |
| `checkout [VERSION]` | Writes the files of a line or a change into your folder. It never writes over changes that you have not read in, unless you add `--force`. More [below](#what-checkout-writes-and-what-it-does-not) |
| `status` | What you added (`A`), changed (`M`) and deleted (`D`) since the last read or checkout |
| `history` | The changes of a line, newest first. Of a change of files that you may not read, you see only its id and time. `--line L`, `--at VERSION`, `--limit 50` |
| `diff` | What is different between two versions: `--from VERSION`, `--to VERSION`. `--to` is `main` if you leave it out |
| `blame PATH` | For each line of a file: which change wrote it, and whose key signed it |
| `undo` | Puts a line back by one change. The history stays. By the key of a person. On a guarded line it needs the owner, unless a rule allows it. `--line L` |
| `redo` | Takes an undo back. By the owner, and never on a guarded line |
| `revert CHANGE` | Makes a new change that takes an older one back. The changes after it stay |
| `folder add [DIR]` | Sets up a further working folder, for example one for an AI. `--line L`, `--force`. For a guarded line: by admins and maintainers |
| `shelf save NAME` | Keeps a copy of your whole folder under a name. Your folder stays as it is |
| `shelf list` | Lists the copies |
| `shelf apply NAME` | **Careful:** writes the copy over your files without asking. Files that are not in the copy stay |
| `shelf drop NAME` | Deletes a copy |
| `bisect start GOOD BAD` | Helps to find the change that broke something. It names the change to try next. Get it with `checkout`, and test it yourself |
| `bisect good` | The change you tried works |
| `bisect bad` | The change you tried is broken |
| `bisect status` | Where the search stands |
| `bisect reset` | Ends the search |

`shelf` and `bisect` keep their own files in the folder where you run them: `.orchard-shelves` and `.orchard-bisect.json`. They do not count as files of your project, so `status`, `read` and `checkout` leave them alone. Git does not know them. If you use Git in the same folder, name both in `.gitignore`.

### What checkout writes, and what it does not

`checkout` writes only inside your folder. Four things can stand in its way.

**1. You have changes that are not read in.** Nothing is written:

```text
Refused (DIRTY): the folder holds uncommitted changes in "a.txt"; nothing was written
```

Read them in first. With `--force` your changes are overwritten.

**2. A file has a name that is not safe on your computer.** That file is left out, and the others are written:

```text
Not written: "café.txt" is not in the usual Unicode form (NFC); macOS and Linux would treat it as another name.
```

- On every system this holds for a path inside `.git` or `.orchard`, and for names that Windows or macOS would read as those.
- On Windows it also holds for names that Windows cannot keep: control characters, the characters `\ : * ? " < > |`, device names such as `aux`, names that end in a dot or a space, and names in another Unicode form.

The command still ends with exit value 0, so read the message. It names at most ten files, and then says how many more there are. `--force` does not change this. The file stays in the store: give it another name there.

**3. A link stands where the project has a folder.** Nothing is written, also with `--force`:

```text
Refused (DIRTY): a link, "src", is where the project has a folder. Nothing is written through a link, and nothing was written. Take the link away, then try again
```

**4. A link stands where the project has a file.** Nothing is written. With `--force` the file takes the place of the link. What the link led to stays as it was.

`checkout` also deletes nothing through a link. And where the store holds a mask in place of a secret, it never writes that mask over your own file.

## Offers, votes and reviews

| Command | What it does |
| --- | --- |
| `propose --from LINE --reason TEXT` | Offers the work of one line to another. `--to L` names the other line, `main` if you leave it out. `--break-glass TEXT` lands an emergency change at once, and a review follows |
| `proposal list` | The offers that wait, are in conflict, or are closed |
| `proposal show ID` | One offer: its files with their changed lines, its votes and time left |
| `proposal change ID --from LINE` | Puts newer work into your offer. The votes start again |
| `proposal withdraw ID` | Takes an offer back. By whoever made it, or an admin |
| `proposal tick` | Closes offers whose time ran out |
| `vote ID yes` | Your yes to an offer. One vote for each person. Not for your own change, nor for one of your own AI. `--note TEXT` |
| `vote ID no` | Your no |
| `review CHANGE ok` | A look afterwards at a change that landed without a second person. By another person. `--note TEXT` |
| `review CHANGE not-ok` | The same, when something is wrong |
| `conflict show ID` | Which files two people changed in different ways |
| `conflict write ID` | Writes three files next to each conflict: `FILE.line`, `FILE.proposal` and `FILE.base`. Put the file right, then offer it again. `--remove` takes the three away |
| `asset lock PATH --reason TEXT` | Reserves a design file while you work on it. Others cannot change it. `--minutes N`, at most 480. Only in an `internal` store, and only where you may write |
| `asset unlock PATH --reason TEXT` | Gives it free. By the holder, somebody above the holder, or an admin |
| `asset locks` | Lists what is reserved, and by whom |
| `publish release PATH --item WORD --why TEXT` | Asks to publish one file of a `notes` or `internal` store. It is off until the rule `publish.on` is set. **It only keeps the record. It sends nothing** |
| `publish approve ID` | The second yes, by another person with the right `publish`. `--not-before DATE` |
| `publish withdraw ID` | Takes a release back, for good |
| `publish list` | Lists the releases |

## Safety and upkeep

| Command | What it does |
| --- | --- |
| `verify` | Reads the whole store again: every signature, file and log. `--quick` does less. `--export-anchors FILE` writes down where the logs stand, and `--anchors FILE` compares with that |
| `audit anchor [FILE]` | Writes down where every log stands now. Keep that file outside the store. Later it shows whether somebody cut a log |
| `audit check [FILE]` | Compares the store with that file |
| `backup DEST` | Copies the store into a new folder outside of it |
| `restore SRC DEST` | Makes a store from a backup, in a new folder, and checks it. If the check fails, the new folder is taken away again |
| `repair plan` | Says what is damaged and what would help. It changes nothing |
| `repair lines` | Puts each line back where its signed records say |
| `secret list` | Where secrets were masked. It never shows a secret. By admins and auditors |
| `hide` | Without an id: lists what is hidden |
| `hide ID --reason TEXT` | Hides one content, for example a leaked file. It is locked away for admins with a vault key. By an admin. One admin with a vault key must be there |
| `hidden list` | Lists what is hidden or purged |
| `hidden read ID --out NEW-FILE` | An admin with a vault key takes a hidden file out |
| `purge ID --ask` | An admin asks to destroy a hidden content |
| `purge ID` | A second admin does it. **This cannot be undone** |
| `hold set KIND NAME --reason TEXT` | A legal hold: nothing of it can be removed. The kind is `store`, `folder`, `file`, `line`, `content` or `person`. `store` needs no name. By an admin. **Only another admin can end it.** If you are the only one, it stays |
| `hold narrow ID KIND NAME` | Makes a hold smaller |
| `hold end ID` | Ends a hold. By an admin who did not set it |
| `hold list` | Lists the holds. `--all` also shows the ended ones |
| `admin summary` | One line on the state of the store: keys, holds, hidden files, waiting offers. By admins and auditors |
| `outbound log` | What left the store through Git, CI and models, and what was kept back. By admins and auditors |
| `alerts` | What needs a look. The owner and the auditor also see the acts that the program tells them about, such as an emergency repair or a changed rule. By admins and auditors |

## Map of the code, words and notes

These commands show only what you may read. The map is a strong hint. It can miss a link.

| Command | What it does |
| --- | --- |
| `search WORDS` | Finds functions, files, notes and tables. `--tag T`, `--under DIR`, `--not-under DIR`, `--limit 30`. `--loose` also takes files that hold only some of the words |
| `explain PIECE` | One piece of code: where it is, what it uses, and what uses it |
| `trace PIECE` | Follows the links from a piece. `--inward` follows them the other way. `--link KIND`, `--depth 4`, `--limit 100` |
| `affected PIECE` | What depends on this piece, step by step. `--depth 3` (up to 8), `--limit 60` (up to 500), `--under DIR`, `--not-under DIR` |
| `impact CHANGE` | What a change reached, and which checked meaning it made out of date |
| `context PIECE` | What to read first, cut to a size. Good for an AI. `--budget 2000` counts in tokens, from 50 to 200000 |
| `graph status` | Is the map up to date? `--detail` |
| `graph build` | Brings the map up to date |
| `graph rebuild` | Builds the map again from nothing |
| `graph measure FOLDER` | Compares the map with a folder of known right answers |
| `schema list` | The database tables in your SQL files, and whether a person checked their meaning |
| `schema show TABLE` | One table: columns, meaning, and who checked it |
| `schema certify TABLE --reason TEXT` | You say: this meaning is right. By a person who may write that file |
| `schema uncertify TABLE --reason TEXT` | Takes that back |
| `term list` | Your business words, from the pages under `terms/` |
| `term show TERM` | One word: meaning, owner, tables and code |
| `term certify TERM --reason TEXT` | You say: this meaning is right. Only by the owner of the word |
| `term uncertify TERM --reason TEXT` | Takes that back |
| `note links NOTE` | What a note links to, and what links to it |
| `note stale` | Notes that name code which changed since |
| `note search WORDS` | Searches only the notes. 50 answers, `--limit` up to 200 |
| `tag add FILE TAG` | Puts one or more tags on a file. They stand in a small note beside it, `FILE.note.md`. `--about TEXT` |
| `tag list [FILE]` | Lists the tags |
| `tag find TAG` | Lists the files with a tag |
| `file words PATH` | The words that were found in a file, for example in a PDF file |

## Rights and people

**A new store is open for reading.** That ends with the first right you set. From then on everybody needs a right, also the owner. So give yourself one too:

<!-- check: skip an example; For companies runs these commands -->
```sh
orchard access set write --person owner --reason "the owner works everywhere"
```

| Command | What it does |
| --- | --- |
| `access show` | Lists the rights |
| `access set MODE --reason TEXT` | Sets a right. The mode is `read`, `write` or `none`. For whom: `--person P`, `--team T` or `--everyone`. `--path DIR` limits it to a folder. By the owner or two admins (`--also`) |
| `access check PERSON` | What this person may read and write. `--path PATH` |
| `access history` | How the rights changed |
| `access log` | What people and AI actors asked with `access check` and `grant check`, and the answer |
| `restricted add KIND THING --reason TEXT` | Closes a `folder`, `file` or `item`. After that nobody gets it from the store, also not the owner, until it is shared with a person by name |
| `restricted remove ID --reason TEXT` | Opens it again. By whoever closed it, or the owner |
| `restricted list` | Lists the marks. `--all` also shows the ended ones |
| `share give PERSON PATH` | Opens a file or folder for one person, for as long as you may read it yourself. `--until DATE`, `--pass` (they may pass it on), `--reason TEXT` |
| `share list` | The shares you gave |
| `share inbox` | What was shared with you |
| `share pass ID PERSON PATH` | Passes a share on, if you may |
| `share ask PATH --reason TEXT` | Asks for a file you may not read |
| `share confirm ID yes` | Says yes to a share that waits for you. `no` ends it, and needs `--reason TEXT` |
| `share end ID` | Ends a share |
| `readers list` | The regular reviews that are yours: who can read a place, or is powerful |
| `readers review` | What waits for your look. `--all` |
| `readers review ID` | You looked, and it is right. `--until DATE` keeps it until then. `--remove` takes the right away |
| `builder add KEY-ID` | Registers a person as a member of the store, with `--name`, `--team`, `--function` and `--manager`. By admins |
| `builder list` | Lists the people |
| `builder show PERSON` | One person |
| `builder off PERSON` | Switches a person off. By admins and HR |
| `builder on PERSON` | Switches a person on again. By the owner |
| `team add NAME` | Makes a team. By admins |
| `team list` | Lists the teams |
| `team member PERSON TEAM in` | Puts a person into a team. `out` takes them out |
| `tree show` | Who reports to whom |
| `tree propose PERSON` | Suggests a new place: `--manager P`, `--team T`, `--function F`. A manager says yes. Never for yourself |
| `tree gaps` | People without a manager |
| `tree top PERSON` | Names the person at the top. By the owner |
| `hr fact PERSON FACT` | Writes down a fact, such as an end date. It is a note and changes nothing else. By HR and the owner |
| `hr view` | Lists these facts |
| `persona list` | Lists the views for kinds of readers |
| `persona show NAME` | One view |
| `persona set NAME --shows WORD` | Makes a view: what a kind of reader sees. `--layer L`. By the owner |
| `invite create` | Makes an invite. `--team`, `--function`, `--manager`, `--ttl 30m`, `24h` or `7d`. The token is shown only once. It gives no access by itself. By admins |
| `invite list` | Lists the invites |
| `invite approve ID --name NAME` | Lets the person in. By the owner, or two admins |
| `invite end ID` | Ends an invite |
| `join TOKEN` | The new person makes their own key and asks to be let in. `--as KEY-NAME`, `--server URL` |
| `company setup FILE` | Fits the store to your company from one file. Without `--yes` it only shows what would change. By the owner |
| `company show` | Prints the settings as such a file |
| `offboard PERSON --reason TEXT` | Somebody leaves. All their keys end, and so do the grants of their AI actors. `--redact-card` also blanks name and address. `--login SUBJECT --denylist FILE` also closes their login. By admins and HR. Not for the owner |
| `approval list` | Requests that wait for a decision |
| `approval show ID` | One request |
| `approval decide ID yes --reason TEXT` | Decides it, with `yes` or `no`. By a person, and never on their own request |

## AI actors

An AI actor has a key of its own. The person who stands behind it answers for it.

| Command | What it does |
| --- | --- |
| `actor define NAME` | Describes a kind of AI helper, and what it is for. By admins |
| `actor add KEY-ID --as NAME` | Makes a key, of the kind `actor`, your AI helper |
| `actor list` | Lists the AI actors |
| `actor show NAME` | One of them, with the person behind it |
| `actor off KEY-ID` | Switches it off. `actor list` shows the id. By the person behind it, or admins |
| `grant give KEY-ID` | Lets your AI read and write for a time. `--minutes 60`, `--scope DIR`, `--exact FILE`, `--item ID`. Never more than you may do yourself |
| `grant end ID` | Ends it early |
| `grant check PATH` | May this key touch this path now? |
| `grant list` | Lists the grants. `--ended` also shows the past ones |
| `sign ID` | You put your name to a change of your own AI. By the person behind it |
| `sign list` | The changes of your AI that wait for you |
| `sign show ID` | One of them: its files with their changed lines |
| `sign refuse ID --reason TEXT` | Says no. `--retry` lets the AI try again |
| `sign tries ACTOR` | How often it tried one piece of work. `--more` gives it more tries, `--tries N` sets the number, `--pass-on REFUSAL` hands it your reason |
| `register add FOLDER` | Offers a tool to the register. The folder holds one of `SKILL.md`, `CONNECTOR.md` and `PLUGIN.md`. That file says what it is, its name and its version. `--version 1.0.0`, `--fix`, `--wrote PERSON` |
| `register review ENTRY` | A reviewer says yes. `--no` says no. Two different reviewers are needed, and neither may have written or offered it |
| `register waiting` | What waits for a reviewer |
| `register list` | What is in the register |
| `register show ENTRY` | One entry |
| `register check NAME` | May this be used now? It says no when a part of a plugin is blocked, or when `--hash H` is not the fingerprint that was checked. [Skills, connectors and plugins](SKILLS.md#test-it) lists the reasons |
| `register allow ENTRY` | Picks an entry, so that the AI of a person may use it. `--person P`. For yourself and your reports. For anybody: by admins |
| `register take ENTRY` | Takes that pick back, so that the AI of a person may no longer use it. `--person P` |
| `register picks` | Who picked what |
| `register deny NAME --reason TEXT` | Blocks a tool at once. By admins and reviewers |
| `register undeny ID` | Ends a block. By admins |
| `register denied` | Lists the blocks |
| `register remove ENTRY` | Takes an entry out. By admins. Whoever offered it can take it back while it waits |
| `register reviewers` | Lists the reviewers. Fewer than two, and nothing new gets in |
| `register reviewer-give KEY-ID` | Names a reviewer. By the owner |
| `register reviewer-take KEY-ID --reason TEXT` | Ends that. By admins |
| `tools list` | The 22 tools that an AI can get over MCP |
| `tools serve --actor KEY` | Starts them for one AI actor. Your AI tool starts this command. [Let an AI work](USE-WITH-AI.md#over-mcp) shows how |
| `tool log` | Which tool of Scion-Orchard itself ran, for whom, and what the register refused |
| `session event start` | Notes that an AI began to work. Further events: `end`, `helper`, `ask`, `hand`, `own-tool`. `--session ID`, `--grant ID`, `--detail TEXT` |
| `session list` | Lists the sessions. `--open` |
| `session show ID` | One session |

## Goals and tasks

| Command | What it does |
| --- | --- |
| `goal set TEXT` | Writes a goal down. `--title T` |
| `goal close ID --how met` | Closes it. `--how dropped` if you gave it up. By whoever set it |
| `goal replace ID TEXT` | Puts a new goal in its place |
| `goal list` | Lists the goals |
| `item add TEXT` | A task for yourself. `--above ID` hangs it under a goal or another task |
| `item give PERSON TEXT` | Gives a task to somebody who reports to you |
| `item ask PERSON TEXT` | Asks a colleague of your team. The rule `items.cross_team_ask` opens it for other teams |
| `item agree ID yes` | You take it on. `no` says no |
| `item plan ID` | You planned it |
| `item start ID` | You began |
| `item hand ID` | You hand the result in. `--result TEXT` |
| `item decline ID --reason TEXT` | You give the task back |
| `item accept ID` | Whoever gave the task accepts the result |
| `item return ID --reason TEXT` | Whoever gave it sends it back |
| `item end ID --reason TEXT` | Whoever gave it ends it |
| `item show ID` | One task |
| `item chain ID` | From this task up to its goal |
| `item list` | Lists the tasks. `--person P` |
| `board` | Your board: what waits, what you work on, what others wait for. `--person P` |
| `cycles` | Counts open and closed goals and tasks |

## Playbooks and runs

[Playbooks](PLAYBOOKS.md) plays one through from the start.

| Command | What it does |
| --- | --- |
| `playbook check FOLDER` | Checks the files of a Playbook, also who is in `team.md`, and lists every problem |
| `playbook publish NAME` | Makes a new version for all. `--path DIR`, `--change ID`, `--reason TEXT`. Without `--path` it takes the folder NAME in your working folder. The first version by any person, who then owns it. Later ones by its owner or one of its reviewers. When the owner left, their manager stands in, or the owner of the store |
| `playbook derive FROM NAME` | Starts a new Playbook from an old one, with its goal, its rules and its phases. NAME must be new |
| `playbook list` | Lists the Playbooks |
| `playbook show NAME` | One Playbook, phase by phase |
| `playbook score NAME` | How its runs went |
| `playbook retire NAME` | No new runs and no new versions from now on. `--back` takes that back |
| `playbook owner-set NAME PERSON` | Gives it to another owner |
| `playbook reviewers [NAME]` | Who may publish its next version, and check a piece in a phase without steps |
| `playbook reviewer-add NAME PERSON` | Names one. By the owner of the Playbook or of the store |
| `playbook reviewer-remove NAME PERSON` | Takes one away |
| `teamplace list` | The places of a team, and who fills them |
| `teamplace fill PLACE PERSON` | Puts a person into a place. For an AI actor, give the id of its key instead: `teamplace fill PLACE KEY-ID`. Its place takes only an actor of the person it works for. By admins |
| `teamplace clear PLACE` | Empties it |
| `teamplace empty` | The places that nobody fills |
| `run open PLAYBOOK ITEM` | Starts a Playbook for one task. `--version N` |
| `run list` | Lists the runs |
| `run show RUN` | Where a run stands, and who said yes or no to each step |
| `run brief RUN` | What the next person or AI reads before the work. First what the owner of the Playbook asks for: the goal, the open steps and the rules. This part is to be followed. Then the run so far, as data to read |
| `run notes RUN TEXT` | Writes down what you learned. `--worked`, `--changed`, `--obstacle` |
| `run stop RUN` | Pauses it |
| `run resume RUN` | Goes on |
| `run close RUN` | Ends it. `--dropped` if it was given up |
| `piece open RUN PHASE/PIECE` | Starts one piece of work. It waits until the phases before it are done. By the person who started the run, or the person of the step. `--item ID` |
| `piece list` | Lists the pieces |
| `piece show PIECE` | One piece: where it stands, who said yes or no, when, and why |
| `piece note PIECE TEXT` | Adds a note |
| `piece give PIECE TEXT` | Hands the result in |
| `piece check PIECE` | Hands the step in: it meets what was asked. `--note TEXT`, and `--not-met` if it does not. By the person of the step. An AI actor hands in only the steps of its own place |
| `piece return PIECE --ask-for TEXT` | Sends it back, and says what is missing |
| `judge PIECE --yes --reason TEXT` | The last word on a piece, by the person of the step. `--no` says no. `--ask-for TEXT` |
| `artifact save FILE` | Keeps a result with a run. `--as NAME`, `--run RUN`, `--item ID` |
| `artifact list` | Lists the results |
| `artifact show ID` | One result |
| `decision add TEXT` | Writes a decision down. `--run RUN` |
| `decision list` | Lists the decisions |
| `lesson add TEXT` | Writes down what you learned. `--run RUN`, `--playbook NAME`, `--tag T` |
| `lesson list` | Lists the lessons |
| `workspace save TEXT` | A draft of your own. `--title T` |
| `workspace list` | Lists your drafts. `--all` also shows the deleted ones |
| `workspace show ID` | One draft |
| `workspace edit ID TEXT` | Changes it |
| `workspace delete ID` | Deletes it |
| `workspace restore ID` | Brings it back |
| `workspace pin ID` | Keeps it when its time is over. `--off` ends that |
| `workspace use ID` | Notes that you used it |
| `workspace expire` | Shows the drafts whose time is over: 90 days, by the rule `keep.days`. `--yes` ends them, and `workspace restore` brings one back |
| `workspace handover FROM --to PERSON` | Gives the drafts of somebody who left to another person. By HR and the owner |
| `memory save TEXT` | The same kind of entry, for something to remember |
| `memory edit ID TEXT` | Changes it |
| `memory delete ID` | Deletes it |

## Servers, Git and CI

[Inside](INSIDE.md#run-a-server) says how to run a server safely, and [Limits](LIMITS.md) what it checks.

| Command | What it does |
| --- | --- |
| `server start` | Serves the store to other programs. `--host 127.0.0.1`, `--port 8420`. Set a password with `ORCHARD_SERVER_TOKEN`, or a login service with `--jwks FILE` and `--denylist FILE`. Without one of them it answers only on your own computer |
| `server status` | Counts the logs, contents and lines of your store. It does not ask a server whether it runs |
| `server limits` | The largest request, and other limits |
| `clone SOURCE INTO` | Copies a store from a folder or a web address. You need a right to read the whole store |
| `remote add NAME URL` | Writes down the address of another store. `--pin TEXT` is stored, but it is not verified yet |
| `remote list` | Lists the addresses |
| `remote remove NAME` | Takes one away |
| `fetch [REMOTE]` | Brings the news in. A password comes from `ORCHARD_SERVER_TOKEN` |
| `push [REMOTE]` | Sends your news. The server checks it. `--token TEXT` |
| `sync` | Does both |
| `sync status` | Counts addresses, logs and contents |
| `cache add MACHINE` | Writes down a machine that keeps copies. By admins |
| `cache list` | Lists them |
| `cache remove ID` | Takes one away, by the id that the list shows |
| `seed make FOLDER` | Makes a copy that a new clone can start from, so that it has less to load |
| `seed list` | Lists the seeds |
| `seed use SEED INTO` | Starts a clone from a seed |
| `seed remove ID` | Takes one away, by the id that the list shows |
| `git import REPO` | Brings the files of a Git repository in, as they are now. Not its history. `--line L`, `--reason TEXT` |
| `git compare REPO` | Are the files the same as in the Git repository? `--branch B` |
| `git commit ID` | Which change belongs to this Git commit |
| `git map` | Lists the imports |
| `git bundle OUT` | Writes the files of a line into one file that `git clone` can read. Only from a `code` store. Hidden and closed files are left out. It refuses a line that holds an unsafe path. No hook that lies in the store is run |
| `ci changes` | Lists the changes that a CI can build. `--since CHANGE` |
| `ci export FILE` | Writes a list of changes and files for a CI. Only from a `code` store |
| `ci fetch FILE ID` | Takes one file out by the id in that list |
| `ci record CHANGE NAME pass` | Notes a result. Also `fail`, `running`, `skip` and `error`. `--summary TEXT`, `--artifact A`. By a machine with the right `door-ci`, or admins |
| `ci results CHANGE` | The results of a change. `--latest` |

## Questions and models

| Command | What it does |
| --- | --- |
| `ask QUESTION` | Sends a question and the parts of your project that fit to a model you registered. `--dry-run` shows what would be sent, and sends nothing. For a model outside your company you name each file with `--source`. Secrets, hidden and closed files are kept back. It waits up to 2 minutes for the answer. A small `--budget` makes a slow model faster. `--model NAME`, `--budget 2000` |
| `model add NAME --address URL` | Registers a model, with `--inside` or `--outside`. `NAME` is its real name, such as `qwen2.5:1.5b`, because it is sent to the model. By the owner. An `internal` store takes no outside model |
| `model list` | Lists the models |
| `model remove NAME` | Takes one away |
| `brain explain PIECE` | The same answer as `explain` |
| `brain context PIECE` | The same as `context`, with a budget of 4000 |
| `store links FIRST SECOND` | Links between two stores that you may read |
| `myfiles` | The files that you may read. `--all` |
| `myfiles open PATH` | Prints a file. `--out NEW-FILE` writes it down |
| `myfiles add FILE` | Brings one file in without a working folder. `--as PATH`, `--reason TEXT` |
