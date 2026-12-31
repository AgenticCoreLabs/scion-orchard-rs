<!-- check: after GETTING-STARTED.md -->
# For companies

This page shows how to set up a company, step by step, with a small example: two departments, a closed folder, and people who join and leave. You can play all of it alone on one computer. The [demos](https://github.com/AgenticCoreLabs/scion-orchard-demos) have the same company with a Playbook across its departments.

You run the store and the server yourself. Nothing leaves your house unless you send it.

## How it grows with you

The parts are the same for every size. A bigger company uses more of them.

| Your company | What you use |
| --- | --- |
| **Small,** one team | One store. Private folders are closed. With `votes.required` at 1, a change to `main` waits for the yes of one teammate. Each AI has a key of its own, and `orchard actor show` names the person who answers for it. The example on this page does this |
| **Several teams** | All of that, and a write right for each team on its own folder: `orchard access set write --team finance --path finance/ --reason "..."`. Each team has its own Playbook and its own lead. An AI never gets more than its person may do, so the AI of one team cannot change the files of another. A team that must be kept fully apart gets a store of its own |
| **Large or multinational** | All of that, in several stores. `orchard company show` gives the setup of one as a file for the next. The weightiest acts need the owner or two admins, and one person cannot be admin and auditor. Code needs a second person with the `code` right. Skills, connectors and plugins need [two reviewers](SKILLS.md). `orchard propose --break-glass` lands an emergency repair at once: the owner and the auditor get an alert, and another person must review it. The auditor reads the overviews, such as `orchard admin summary` and `orchard alerts`, and changes nothing |

People and keys belong to one store. When somebody leaves, run `orchard offboard` in each store where they have a key. It stops their key and their AI agents there.

## What it connects to

You keep what you have. Nothing has to move.

| Your company has | How it fits in |
| --- | --- |
| Code and documents in folders | `orchard read` reads a folder in. Your files stay where they are |
| Git | Your commits and branches stay as they are. The store is one more folder |
| A database | It reads the SQL files in your folder. It does not connect to the live database |
| A way of working | You write it down as a [Playbook](PLAYBOOKS.md), in a few text files |
| AI tools | Each AI gets a key of its own. See [Let an AI work](USE-WITH-AI.md) |
| Skills, connectors and plugins | They go into one register. Two reviewers say yes before an AI may use them. See [Skills, connectors and plugins](SKILLS.md) |
| A login service | The server accepts its signed login tokens |

On this page:

- [Set it up](#set-it-up): steps 1 to 4, done by one person
- [Let people in](#let-people-in): step 5
- [Work together](#work-together): steps 6 and 7
- [Separate computers](#separate-computers): step 8
- [Before you use it for real](#before-you-use-it-for-real)

## Set it up

The company is called Acme. You own the store. Mia leads marketing, and Sam leads sales.

First do steps 1 to 3 of [Getting started](GETTING-STARTED.md). Then stay in the same terminal.

### 1. Make the store

Make a folder for the files of the company, and name four places:

```sh
mkdir -p ~/acme/files
export ORCHARD_FOLDER=~/acme/files ORCHARD_STORE=~/acme/store
export ORCHARD_KEYS=~/acme/keys ORCHARD_KEY=me
```

<details>
<summary>Windows PowerShell</summary>

```powershell
mkdir "$HOME\acme\files"
$env:ORCHARD_FOLDER = "$HOME\acme\files"
$env:ORCHARD_STORE = "$HOME\acme\store"
$env:ORCHARD_KEYS = "$HOME\acme\keys"
$env:ORCHARD_KEY = "me"
```

In the commands below, write `$HOME/` where the page says `~/`.

</details>

Add one file for each department, and one that is closed to all. Save this as `marketing/plan.md` in `~/acme/files`:

<!-- check: file ~/acme/files/marketing/plan.md -->
```markdown
# Plan for spring
```

Save this as `sales/offers.md`:

<!-- check: file ~/acme/files/sales/offers.md -->
```markdown
# Offers

Small team: 100 a month.
```

Save this as `people/salaries.csv`:

<!-- check: file ~/acme/files/people/salaries.csv -->
```csv
name,salary
Mia,50000
```

Now make your key and the store:

```sh
orchard key make me
orchard init --name acme --class internal
```

### 2. Write the rules in one file

Save this as `company.json` in `~/acme`:

<!-- check: file ~/acme/company.json -->
```json
{
  "company": 1,
  "rules": { "votes.required": 1, "trusted": ["owner"], "playbooks.needs_checked": true },
  "teams": ["marketing", "sales"],
  "restricted": [{ "kind": "folder", "path": "people" }]
}
```

| Line | What it means |
| --- | --- |
| `votes.required` | A change to `main` waits for the yes of one other person |
| `trusted` | Your own changes land at once. Take this out when somebody else can say yes to them |
| `playbooks.needs_checked` | A step of a Playbook waits until its business words are checked |
| `teams` | The departments |
| `restricted` | Nobody gets a file of this folder from the store, also not you, until you share it with a person by name. Your own copy in `~/acme/files` stays |

Look at what would change, make the changes, and read the files in:

```sh
orchard company setup ~/acme/company.json
orchard company setup ~/acme/company.json --yes
orchard read --reason "the first files of Acme"
```

A folder can be closed only when the store knows it. That is why the first run says `NOT PROTECTED YET`. Run it once more:

```sh
orchard company setup ~/acme/company.json --yes
```

```text
  restricted  add folder people
```

### 3. Say who may see what

```sh
orchard access set write --person owner --reason "I set up the store"
orchard access set write --team marketing --path marketing/ --reason "their own folder"
orchard access set write --team sales --path sales/ --reason "their own folder"
orchard access set read --everyone --path terms/ --reason "all read the business words"
```

From the first of these commands on, nobody reads anything without a right. The folder `terms` is for your [business words](PLAYBOOKS.md#1-write-down-a-word).

### 4. Add your Playbook

Your way of working goes into a [Playbook](PLAYBOOKS.md), in this store. You can also do this later.

The company is ready. Now it needs people.

## Let people in

### 5. Invite Sam

A new person makes their own key. It never leaves their computer, and you never see it.

**You** make an invite for the sales team:

<!-- check: skip a second person is needed -->
```sh
orchard invite create --team sales --function sales-lead --manager owner --reason "Sam leads sales"
```

It prints a token that starts with `orchard-invite-`. Send it to Sam only.

**Sam** opens a terminal in the folder of this repository, and names four places. To play Sam yourself, open a second terminal:

<!-- check: terminal sam -->
<!-- check: skip a second person is needed -->
```sh
export PATH="$PWD/target/release:$PATH"
mkdir -p ~/acme-sam/files
export ORCHARD_FOLDER=~/acme-sam/files ORCHARD_STORE=~/acme/store
export ORCHARD_KEYS=~/acme-sam/keys ORCHARD_KEY=me
read -rs ORCHARD_KEY_PASSPHRASE && export ORCHARD_KEY_PASSPHRASE
orchard join TOKEN
```

<details>
<summary>Windows PowerShell</summary>

```powershell
$env:PATH = "$PWD\target\release;$env:PATH"
mkdir "$HOME\acme-sam\files"
$env:ORCHARD_FOLDER = "$HOME\acme-sam\files"
$env:ORCHARD_STORE = "$HOME\acme\store"
$env:ORCHARD_KEYS = "$HOME\acme-sam\keys"
$env:ORCHARD_KEY = "me"
$env:ORCHARD_KEY_PASSPHRASE = [Net.NetworkCredential]::new("", (Read-Host "Passphrase" -AsSecureString)).Password
orchard join TOKEN
```

</details>

It prints a request that starts with `orchard-join-`, and a check code. Sam sends you the request. It holds no secret.

**You** let Sam in. `invite list` shows the id of the invite:

<!-- check: terminal you -->
<!-- check: skip a second person is needed -->
```sh
orchard invite list
orchard invite approve INVITE-ID --join-request REQUEST --name "Sam" --reason "I know Sam"
```

<!-- check: skip a second person is needed -->
```text
p-a2831b3d7d is in, with a person card. Check code of their key: a283-1b3d-7d07.
Function: sales-lead; teams: sales; manager: owner.
```

Ask Sam for the check code on the phone. The same code means that nobody changed the request on the way. The word that starts with `p-` is Sam's name in the store.

Then do the same for Mia, in a third terminal: `--team marketing`, `--function marketing-lead`, and the folder `~/acme-mia`.

## Work together

### 6. A working day in sales

**Sam** gets the files, and looks for something that is not for sales:

<!-- check: terminal sam -->
<!-- check: skip a second person is needed -->
```sh
orchard checkout
orchard search salary
```

<!-- check: skip a second person is needed -->
```text
Nothing found that you may read. …
```

Sam's folder holds `sales`, and later the business words. The folders `marketing` and `people` are not there.

Sam changes the price in `sales/offers.md` from 100 to 120, and reads it in:

<!-- check: skip a second person is needed: ~/acme-sam/files/sales/offers.md :: 100 a month :: 120 a month -->
```sh
orchard read --reason "the new price"
```

<!-- check: skip a second person is needed -->
```text
Held for votes as proposal p_24d80e… on the line "main". It needs 1 yes vote of other persons, …
```

**You** look at it and say yes:

<!-- check: terminal you -->
<!-- check: skip a second person is needed -->
```sh
orchard proposal show PROPOSAL-ID
orchard vote PROPOSAL-ID yes
```

The change is now in `main`, with Sam's name, the reason, and your yes.

### 7. Somebody leaves

Sam leaves the company. One command is enough:

<!-- check: terminal you -->
<!-- check: skip a second person is needed -->
```sh
orchard offboard PERSON-OF-SAM --reason "left the company"
```

<!-- check: skip a second person is needed -->
```text
p-a2831b3d7d is switched off: every key of theirs is refused.
Keys revoked: 1. Grants of AI actors ended: 0.
```

From now on every command of Sam is refused:

<!-- check: terminal sam -->
<!-- check: skip a second person is needed -->
```sh
orchard search offers                                  # refused
```

What Sam signed before stays in the history. Files that Sam already has on a computer of their own stay there. No program can take them back.

## Separate computers

### 8. Start a server

So far everybody used one store folder on one computer. With separate computers, you run a server, and each person makes a clone.

**A clone holds the records of the whole store.** So only a person who may read the whole store can make one. A closed folder such as `people` stays on the server: the clone gets the names of its files, and not what is in them.

So choose one of these ways:

- **Open inside, a few closed folders.** Give each team a read right on the whole store, and a write right on its own folder.
- **Only their own folder.** In this edition such a person works on the computer where the store is. The server refuses them a clone.
- **Kept fully apart.** Give each group a store of its own.

This is the first way. **You** give marketing the right, choose a long random text as the password of the server, and start it:

<!-- check: terminal you -->
<!-- check: skip a second person is needed -->
```sh
orchard access set read --team marketing --reason "marketing may read what is open"
export ORCHARD_SERVER_TOKEN=a-long-random-text
orchard server start --port 8420
```

**Mia** uses the same text, and makes a clone. Her key signs what she asks for, so the server knows that it is Mia:

<!-- check: terminal mia -->
<!-- check: skip a second person is needed -->
```sh
export ORCHARD_SERVER_TOKEN=a-long-random-text
orchard clone http://127.0.0.1:8420 ~/acme-mia/store
export ORCHARD_STORE=~/acme-mia/store
orchard checkout
```

She changes the title in `marketing/plan.md`, reads it in, and sends it to the server:

<!-- check: skip a second person is needed: ~/acme-mia/files/marketing/plan.md :: # Plan for spring :: # Plan for spring and summer -->
```sh
orchard read --reason "the plan for summer too"
orchard push
```

It waits there for your yes, as in step 6:

<!-- check: terminal you -->
<!-- check: skip a second person is needed -->
```sh
orchard proposal list
orchard vote PROPOSAL-ID yes
```

**Mia** brings the news into her clone:

<!-- check: terminal mia -->
<!-- check: skip a second person is needed -->
```sh
orchard fetch
```

Everybody shares the password. **Give it only to people you trust with the store:** the server checks who asks, who signed each change, and whether the votes for it are there. It looks at the files again: their paths, sizes, secrets, hidden files and edit locks. It also checks whether the signer may give a right, close a folder, share a file or change people. For other records, such as AI grants and tasks, it checks the signature only (see [Limits](LIMITS.md)). When somebody leaves, choose a new one. With a login service each person has a login of their own. Then `orchard offboard` refuses it too, with `--login` and `--denylist`.

This server answers only on your own computer. [Inside](INSIDE.md#run-a-server) says how to put an encrypted connection in front of it for other computers.

## Before you use it for real

- **Make a spare key** for the owner, and keep it away from your daily computer. `orchard key spare` registers it.
- **Make a backup** now and then: `orchard backup ~/acme-backup`.
- **Give the store folder itself to as few people as you can.** Whoever can open it can take files out with other tools. Rights hold for the commands, not for the disk.
- **Take yourself out of `trusted`** when a second person can say yes. Then your own changes wait for a yes too.
- **In a store for code,** give the `code` right to at least two people. Then a change needs a second person.
- **Start small.** Many people working at the same moment were never measured, and no company has used it yet. See [Limits](LIMITS.md).

## Look things up

| You want | You use |
| --- | --- |
| To see what one person may read | `orchard access check PERSON --path FOLDER` |
| To see the setup as one file, for the next store | `orchard company show` |
| To let a person see one closed file | `orchard share give PERSON FILE --until 2027-03-01 --reason "..."` |
| To open a closed folder again | `orchard restricted list`, then `orchard restricted remove` with the id it shows |
| Your own login on the server | `login` in the company file, with the issuer of your login service |
| To know if the store is whole | `orchard verify` |

## Licence

Everything in this repository is free for companies of every size, under the [Apache License 2.0](../LICENSE).
