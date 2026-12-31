# Checklist: a company

For several people, each with a key of their own. [For companies](../../../../docs/COMPANIES.md) plays the same way with more words. Read it with the person first.

No company has used Scion-Orchard yet. Say so, and start with one small team.

## 1. Decide first, on paper

- [ ] Who is the owner, and who keeps the spare key?
- [ ] Which teams are there, and which folders belong to them?
- [ ] Which folders are closed, such as salaries?
- [ ] How many people must say yes to a change?
- [ ] Which two people review the tools of the AI?

You write the answers into `company.json`. The person decides them.

## 2. Make the store of the company

- [ ] The program is built, with `cargo build --release`.
- [ ] The owner has a locked key. They type the passphrase themselves.

```sh
export PATH="$PWD/target/release:$PATH"
mkdir -p ~/company/files
export ORCHARD_FOLDER=~/company/files ORCHARD_STORE=~/company/store
export ORCHARD_KEYS=~/company/keys ORCHARD_KEY=me
read -rs ORCHARD_KEY_PASSPHRASE && export ORCHARD_KEY_PASSPHRASE
orchard key make me
orchard init --name company --class internal
```

Take `--class code` for a store with source code. Then give the `code` right to at least two people, with `orchard key change KEY-ID --give-right code`.

## 3. Write the rules in one file

- [ ] A step waits for its checked words: `playbooks.needs_checked` is `true`.

Two small files stand for the real ones here. `sales/offers.md`:

<!-- check: file ~/company/files/sales/offers.md -->
```markdown
# Offers
- Basic: 100 a month
```

`people/salaries.csv`:

<!-- check: file ~/company/files/people/salaries.csv -->
```csv
name,salary
Example,1
```

And `~/company/company.json`:

<!-- check: file ~/company/company.json -->
```json
{
  "company": 1,
  "rules": { "votes.required": 1, "trusted": ["owner"], "playbooks.needs_checked": true },
  "teams": ["sales"],
  "restricted": [{ "kind": "folder", "path": "people" }]
}
```

Without `--yes`, `company setup` only shows what it would change:

```sh
orchard rules set trusted=owner
orchard read --reason "the first files"
orchard company setup ~/company/company.json
orchard company setup ~/company/company.json --yes
```

A folder can be closed only when it is in the store. So `read` comes first.

## 4. Lock the reading

- [ ] **Reading is open to every key until the first right is set.** Do this before you invite anybody.

```sh
orchard access set write --person owner --reason "I set up the store"
orchard access set write --team sales --path sales/ --reason "their own folder"
orchard access show
```

## 5. Let people in, each with their own key

- [ ] Nobody shares a key. A yes counts because it is signed by one person.

The owner makes an invite, and sends the token to that person only:

<!-- check: skip a second person is needed -->
```sh
orchard invite create --team sales --function sales --manager owner --reason "Sam joins sales"
```

The new person makes their key on their own computer. They need an address of the store: a folder that both can open, or a [server](#6-separate-computers) with `--server ADDRESS`:

<!-- check: skip a second person is needed -->
```sh
orchard join TOKEN
```

They send back the request. The owner lets them in, and compares the check code on the phone:

<!-- check: skip a second person is needed -->
```sh
orchard invite list
orchard invite approve INVITE-ID --join-request REQUEST --name "Sam" --reason "I know Sam"
orchard access check PERSON
```

When somebody leaves: `orchard offboard PERSON --reason "left the company"`. Then choose a new password for the server.

## 6. Separate computers

- [ ] The server runs on a computer of the company. The store stays there.
- [ ] The server has a password, a long random text. The person chooses it. You never see it.

This one answers on its own computer only. Try it like this first:

<!-- check: skip it runs until it is stopped -->
```sh
read -rs ORCHARD_SERVER_TOKEN && export ORCHARD_SERVER_TOKEN
orchard server start --port 8420
```

The connection of this server is not encrypted. For other computers, put an encrypted one in front of it. [Run a server](../../../../docs/INSIDE.md#run-a-server) names the file for it.

Then each person takes the way that fits their right:

| Their right | What they use |
| --- | --- |
| Read the whole store | A clone: `orchard clone ADDRESS FOLDER`, then `orchard checkout`. Later `orchard push` and `orchard fetch`. They need the password in `ORCHARD_SERVER_TOKEN` too |
| One folder only | They work on the computer where the store is. The server gives them no clone |

A clone holds the names of all files, also of closed ones, but not what is in them.

`orchard server status` counts what is in the store. It does not tell whether a server runs.

## 7. Approvals

- [ ] Each person looks at what waits for them, with their own key.

| What waits | Who answers | Commands |
| --- | --- | --- |
| A change to `main` | Another person | `orchard proposal list`, `orchard vote PROPOSAL-ID yes` |
| A change of an AI | Another person votes, and the person behind the AI signs | `orchard sign PROPOSAL-ID --reason "..."` |
| A step of a Playbook | The person who leads the phase | `orchard judge PIECE-ID --yes --reason "..."` |
| A request | A person, never on their own request | `orchard approval list`, `orchard approval decide ID yes --reason "..."` |

## 8. MCP tools for the AI

- [ ] Two people review the tools. Neither of them wrote or offered them.

`orchard tools list` prints the tools and the text for `CONNECTOR.md`. Save it in a folder named `orchard`, and leave out the tools you do not want. Then the owner names the reviewers and offers the folder:

<!-- check: skip more people are needed -->
```sh
orchard register reviewer-give KEY-ID-OF-ANA --reason "checks our tools"
orchard register reviewer-give KEY-ID-OF-BEN --reason "checks our tools"
orchard register add orchard --type connector
```

Ana and Ben each look at it and sign, with their own key:

<!-- check: skip more people are needed -->
```sh
orchard register waiting
orchard register review ENTRY-ID
```

Then it is picked for the person behind the AI:

<!-- check: skip more people are needed -->
```sh
orchard register allow ENTRY-ID --person owner
orchard register check orchard@1.0.0
```

The AI tool then starts `orchard tools serve --inside --actor helper`. [Over MCP](../../../../docs/USE-WITH-AI.md#over-mcp) has the text for its settings.

This edition does not ask a person before each call. For your own connectors, ask `orchard register check NAME` before you use one: [How the AI uses it](../../../../docs/SKILLS.md#how-the-ai-uses-it).

## 9. A page of your own for the teams

Scion-Orchard has no web page for approvals. A company can build one. Then keep these rules:

- [ ] It calls the commands with `--json` and reads the answer. It never opens or changes the files of the store itself.
- [ ] A yes is signed with the key of the person who gives it, on their side. **Never one key for everybody.** Then nobody could see who said yes.
- [ ] It never stores a passphrase, and never sends a key file.
- [ ] It shows the words of a refusal as they are, with the next step.
- [ ] It shows a word as checked only when `orchard term list` says `yes`.
- [ ] It says when it asked. The answer is as new as the last `orchard read`.

## 10. Finish

- [ ] The owner has a spare key, away from the daily computer, and a backup on another disk.

```sh
orchard key make spare
orchard key spare spare
orchard backup ~/company-backup
```

- [ ] When a second person can say yes, take the owner out of `trusted`. Then the changes of the owner wait for a yes too.
- [ ] As few people as possible can open the store folder itself. Rights hold for the commands, not for the disk.
- [ ] Do the [final check](../SKILL.md#the-final-check), all five steps.
