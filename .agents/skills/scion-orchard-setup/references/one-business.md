<!-- check: after ../.agents/skills/scion-orchard-setup/references/one-person.md -->
# Checklist: one business

For one person who runs a business, with an AI that does steps of the work. First do all of [One person](one-person.md), in the same terminal. At the end there is a checked business word, a Playbook, and one AI with a key of its own.

The words, the steps and the names here are an example. Ask the person for theirs, and write those.

**No second person is needed for any step here.** The AI works with commands and its own key. The MCP tools need two reviewers, so they are for a [company](company.md).

## 1. Write down one business word

- [ ] The person tells you what the word means. You write it down. You do not invent it.

Save it as `terms/ideal-customer.md` in the project:

<!-- check: file ~/my-project/terms/ideal-customer.md -->
```markdown
---
term: ideal customer
owner: owner
---

A small shop that sells online and has no developer.
```

A word can also name the tables and the code that use it. [Playbooks](../../../../docs/PLAYBOOKS.md#1-write-down-a-word) shows how.

```sh
orchard read --reason "what an ideal customer is"
orchard term list
```

## 2. Write the Playbook

- [ ] Start with two phases. Each step says who does it, and when it is done.
- [ ] A person leads every phase. The line `accountable` names a place of the kind `builder`.

Make the folder `~/my-company/offers`. First `PLAYBOOK.md`:

<!-- check: file ~/my-company/offers/PLAYBOOK.md -->
```markdown
---
title: The weekly offer
builder: lead
phases:
  - plan
  - make
---

# The weekly offer

## Goal

One good offer each week.

## Rules for agents

- Use only facts from the brief.
- When something is unclear, ask. Do not guess.
```

`team.md` keeps the person and the AI apart:

<!-- check: file ~/my-company/offers/team.md -->
```markdown
---
playbook: offers
---

# Team

## lead
- kind: builder
- persona: owner
- does: plans, and says yes or no

## writer
- kind: actor
- persona: writer
- of: [[lead]]
- does: writes the text of the offer
```

`phases/plan.md` waits for the checked word:

<!-- check: file ~/my-company/offers/phases/plan.md -->
```markdown
---
phase: plan
accountable: lead
needs-checked: [ideal customer]
output: a brief
done-when: the brief fits on one page
---

# Plan

## brief
- builder: [[lead]]
- done when: the brief fits on one page
```

`phases/make.md` gives a step to the AI:

<!-- check: file ~/my-company/offers/phases/make.md -->
```markdown
---
phase: make
accountable: lead
output: the offer
done-when: the lead says yes
---

# Make

## text
- builder: [[lead]]
- actor: [[writer]]
- done when: the text uses only facts from the brief
```

## 3. Publish it, and turn the waiting on

- [ ] The waiting for checked words is turned on. It is off at the start.

```sh
orchard rules set playbooks.needs_checked=true
orchard playbook check ~/my-company/offers
orchard playbook publish offers --path ~/my-company/offers --reason "the first version"
orchard teamplace fill lead owner
```

In this edition, a place such as `lead` belongs to the whole store. Two Playbooks with a place of the same name share it.

## 4. Give the AI a key and a folder of its own

- [ ] The AI has its own terminal. **The passphrase of the person is never typed there.**

Open a second terminal in the folder of this repository:

<!-- check: terminal ai -->
```sh
export PATH="$PWD/target/release:$PATH"
mkdir -p ~/my-company/ai
export ORCHARD_FOLDER=~/my-company/ai ORCHARD_STORE=~/my-project/.orchard
export ORCHARD_KEYS=~/my-company/ai-keys ORCHARD_KEY=helper
orchard key make helper
orchard key show helper
```

The last command prints the id and the public key.

## 5. Let the AI in, for one hour

- [ ] The person does this in their own terminal.

<!-- check: terminal you -->
```sh
orchard key add PUBLIC-KEY-OF-HELPER --name helper --kind actor --person owner
orchard actor define helper --reason "an AI that writes offers"
orchard actor add KEY-ID-OF-HELPER --as helper --reason "my AI helper"
orchard grant give KEY-ID-OF-HELPER --minutes 60
orchard teamplace fill writer KEY-ID-OF-HELPER
```

After the hour the AI gets no more answers. A new `grant give` starts a new hour.

## 6. Play one run

- [ ] The first step waits, because nobody has checked the word yet.

```sh
orchard run open offers "the first offer"
orchard piece open RUN-ID plan/brief                   # refused
```

- [ ] The person reads the page of the word, and certifies it with their own key.

`piece open` prints the id of the piece. The next two commands need it:

```sh
orchard term certify "ideal customer" --reason "I read it and it is right"
orchard piece open RUN-ID plan/brief
orchard piece check PIECE-ID --note "one page"
orchard judge PIECE-ID --yes --reason "short and clear"
orchard piece open RUN-ID make/text
```

- [ ] The AI reads its brief, does its step and hands it in. It cannot say yes to its own work. `PIECE-ID` is now the id of the step `make/text`.

<!-- check: terminal ai -->
```sh
orchard checkout main
orchard run brief RUN-ID
orchard piece check PIECE-ID --note "the text is ready"
orchard judge PIECE-ID --yes --reason "I like my own work"        # refused
```

- [ ] The person looks at the work, and says yes or no.

<!-- check: terminal you -->
```sh
orchard judge PIECE-ID --yes --reason "good, we send it"
```

When the AI changes files, it puts them on its own line, and the person brings them to `main`. [Let an AI work](../../../../docs/USE-WITH-AI.md#3-the-ai-works) shows it, and has a text for the instructions of your AI tool.

## 7. Finish

- [ ] Do the [final check](../SKILL.md#the-final-check), all five steps. It makes a new backup.
