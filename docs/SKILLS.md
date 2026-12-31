# Skills, connectors and plugins

An AI tool can be given more than a model. Scion-Orchard keeps a register of these things: what each one is, who checked it, and which AI may use it.

| Word | What it is | Its file |
| --- | --- | --- |
| Skill | Written instructions for one kind of work, with scripts if it needs them | `SKILL.md` |
| Connector | A set of tools that an AI can call, such as a mail server | `CONNECTOR.md` |
| Plugin | A bundle of skills and connectors | `PLUGIN.md` |

**This page is for a team.** Nothing is approved before two reviewers said yes. If you work alone, you do not need it: [let your AI work with the commands](USE-WITH-AI.md).

**Know the limits.**

- The register cannot stop a skill that somebody puts directly into the AI tool. It answers the question "may this be used?". Your AI tool, or the person who sets it up, has to ask.
- This edition checks each call of one connector by itself: its own, named `orchard`. For every other entry, ask with `orchard register check`.

## Who does what

| Who | What they do |
| --- | --- |
| **The author** | Writes the files. This can be anybody, also an AI |
| **The one who offers it** | Puts the folder into the register with `register add`. This is always a person, with their own key. `--wrote ana` names an author who is somebody else |
| **The owner** of the store | Names the reviewers |
| **Two reviewers** | Look at the files and say yes. A reviewer is always a person, never an AI, and never the author or the one who offered it |
| **The one who picks** | Decides that the AI of a person may use it. You pick for yourself and for the people who report to you. The owner and the admins pick for anybody |
| **The AI** | Uses what was picked for it. It cannot offer an entry, name a reviewer, say yes to an entry or pick one |

## Before you start

You need the owner, somebody who offers the entry, and two reviewers. A reviewer never says yes to an entry that they wrote or offered.

Each entry is a folder with one of the three files at its top. The file starts with a few lines between two `---` lines. Write a `version` into it. Without one, the entry counts as 1.0.0.

`check-page/SKILL.md`:

```text
---
name: check-page
version: 1.0.0
description: Checks a page before it goes out.
---

Read the page. Run scripts/links.py. Say what is broken.
```

`mail/CONNECTOR.md` names every tool, and says of each one if it only `reads` or also `changes` something:

```text
---
name: mail
version: 1.0.0
description: Our mail server.
tools:
  - read-mail: reads
  - send-mail: changes
---
```

`desk/PLUGIN.md` names its parts, each with its exact version:

```text
---
name: desk
version: 1.0.0
description: What our help desk uses.
skills:
  - check-page@1.0.0
connectors:
  - mail@1.0.0
---
```

## Set it up

1. **The owner** names two reviewers. `orchard key list` shows the KEY-ID of each person.

   ```sh
   orchard register reviewer-give KEY-ID-OF-ANA --reason "Ana checks our tools"
   orchard register reviewer-give KEY-ID-OF-BEN --reason "Ben checks our tools"
   ```

2. **Offer the folders.** The parts of a plugin come first. Each command prints an ENTRY-ID, which starts with `r_`.

   ```sh
   orchard register add check-page
   orchard register add mail
   orchard register add desk
   ```

3. **Each reviewer** looks at the files and says yes, with their own key. To say no, add `--no --reason "..."`.

   ```sh
   orchard register waiting
   orchard register review ENTRY-ID
   ```

4. **Pick it** for the AI of a person: of yourself, or of somebody under you. [Who does what](#who-does-what) says who may pick.

   ```sh
   orchard register allow ENTRY-ID --person ana
   ```

**A changed skill is a new version.** The register keeps a fingerprint of every file in the folder, also in the folders below it. Offer changed files under the old version, and the answer is `EXISTS`. Write a new version into the file, and the two reviewers look again.

## How the AI uses it

Scion-Orchard does not put a skill into your AI tool, and it does not start a connector. You do that. Scion-Orchard answers "was this approved, and is it blocked?".

1. **You put the files into your AI tool,** in the way that this tool asks for. Take the same files that the reviewers saw.
2. **Somebody asks the register before it is used.** You can do that, or the AI with its own key, or a small program in your AI tool, often called a hook:

   | Kind | What to ask | What the answer covers |
   | --- | --- | --- |
   | Skill | `orchard register check check-page@1.0.0` | With `--hash HASH` it also says no when the files are not the ones that were checked |
   | Connector | `orchard register check mail@1.0.0` | The connector as a whole. `reads` and `changes` tell the reviewers what a tool does. The program does not check each call |
   | Plugin | `orchard register check desk@1.0.0` | The plugin and all its parts |

3. **Look at the pick too.** `register check` does not say for whom an entry was picked. `orchard register picks` shows it.

**One connector is checked at every call:** the one named `orchard`, with the tools of Scion-Orchard itself. A call runs only when this connector is approved, not blocked, picked for the person behind the AI, and lists the tool with the right mark. `orchard tool log` shows the calls that ran and the calls that the register refused. A call that failed for another reason, such as a missing grant, is not written down. See [Over MCP](USE-WITH-AI.md#over-mcp).

**For everything else, nobody asks by itself.** If you and your AI tool do not ask, the AI tool runs what you put into it.

## Test it

```sh
orchard register check desk@1.0.0
orchard register show desk@1.0.0
orchard tool log
```

`register check` says `ok=true`, or `ok=false` with the reason:

| Reason | What it means |
| --- | --- |
| `not-registered` | Nobody offered it |
| `not-approved` | It waits for a reviewer, or a reviewer said no |
| `denied` | It is blocked |
| `removed` | It was taken out |
| `member-denied`, `member-not-approved` | A part of this plugin is blocked, or is not approved |
| `hash-changed` | With `--hash HASH`: these are not the files that were checked |

`register show` prints the entry, its fingerprint and its parts. `tool log` shows which tool of Scion-Orchard itself ran for an AI, and what the register refused.

To give an AI the tools of Scion-Orchard, see [Over MCP](USE-WITH-AI.md#over-mcp).

## Take it away

| You want to | Command |
| --- | --- |
| Stop every version of an entry at once | `orchard register deny check-page --reason "..."` |
| End that block | `orchard register undeny BLOCK-ID --reason "..."` |
| Take back your pick | `orchard register take ENTRY-ID --person ana` |
| Take an entry out | `orchard register remove ENTRY-ID` |
| End the time of one AI | `orchard grant end GRANT-ID` |
| Switch one AI off | `orchard actor off KEY-ID-OF-HELPER` |

- **A blocked part stops the whole plugin,** until the block ends or a new version of the plugin leaves the part out.
- **Nothing is erased.** The record of a removed entry stays readable.
- **An AI that starts a helper of its own:** `orchard session event helper` writes down that it started. What the helper does is not written down.
