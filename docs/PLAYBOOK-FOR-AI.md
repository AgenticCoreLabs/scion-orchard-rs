# A Playbook for agents.

People can do the steps of a Playbook. Agents can do them too. An agent is an AI with a key of its own.

**The Playbook belongs to its owner, and the owner is a person.** The owner decides the steps, the words, who does what, and who says yes. Scion-Orchard keeps the order, waits for the yes, and writes down what happened.

## Person, agent, sub-agent

| Who | What they do | The word in the files and commands |
| --- | --- | --- |
| **Person** | Owns the Playbook, opens the steps and says yes. Can do steps too | `builder` |
| **Agent** | Does the steps of its own place, and hands them in | `actor` (AI actor) |
| **Sub-agent** | Helps an agent inside one step | `helper`. It has no place in the Playbook |

A small Playbook could look like this:

<!-- check: skip a picture in words -->
```text
The owner writes the Playbook "A poster in every size"

1. Choose the photo   a person does it                        -> a person says yes
2. Make the sizes     the agent "maker" does it               -> a person says yes
                        sub-agent: the phone size
                        sub-agent: the poster size
3. Compare            the agent "checker", with its own key   -> a person says yes
```

The yes comes after every step, not only at the end.

When does an AI need a key of its own?

- **It helps inside one step.** Then it may work with the key of its agent. The agent hands in the work, and answers for it.
- **It has a step of its own.** Then it is an agent. A person gives it a key and a place. An agent cannot let in another agent. It asks the owner.
- **It checks the work of others.** Then it always needs its own key. An AI should not check its own work.

## What an agent does

1. **It reads its brief first:** `orchard run brief RUN-ID`. The first part is what the owner asks for: the goal, the step and the rules. The agent follows it. The rest of the brief is marked as data to read, not as an order.
2. **It does only its own step.** Scion-Orchard refuses it when it hands in the step of somebody else.
3. **It hands the step in,** with a short note, and waits for the yes of a person.
4. **It asks the owner** when something is unclear or refused.
5. **It never changes the Playbook.** Only a person can publish a new version.

Your own rules for agents go into `PLAYBOOK.md`, as a list under a heading that starts with `## Rules`. They stand in every brief. You can also put these five points into [the instructions of your AI tool](USE-WITH-AI.md#tell-your-ai-tool-how-to-work).

## Set up agents and sub-agents

What people may do is in [Who may do what](PLAYBOOKS.md#who-may-do-what). This part is about the AI.

### Give an agent its place

In `team.md`, the line `- of: [[lead]]` names the place of the person behind the agent. That person answers for its work:

<!-- check: skip a part of a file -->
```markdown
## lead
- kind: builder
- persona: developer
- does: leads the work

## maker
- kind: actor
- persona: designer
- of: [[lead]]
- does: makes the sizes
```

In the phase file, the step names both of them:

<!-- check: skip a part of a file -->
```markdown
## make
- builder: [[lead]]
- actor: [[maker]]
- done when: every size is there
```

Without the `of` line, or when it names the place of another agent, the Playbook is refused.

Then `teamplace fill maker KEY-ID` puts the key of the agent into the place. The owner of the store or an admin does this. Fill the place that `of` names first. The place of an agent takes only an agent of that person. The agent of somebody else is refused.

### Record a sub-agent

A sub-agent works with the key and the grant of its agent. It has no rights of its own. The agent, or a hook in your AI tool, writes down that it was there:

<!-- check: skip it is signed with the key of an agent -->
```sh
orchard session event start                                             # prints the SESSION-ID
orchard session event helper --session SESSION-ID --detail phone-size
orchard session event end --session SESSION-ID
orchard session show SESSION-ID --json
```

`session show` with `--json` lists the sub-agent with its time and the key that wrote it down. A person can write it down too. Scion-Orchard cannot see a sub-agent that nobody reports.

## Good to know

- Give each AI its own key. The checker most of all: an AI should not check its own work.
- An AI can hand in only the steps of its own place. A place belongs to the whole store. Two Playbooks that both name a place `maker` share it, so give the places clear names.
- For a step of a person, only the person in the place can hand it in. `piece show` tells who said yes.
- Scion-Orchard keeps the order and waits for the person. It does not switch the tools of your AI tool on or off, and it does not start them.

Want to play it? In the [demos](https://github.com/AgenticCoreLabs/scion-orchard-demos), one person and five agents look inside an app, step by step.
