# Changelog

## 0.1.0

The first release, under the Apache License 2.0.

- **Files and signed history:** every change has a reason and carries the signature of its author, which `verify` checks. Side lines, undo and redo, `revert`, `propose` to bring lines together, shelf, bisect, backup, and `verify` for the whole store. A read leaves out what `.gitignore` and `.orchardignore` name.
- **Votes and reviews:** guarded lines, trusted people, voting deadlines, reviews afterwards, emergency changes, and undos that land at once when the owner allows it.
- **Knowledge graph:** `search`, `explain`, `trace`, `affected`, `impact` and `context` over code, notes and database schemas. Notes that name changed code are marked as stale.
- **Meanings of data:** `context` gives an AI what a table means, marked as checked, not checked or out of date. `impact` shows which checked meaning a change made out of date and what uses the table, and the person who checked it is told on their board. The check of a view covers its query too.
- **Business words:** a word such as "active customer" has its own page under `terms/`, with its meaning, its owner, and the tables and code that hold it. Only the owner can check it. The check ends by itself when the page, a table or the code changes. Commands: `term list`, `show`, `certify`, `uncertify`.
- **Playbooks that wait for a meaning:** a phase can name the words or tables that must be checked first (`needs-checked`). While one is unchecked or out of date, its pieces cannot be opened, handed in or approved. It is off until the company sets the rule `playbooks.needs_checked=true`.
- **Company setup:** one file for rules, login, teams and AI models. Invites for new people, `offboard` for leavers, and company login on the server.
- **Safety:** secret masking, hiding and purging of leaked files, legal holds, shares with an end date, regular reviews of powerful people, and chained logs.
- **Read rights on your own computer:** once a store has a right or a restricted file, every command that shows files asks for a key. It gives that key only what it may read, and an AI without a live grant gets nothing.
- **Your real secrets stay in your folder:** the store holds a mask in place of a secret. `checkout` never writes that mask over your own file.
- **A checkout stays in its folder:** `checkout` writes nothing through a link. A file whose name is not safe on your computer is left out, and it tells you with `Not written:`. `git bundle` runs no hook that somebody put into a store.
- **AI actors:** their own keys, limited grants, a signature by the person behind them, and 22 MCP tools. The register of Skills, Connectors and Plugins decides which of these tools an AI may run.
- **One program file:** seven crates, built into one `orchard` program.
- **Same store format as the JavaScript edition:** each edition can check a store that the other made.
- **Server and clones:** `clone` from a folder or from the web address of a server, then `fetch` and `push`. The server refuses a change with a false signature, and one that lacks the votes it needs. It looks at the files of a pushed change again: their paths, sizes, secrets, hidden files and edit locks. It also refuses a push in which somebody gives a right, closes a folder, shares a file or changes people without being allowed to. New changes on different lines come together. When both stores have new changes on the same line, nothing is changed and the message says what to do. `repair lines` puts a line back where its signed records say.
- **Git and CI:** import, compare, bundles, and signed records of build results.
- **A setup skill for your AI tool:** a checklist for one person, for one business and for a company, with a check of five steps at the end.
- **Guides that are tested:** a test runs the commands of the pages and compares what they print. [Commands](docs/COMMANDS.md) explains every command, and a test finds one that is missing. The tests are in [scion-orchard-demos](https://github.com/AgenticCoreLabs/scion-orchard-demos#tests).
