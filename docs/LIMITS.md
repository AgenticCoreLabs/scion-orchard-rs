# What is not proven

Said plainly, so that nobody is misled.

## Who can get around it

Scion-Orchard guards its store. It does not guard your computer.

- **A key file without a passphrase is an open door.** Whoever can read the file can sign as that person. Set `ORCHARD_KEY_PASSPHRASE` before you make a key, and never in the terminal of an AI tool.
- **An AI under your own user account can do what you can.** It can read your project folder and the store folder, and possibly the memory of your other programs. A different user account or a container is a real wall. This program is not.
- **Reading is open until you set a right.** On a new store, `orchard checkout` gives the files to anyone who can open the store folder, even without a key and without a grant. `orchard access set` closes that for the commands. From then on `checkout`, `history`, `diff`, `blame` and the other commands that show files ask for a key, and give it only what it may read. The commands that show runs, Playbooks, items, grants and other lists ask for a live key too. The reason of a change is told only to a key that may read every file of that change. Someone who can open the store folder with other tools can still read the map of the code in it.
- **Business words are checked by a person, not by the program.** It records who said yes and when. It cannot know if they were right.

## What was measured

The [speed table](INSIDE.md#speed) comes from one project of 129 files on one Windows desktop. The largest project we read with this edition has 11,518 files, most of them TypeScript. Its map was built in under two minutes on the same desktop.

## The other limits

- **The map of the code can miss a link,** for example when a function is handed on as a value. Treat `affected` as a strong hint. This edition finds fewer links than the JavaScript edition. In JavaScript and TypeScript, a call on an object it does not know, such as `x.close()`, is a guess and shows 60%.
- **Go projects with a one-word name.** When `go.mod` names the module without a dot, such as `myapp`, its own imports look like the standard library, and the map does not link them.
- **Two stores with new changes on one line.** `fetch` and `push` do not merge them. They change nothing and say so. Make a new clone, and read your files there on a line of their own: `orchard read --line NAME --reason "..."`.
- **Secrets are found partly by guessing.** An unusual password may pass unmasked, and a harmless value may be masked. Do not make the mask your only guard. The owner of a store can accept a value that was masked wrongly, with the rule `secrets.accepted`.
- **A masked file comes out masked.** The store holds the mask, not the secret. So a checkout into a new folder, or a backup, does not bring the real value back. In your own working folder the file with the real value stays as it is.
- **A checkout can leave a file out.** Some names cannot stand safely on your computer, such as a name inside `.git`, or on Windows a name with `:` in it. `checkout` does not write such a file. It says `Not written:` with the name and the reason, and writes the rest. It names at most ten, and then says how many more there are. See [checkout](COMMANDS.md#what-checkout-writes-and-what-it-does-not).
- **Links in a working folder.** `checkout` writes nothing through a link. If a link stands where the project has a folder, it stops and writes nothing, also with `--force`.
- **The pin of a remote.** `orchard remote add --pin` is stored, but it is not verified yet.
- **A grant for one folder.** An AI whose grant covers only one folder cannot bring the newest `main` into its line when other folders changed too. You can do it for the AI: `orchard propose --from main --to actor/owner/helper --reason "..."`.
- **Git.** `git import` brings in the files as they are now, not the history.
- **Platforms.** It was built and tried on Windows, and all tests pass there. All tests also passed on Linux, on a computer of GitHub. Nobody has worked with it on Linux day by day, and it was never tried on macOS.
- **Review.** No outside person has checked the code.
- **AI models and AI agents.** Only one small model (`qwen2.5:1.5b`, on a Linux computer of GitHub) has been connected so far, in a short trial. With `orchard ask` it answered questions about a small project. With a key of its own and a small script, it did an easy change on its own line and failed at a change over several files. What was forbidden to its key was refused. No known AI coding tool has been tried yet. The rules were tested with commands and tests.
- **Large companies.** Many people working at the same moment, and very large stores, were never measured.
- **A review does not ask what you may read.** A person can say `orchard review CHANGE ok` to a change whose files are closed to them. So give your reviewers the right to read what they review.
- **A clone names all files.** It holds the records of the whole store, so only a person who may read the whole store can make one. What is in a closed file stays on the server, and its name does not. Someone with a right on one folder works on the computer where the store is. See [Separate computers](COMPANIES.md#separate-computers).
- **What the server checks in a push.** It checks the signature of every change, and whether the change was allowed on its line: the votes, the rights and the rules at the time of the change. It looks at the files again as its own door does: their paths, their sizes, secrets, hidden files and edit locks. It also checks whether the signer may give a right, close a folder, share a file, change the people of the store, or change a Playbook and its team places. A refused change is on no line, but its record and its files can stay in the store. For other records, such as AI grants, tasks and the runs of a Playbook, it checks the signature, and that the key was not revoked and its person not switched off at the time of the record. A note of the program about a proposal, such as that it was closed, has no signature. The time of a change comes from the computer of the author. So a person who lost a right can still date a change back to when they had it, but not more than an hour before the change it stands on. Records of other kinds, such as tasks, can be dated back further. A push into a store *folder* has no server, so these checks are not made there. Give the password of the server only to people you trust with the store.
- **Rights hold for the program, not for the disk.** Whoever can open the store folder itself, or copy it, can take files out with other tools. `orchard clone` from a folder copies all of it.
- **What a signature proves.** Every change carries the signature of its author, and every undo and redo that of the person who made it. `verify` checks them all, so it finds a change in the name of another person. But someone who can write into the store folder with other tools can still put a change of *their own* on a line, past the votes. Its signature is good, and `verify` does not say that votes are missing. Let few people open the store folder.
- **Secrets in Office and PDF files.** This edition does not look for secrets inside PowerPoint, Word, Excel and PDF files. In our test, such files with a key in them were let in. Look at them yourself before you add them.
- **One person alone.** The rules are made for a team. With `orchard rules set trusted=owner` your own changes land at once, and you still meet some messages that are meant for teams. The MCP tools need two reviewers, so one person alone uses the commands.
- **AI tools that write.** Over MCP, this edition does not ask a person before a tool runs. A change to `main` still waits for the votes and your signature.
- **Playbooks.** The rule that makes a step wait for a checked word is off until you turn it on.
- **Media files.** The readers of pictures, films, sound and subtitles were tried on small files made for the tests, not on a wide range of real files.
