# Checklist: one person

For somebody who works alone on their own files. At the end there is a store on this computer, a locked key, a spare key and a backup.

The commands are for Linux, macOS and Git Bash. For Windows PowerShell, [Getting started](../../../../docs/GETTING-STARTED.md#5-use-it-on-your-own-project) has the same steps. Put the name of the real project where this page says `my-project`.

## 1. Before you start

- [ ] Rust is installed: `cargo --version` answers.
- [ ] A terminal is open in the folder of this repository.
- [ ] The person knows which folder is their project.

## 2. Build the program and lock the key

- [ ] The person chooses a passphrase and types it themselves. You never see it. Nothing shows while they type.

```sh
cargo build --release
export PATH="$PWD/target/release:$PATH"
export ORCHARD_KEY=me
read -rs ORCHARD_KEY_PASSPHRASE && export ORCHARD_KEY_PASSPHRASE
orchard key make me
```

The key goes to the folder `.orchard/keys` in the home folder. That folder is private: not into Git, not into a chat, not into a shared folder. Nobody can open the key without the passphrase.

## 3. Make the store

- [ ] The store stands in the project, in the folder `.orchard`, and Git leaves it out.

<!-- check: folder ~/my-project from ../scion-orchard-demos/samples/shop -->
```sh
cd ~/my-project
export ORCHARD_STORE=~/my-project/.orchard
echo ".orchard/" >> .gitignore
orchard init --name my-project --class code
orchard rules set trusted=owner
```

`trusted=owner` says that this person works alone. Without it, each change to `main` waits for a second person.

## 4. Close the store

- [ ] The owner has the first right. From now on nobody else reads the store with these commands.

```sh
orchard access set write --person owner --reason "only I use this store"
orchard access show
```

## 5. Read the files in

- [ ] Files that nobody should keep stand in `.gitignore` or `.orchardignore` first.

```sh
orchard read --reason "the first version"
orchard status
```

The store is as new as the last `orchard read`. It does not watch the folder. Values that look like a password are stored masked, and the program names them.

## 6. Ask what a change can break

- [ ] Take a function that the person knows. The sample has `withTax`.

```sh
orchard affected withTax
orchard search tax
```

Look at every piece in the list before you change something. The list can miss one.

## 7. Make a spare key and a backup

- [ ] The spare key is registered, and its file is moved to a USB stick.
- [ ] The backup is outside the project, best on another disk.

```sh
orchard key make spare
orchard key spare spare
orchard backup ~/my-project-backup
```

The file is `.orchard/keys/spare.pem` in the home folder. Take it away from this computer. Each backup needs a new folder.

## 8. Finish

- [ ] Do the [final check](../SKILL.md#the-final-check). Leave out what belongs to an AI, and say that it is open.

In a new terminal, the person sets the names of steps 2 and 3 again, and types the passphrase again.
