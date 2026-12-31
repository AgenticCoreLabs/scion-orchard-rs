# Getting started

From nothing to your first answer. Everything happens in one folder, `orchard-demo`, in your home folder. Delete it and nothing is left.

You need a current stable [Rust](https://rustup.rs) and the code: type `git clone https://github.com/AgenticCoreLabs/scion-orchard-rs`, or choose **Code**, then **Download ZIP** on GitHub. Open a terminal in the folder of this repository and build the program once. That takes a few minutes:

```sh
cargo build --release
```

The result is one file, `target/release/orchard`. You can copy it anywhere.

## 1. Get the sample shop

The shop is five small files in a repository of its own. Stay in the same terminal, and put the samples beside this folder:

<!-- check: skip it needs the network -->
```sh
git clone https://github.com/AgenticCoreLabs/scion-orchard-demos ../scion-orchard-demos
```

On Linux, macOS or Git Bash:

```sh
mkdir -p ~/orchard-demo && cp -r ../scion-orchard-demos/samples/shop ~/orchard-demo/shop
export ORCHARD_FOLDER=~/orchard-demo/shop     # the project you work in
export ORCHARD_STORE=~/orchard-demo/store     # where its history is kept
export ORCHARD_KEYS=~/orchard-demo/keys       # where your key file is
export ORCHARD_KEY=me                         # the name of your key
export PATH="$PWD/target/release:$PATH"
```

<details>
<summary>Windows PowerShell</summary>

```powershell
mkdir "$HOME\orchard-demo"
Copy-Item -Recurse ..\scion-orchard-demos\samples\shop "$HOME\orchard-demo\shop"
$env:ORCHARD_FOLDER = "$HOME\orchard-demo\shop"
$env:ORCHARD_STORE = "$HOME\orchard-demo\store"
$env:ORCHARD_KEYS = "$HOME\orchard-demo\keys"
$env:ORCHARD_KEY = "me"
$env:PATH = "$PWD\target\release;$env:PATH"
```

</details>

These names live only in this terminal. In a new terminal, set them again.

## 2. Choose a passphrase

Your key is a file. A passphrase locks it, so that a copy of the file is of no use to anyone. Type one and press Enter. Nothing shows while you type:

```sh
read -rs ORCHARD_KEY_PASSPHRASE && export ORCHARD_KEY_PASSPHRASE
```

<details>
<summary>Windows PowerShell</summary>

```powershell
$env:ORCHARD_KEY_PASSPHRASE = [Net.NetworkCredential]::new("", (Read-Host "Passphrase" -AsSecureString)).Password
```

</details>

Remember it. Nobody can open the key without it.

## 3. Five commands

They are the same in every terminal. Only a path differs: where a page says `~/`, write `$HOME/` in PowerShell.

**Make your key.** It is your signature:

```sh
orchard key make me
```

**Make a store.** It will hold the files, their history and the map of the code:

```sh
orchard init --name shop --class code
```

**Say that you work alone.** Without this rule, a change to `main` waits for the yes of a second person:

```sh
orchard rules set trusted=owner
```

**Read the project in.** This is your first signed change:

```sh
orchard read --reason "the first version"
```

```text
Landed as change c_39d455… on "main".
(+5 ~0 -0)
Masked secrets in: src/config.js
```

The sample holds a made-up password. The store keeps a mask in its place, and your own file stays as it is.

**Ask what depends on a function:**

```sh
orchard affected withTax
```

```text
If src/prices.js::withTax changes its contract, 4 piece(s) are affected:
  src/prices.js::totalPrice  over calls  1 hop(s)  100%
  src/invoice.js::invoiceText  over calls  2 hop(s)  100%
  src/checkout.js::checkout  over calls  2 hop(s)  100%
  src/api.js::postOrder  over calls  3 hop(s)  100%
```

That is the whole start. Nobody uses `withTax` in `api.js` directly, and still it is on the list, three hops away.

<!-- check: other pages go on from here -->

## 4. Change something

Open `src/prices.js` in the demo shop and give `withTax` a second input:

<!-- check: edit ~/orchard-demo/shop/src/prices.js :: withTax(price) :: withTax(price, country) -->
```js
export function withTax(price, country) {
```

Read it in, then ask what this change did to the others. `read` prints the id of the change:

```sh
orchard read --reason "tax by country"
orchard impact CHANGE-ID
```

```text
  1. src/prices.js::withTax  (function)  contract
Alerts (4):
  MUST ACT  src/prices.js::totalPrice  over calls  100%
  look at  src/invoice.js::invoiceText  over calls  100%
  look at  src/checkout.js::checkout  over calls  100%
  look at  src/api.js::postOrder  over calls  100%
```

Changed your mind? Go one step back, and bring your folder to the same state:

```sh
orchard undo
orchard checkout
```

```text
Left as it is, with the real value that the store keeps masked: src/config.js
```

`undo` moves the line back. `checkout` then writes the files. Your file with the password keeps its real value. A file that you changed and did not read in is not overwritten: `checkout` stops and tells you.

## 5. Use it on your own project

Make a real key once. It goes to the folder `.orchard/keys` in your home folder, and it uses the passphrase of this terminal:

<!-- check: folder ~/my-project from ../scion-orchard-demos/samples/shop -->
```sh
unset ORCHARD_FOLDER ORCHARD_KEYS
orchard key make me
```

Then go to your project. Put the store in a folder `.orchard` inside it, and keep that folder out of Git:

```sh
cd ~/my-project
export ORCHARD_STORE=~/my-project/.orchard
echo ".orchard/" >> .gitignore
orchard init --name my-project --class code
orchard rules set trusted=owner
orchard read --reason "the first version"
```

<details>
<summary>Windows PowerShell</summary>

Open a new terminal in the folder of this repository. Type your passphrase as in step 2. Then:

```powershell
$env:PATH = "$PWD\target\release;$env:PATH"
$env:ORCHARD_KEY = "me"
orchard key make me
cd "$HOME\my-project"
$env:ORCHARD_STORE = "$HOME\my-project\.orchard"
Add-Content -Encoding ascii .gitignore ".orchard/"
orchard init --name my-project --class code
orchard rules set trusted=owner
orchard read --reason "the first version"
```

</details>

Files that your `.gitignore` or `.orchardignore` names are left out. The first read of a large project takes a while.

**Before you rely on it,** make a spare key with `orchard key make spare`, register it with `orchard key spare spare`, and move its file to a USB stick. Make a backup now and then:

```sh
orchard backup ~/my-project-backup
```

## Questions you can ask

| Your question | Command |
| --- | --- |
| What depends on this? | `orchard affected withTax` |
| What did that change do to others? | `orchard impact CHANGE-ID` |
| Where is this in the project? | `orchard search tax` |
| What should I, or my AI, read first? | `orchard context withTax` |
| Which changes were made, by whom, and why? | `orchard history` |
| Which change wrote this line? | `orchard blame src/prices.js` |
| What does this business word mean here? | `orchard term show "active customer"`, once you [wrote it down](PLAYBOOKS.md#1-write-down-a-word) |
| May this person see this file? | `orchard access check ana --path src/prices.js` |
| Is the store still as it was signed? | `orchard verify` |

`orchard --help` lists every command.

## Next

[Let an AI work on your code, and keep the last word](USE-WITH-AI.md).
