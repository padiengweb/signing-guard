# Signing Guard: check the wallet page before releasing a signature

In February 2025 attackers changed the web page that the crypto exchange Bybit used to approve transfers. Staff saw a routine transfer, signed something else, and lost about $1.5 billion ([NCC Group's analysis](https://www.nccgroup.com/research/in-depth-technical-analysis-of-the-bybit-hack/)). The page came from the real wallet provider, so looking at it carefully would not have helped.

Signing Guard holds the signing key. The page can ask for a signature but cannot reach the key, and the guard refuses unless **three things** hold:

```
wallet page --asks--> guard --+-- 1. Is the trusted original genuine?     encrypted partition + reviewer's signature
                              +-- 2. Is the code in the browser the same?  every page, script and style
                              +-- 3. Does the transaction match the screen, and is it allowed?
                              |
                              +--> all three pass: sign the exact transaction that was checked
                              +--> anything else: no signature
```

Open `docs/index.html` to watch the theft happen, then watch the guard stop it. No setup is needed.

This is a learning project with made-up companies and practice keys. **Do not use it with real funds.**

## How each check works

**1. The original.** The approved page is on its own LUKS2-encrypted partition. The guard opens it read-only, copies the original into memory and locks it again. Encryption hides the original but does not prove that nobody changed it, so a reviewer also signs it with a key that is never kept on the guard's computer. The rules (approved recipients, limit) are covered by the same signature. Once a newer version has been used, an older signed one is refused until the guard restarts.

**2. The code.** Downloading the site again to check it is not enough, because an attacker can send the bad code to one customer only. The guard starts Chrome itself and uses the browser's debugging connection, which reports each script as Chrome compiles it, including code that is added later and code that deletes itself. Anything not in the original is refused. The guard does not try to judge whether a change looks harmful.

**3. The transaction.** The guard decodes the request itself. It allows only a plain transfer, to an approved recipient, under the limit, for the address and amount on the screen. It blocks `delegatecall`, the feature used against Bybit, which lets outside code run as if it were the wallet. It then signs its own checked copy, so the page cannot change anything afterwards.

## Results

Eight situations, each run in a real browser with the original on an encrypted partition:

| Situation | Stopped by | Signature |
|---|---|---|
| Normal transfer | | Released |
| Hidden code, as at Bybit | Code and transaction | Refused |
| Only this victim gets the bad code | Code and transaction | Refused |
| Code that erases itself | Code and transaction | Refused |
| The trusted original is swapped too | Reviewer's signature | Refused |
| Clean code, changed address | Transaction | Refused |
| Harmless update, not reviewed yet | Code | Refused |
| **A scammer already on the approved list** | Nothing | **Released, wrongly** |

With the hidden code, the screen before signing was identical to the clean one, byte for byte. I wrote the attacks and the guard together, so this shows how it behaves. It is not a detection rate.

## What it cannot do

- It trusts the approved list. If staff are tricked into approving a scammer, it signs.
- It trusts the review. If bad code is reviewed and signed as the original, only the transaction check is left.
- It refuses every update until someone reviews it. That is a real cost with a provider that updates often.
- If the computer running the guard is taken over, so is the guard. It belongs on a machine used for nothing else.
- It reads the text on the page, not the pixels. Styling slipped in through page data could cover that text. The approved list and limit still apply.
- The partition's key is a file on the same computer, so encryption protects a stolen or switched-off disk, not a hacked running one. Tying it to a TPM security chip would be better.
- Opening the partition needs admin rights, and here the browser then runs with them too, with Chrome's sandbox off. A real setup would split them: a small admin helper reads the partition, and everything else runs as an ordinary user.
- The signing key is held in memory. A real setup would use a hardware wallet or a hardware security module (HSM).

## Run it

Python 3.11+ and Chrome or Chromium.

```
pip install -r requirements.txt && playwright install chromium
python -m lab                        # all eight situations
python -m lab hidden-code --show     # a real window: press Approve yourself, then close it
```

To use an installed Chrome, set `GUARD_CHROME` to its path. These commands keep the original in a plain folder. On Linux, with admin rights, use an encrypted partition instead:

```
python -m lab sign-original original
sudo scripts/make_vault.sh /dev/sdX2 vault.key original     # an EMPTY partition; it refuses a used one
sudo python -m lab hidden-code --partition /dev/sdX2 --key-file vault.key --reviewer original.reviewer.pem
```

```
pip install -r requirements-dev.txt && python -m pytest     # 54 tests; 8 need Linux admin rights
scripts/partition_test_vm.sh KERNEL_FOLDER                  # runs those 8 in a virtual machine
```

## Code

| File | Job |
|---|---|
| `guard/guard.py` | Holds the key and makes the decision |
| `guard/original.py`, `guard/vault.py` | Sign and verify the original; open and lock the partition |
| `guard/browser.py`, `guard/session.py` | Start Chrome and read what it is really running |
| `guard/code_check.py` | Compare that with the original |
| `guard/transaction.py` | Decode, explain and check the transaction |
| `lab/` | The made-up wallet site and the attacks on it |
