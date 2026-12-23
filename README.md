# Per-dataset keys with threshold proxy re-encryption

A small Python prototype of how [Bio-Block](https://github.com/healthyinc/bio-block)
could replace its shared encryption key
([issue #225](https://github.com/healthyinc/bio-block/issues/225)). Each dataset gets
its own key, and a buyer can only unlock it with help from 2 of 3 proxies, which check
that the buyer has paid.

This is a learning prototype, not production code. The blockchain is simulated.

## How it works

```mermaid
sequenceDiagram
    participant S as Seller
    participant C as Chain (simulated)
    participant P as 3 proxies
    participant B as Buyer

    S->>S: Encrypt the dataset with a new data key (AES-256-GCM)
    S->>S: Lock the data key with this dataset's public key (Umbral)
    S->>P: Give each proxy one piece for this buyer
    B->>C: Pay
    B->>P: Ask for help with this dataset
    P->>C: Does this buyer have active access?
    C-->>P: Yes
    P-->>B: Each proxy returns one converted piece
    B->>B: Combine any 2 pieces, unlock the data key, decrypt
```

The proxies never see the data key or the dataset, and one proxy alone can't unlock
anything.

| File | What it does |
|---|---|
| `crypto.py` | Encrypts a dataset with its own key and locks that key |
| `proxy.py` | The proxies, the simulated chain, and the seller and buyer steps |
| `test_crypto.py`, `test_proxy.py` | Normal use, plus the attacks below |

## Run it

Needs Python 3.11.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python -m pytest -v
```

## What the tests check

| Situation | Result |
|---|---|
| Paid buyer, any one proxy offline | Opens the dataset |
| Unpaid buyer, expired lease, or revoked buyer | Refused by the proxies |
| Only one converted piece | Can't unlock |
| Someone else holding the buyer's pieces | Can't unlock |
| Changed file or swapped dataset ID | Detected and rejected |
| Paid for A, but sends the proxies B's capsule | Can't unlock B |

### Why each dataset needs its own key pair

Umbral pieces work on anything locked with the same public key, not on one dataset. If a
seller used one key pair for everything, a buyer could pay for cheap dataset A, send the
proxies dataset B's capsule, and unlock B for free. The proxies would see a valid payment
for A.

`test_shared_seller_key_would_be_unsafe` shows that attack working.
`test_paying_for_a_does_not_open_b` shows it failing when each dataset has its own key
pair, derived from one seller secret.

## Limits

- **Two dishonest proxies can ignore the payment check**, for any buyer the seller has
  already given pieces for. A higher threshold makes this harder.
- **Revoking doesn't undo past access.** A buyer who already unlocked a dataset can keep
  the data key and the data.
- **Proxies don't check who is asking.** A real one should require a signed request
  (EIP-712). A stranger's pieces are useless to them, but they could still waste a
  proxy's time.
- **Everything runs in one process.** With real networking, pieces must be verified when
  they arrive.
- **The whole dataset is encrypted in memory.** Large files need chunked encryption.

## Before using pyUmbral in Bio-Block

- **Licence:** pyUmbral is GPL-3.0 and Bio-Block is MIT, so this needs a decision first.
- **Old dependency:** the latest release (0.3.0, September 2021) requires
  `cryptography` 3.x.
- **Alternative:** [Threshold TACo](https://taco.build/) is actively developed and has a
  [TypeScript client](https://github.com/nucypher/taco-web) for the browser, but that
  client is also GPL-3.0, and using it means relying on an outside network.

## Next steps

1. Replace the simulated chain with the contract's existing `hasAccess()` check.
2. Run the proxies as separate services that accept only signed requests.
3. Do the buyer's steps in the browser.
