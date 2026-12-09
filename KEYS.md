# Keys

Only the key declared in the chain at the time counts. File seq 1 is the declaration.

| From seq | Fingerprint | Algorithm | Valid from (UTC) | Replaces |
|---|---|---|---|---|
| 1 | `SHA256:iqFv7X3BuFzxM7X0I7plAIryuvvSH6P/ia3Y4wvzarM` | ssh-ed25519 | `2026-12-08T23:46:16Z` | none |

To check a file by hand:

    ssh-keygen -Y verify -f allowed_signers -I tracklab -n tracklab-card -s <file>.sig < <file>
