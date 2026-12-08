# Keys

Only the key declared in the chain at the time counts. File seq 1 is the declaration.

| From seq | Fingerprint | Algorithm | Valid from (UTC) | Replaces |
|---|---|---|---|---|
| 1 | `<set at the key ceremony>` | ssh-ed25519 | `<set at the key ceremony>` | none |

To check a file by hand:

    ssh-keygen -Y verify -f allowed_signers -I tracklab -n tracklab-card -s <file>.sig < <file>
