# The audit token names the sender's IDs

Runs against an installed Darling, with `tests/audit-token-ids.c` built for Darling and given by path:

```sh
DPREFIX=~/.darling PROGRAM=/path/in/the/prefix/audit-token-ids tests/audit-token-ids.sh   # DPREFIX defaults to ~/.darling
```

The program sends a message to itself, receives it with an audit trailer and compares the token's fields with its
own IDs: the effective user and group IDs (fields 1 and 2), the real user and group IDs (3 and 4) and the process ID
(5). These are the fields that `audit_token_to_euid()`, `audit_token_to_egid()`, `audit_token_to_ruid()`,
`audit_token_to_rgid()` and `audit_token_to_pid()` read.

Without the fix the real IDs were 0 in every process, so a receiver that checked them took every sender for root.
The program passes on macOS 26.7.3 as well.
