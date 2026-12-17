# Checking an administrator-owned container enrollment

The host administrator can run the enrollment checker with an existing record name.

```sh
sudo darlingserver --check-container-enrollment org.example.app
```

The checker reads the fixed host directory `/etc/darling/container-enrollments`. Each directory leading to that directory, the records directory, and the bundle path must be owned by root and exclude group and other writes. The record and executable must be protected regular files. Symlinks and dot path components are refused. The checker opens and holds the approved descriptors during verification.

For the ordinary application identified as `org.example.app`, the administrator provisions these relative entries under the enrollment root.

| Entry | Contents |
| --- | --- |
| `records/org.example.app` | Root-owned enrollment record |
| `apps/org.example.app.app` | Approved root-owned bundle with its executable inside `Contents/MacOS` |
| `data/org.example.app` | Directory with mode 0700 owned by the assigned host UID and GID |

The v1 record contains these ordered fields. The CodeDirectory hash below is a placeholder for the independently approved 20-byte hash of the exact selected image.

```text
version=1
uid=61010
gid=61011
guest_uid=501
slice_offset=0
cdhash=0000000000000000000000000000000000000000
executable=Contents/MacOS/App
```

The host IDs must be absent from the host account and group databases and unique across the registry. Administrators reserve the numeric IDs for the intended future supervisor. The guest UID is independent of those host isolation credentials. The offset is zero for a thin Mach-O and is the byte offset of the approved slice in a universal Mach-O. The executable's validated signing identifier must match the record name exactly.

The reader checks the signature and covered file bytes through the existing code-signing verifier, with unchanged platform trust. The management command validates the stored enrollment record for use by a separate launch supervisor. The isolated supervisor must later establish the Data mount, reserve the credential assignment across concurrent launches, and bind the actual live task to the verified sealed code. Its storage and executable must come from the reader's checked descriptors. The administrator must also verify that host processes outside the registry leave the assigned numeric identities available.

Run the fixture with two independently signed, owned thin Mach-O executables sharing a signing identifier.

```sh
tests/run-container-enrollment.sh ./owner ./alternate unprivileged
tests/run-container-enrollment.sh ./owner ./alternate single-mapped-uid
tests/run-container-enrollment.sh ./owner ./alternate privileged
```

The single-mapped-UID run checks path and code admission in a disposable local namespace. The privileged run uses its own mount and PID namespaces and a temporary directory under `/run`. It also checks successful registry loading with matching protected Data credentials, descriptor identity after replacement, and rejection of altered ownership or permissions. It uses reserved numeric identities for the test.

## Preparing an isolated startup handoff

The administrator can also verify the pre-ready handoff with the same existing record.

```sh
sudo darlingserver --prepare-container-enrollment org.example.app
```

This one-shot command accepts only the record identifier under the fixed host configuration directory. It clears inherited environment and extra descriptors before opening enrollment state. It copies the independently approved Mach-O to a sealed descriptor and checks the signing identifier and CDHash through Darlingserver's actual process launch verifier. No trust-store membership is added. Only after applying the real Data mount in the new private namespace does the internal handoff contain both the sealed executable and the checked Data descriptor. The command uses a disposable mount anchor, cleans it before returning, and emits no executable or Data descriptors. It starts no guest processes or ContainerManager service.

The remaining production handoff consumes this object after the restricted guest tree has been composed. The administrator's supervisor must fork the one approved loader, own a live host process handle, and keep it blocked until the server has registered the enrollment for that process. The new server path must consume the requirement at the first matching credential-authenticated Checkin, before replying. The trusted loader must verify and map the same sealed executable descriptor. Guest-supplied launch requirements and identifiers must remain independent of this host authority. The isolated path must omit the unrestricted shellspawn job and host-root aliases. No ordinary startup code accepts a prepared enrollment or bypasses its current bootstrap.
