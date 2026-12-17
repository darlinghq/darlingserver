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

## Binding the first isolated check-in

The isolated server constructor can take a one-shot `FirstCheckin` armed by the supervisor with the prepared startup receipt, the expected loader architecture, its own parked child PID, and the composed guest's kernel root descriptor. The supervisor must enter that root and switch the child to its assigned host credentials before releasing the loader. The root must expose the exact approved Data mount at `private/var/db/darling/container-data/Data`. It must exclude the host root, the ordinary `Volumes/SystemRoot` alias and `usr/libexec/shellspawn`.

The server verifies a live direct child by pidfd and checks the child's PID and mount namespaces and kernel root. The first accepted packet must be a main-thread check-in for guest PID 1 with matching kernel-supplied host PID, UID and GID. It carries no descriptors or lifetime pipe. The server installs the launch requirement and its own duplicate of the sealed executable before replying. The binding is one-shot and tied to the exact process registry identity. The launch-image RPC accepts only the same file object and the approved slice. This single-process mode rejects exec checkout and requests from other PIDs.

The ordinary server constructor does not arm a gate. The one-shot preparation command does not start a server or a guest. Connecting an administrator launch command to the isolated constructor still requires the supervisor to compose the restricted root, park its own child, and give the trusted loader the verified executable through an explicitly reserved descriptor. That loader must send the initial check-in without the normal lifetime pipe and use the exact sealed descriptor for its existing launch-registration and mapping path. It must not produce a second anonymous copy of that snapshot. There is no ContainerManager grant associated with a check-in. The requested Darwin user identity remains a property of the protected enrollment, independent of the task's mutable UID/GID RPC fields.

The privileged enrollment fixture checks the gate with two genuine Linux kernel identities. The supervisor uses a dedicated-UID test child in a new PID namespace and reads its credentials from the kernel. The fixture rejects a child that still inherits the host root, a canonical host-root alias, unrestricted shellspawn, wrong process and thread identities, and a dead child. The isolated test uses an owned host-native bootstrap fixture and does not execute the Mach-O. The normal dispatch regression verifies that a rejected check-in never registers a process or thread.
