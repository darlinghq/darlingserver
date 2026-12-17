# Private application Data mount

The internal mount primitive is intended for the host administrator's isolated boot process. It accepts a checked enrollment from the host enrollment reader. It checks the Data descriptor and its assigned numeric owner again before cloning the filesystem view. The supervisor must assign distinct host identities across records, clear supplementary groups, and isolate the guest's ingress.

The supervisor calls `PrivateMountNamespace::enter` before composing the guest filesystem. At this point the protected Data descriptor still belongs to the supervisor's original mount namespace. The helper clones the protected directory as a detached tree, applies private propagation and the nosuid, nodev and noexec attributes, and enters a new private mount namespace. It accepts only a privileged supervisor with full host UID and GID mappings. The ordinary startup path remains independent of this primitive. [Linux detached mounts](https://man7.org/linux/man-pages/man2/open_tree.2.html), [Linux mount attributes](https://man7.org/linux/man-pages/man2/mount_setattr.2.html).

After composing the guest filesystem, the supervisor obtains a protected, root-owned anchor in the new namespace. The anchor must be traversable by the assigned credentials and exclude group and other writes. The supervisor creates an empty, root-owned mode-0700 child named Data. The helper checks membership of both descriptors against the current mount namespace and attaches the tree using descriptor-based movement. A supplied symlink, an inherited anchor from the outside namespace, an existing nonempty directory, and a second attach are refused. A failed operation during boot requires stopping the worker before readiness. [Linux mount attachment](https://man7.org/linux/man-pages/man2/move_mount.2.html).

The first normal integration belongs in Darlingserver's boot child. Replace its namespace setup only for an explicitly authenticated host-supervisor request. Attach Data after the merged guest filesystem descriptor is available, before the ready byte and before starting launchd. That path still needs a protected mount anchor and an immutable bootstrap launch specification. It must keep unrestricted shellspawn and host-root aliases outside the isolated guest, reserve the credential assignments, and bind the actual signed Mach-O task at its verified exec generation. ContainerManager results remain pending that admission path.

## Owned host fixture

```sh
tests/run-container-data-mount.sh unprivileged
tests/run-container-data-mount.sh rootless
tests/run-container-data-mount.sh privileged
```

The first two runs check that a normal caller and the root of a single-UID user namespace cannot enter this mode. The privileged run builds the actual mount component and tests it in ephemeral mount and PID namespaces. Its temporary numeric IDs must be absent from the host account and group databases. Each worker verifies source ownership, isolation of mount propagation, attachment from retained descriptors, and read access under its assigned credentials. Both workers stay live while each attempts the other worker's backing path and process-root view. The supervisor deletes its temporary directory after the workers exit. The fixture makes no account or installation changes.
