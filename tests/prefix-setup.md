# Root-mode prefix setup

Host-only test, no darlingserver build and no root needed. From the repository root:

```sh
tests/run-host.sh prefix_setup [source-root]
```

It compiles the unchanged `src/prefix-setup.cpp` and runs it as the current user in a private
temporary directory. It checks:

- which paths may be written into an overlayfs or fuse-overlayfs mount option string: absolute
  paths without ',', ':', '\' or control characters;
- how a prefix path splits into the directory holding it and its name (for `<prefix>.workdir`);
- which prefix, work and private root directories are accepted, by owner and mode;
- the directory mirroring done at prefix creation: missing directories are created with the lower
  mode (a read-only one after its subdirectories), and a symbolic link planted in the upper tree
  where the lower tree has a directory is not followed;
- a directory of the prefix that the user cannot write to (the guest's root took it over) is left alone by the mirroring:
  a missing directory below it is not created and nothing is reported, while missing directories elsewhere are still created;
- the opaque mark overlayfs gives a directory made where the image had none: it is removed, at any depth,
  where the image has a directory now, kept elsewhere, and links are not followed (the test uses a mark in
  the `user` namespace and reports SKIP without user extended attributes);
- the files of `/private/etc` that are changed in place (`hosts`, `shells`): the prefix gets the user's own copy,
  one it already has is kept, and links are not followed;
- the copy mode: new, older, newer and same-time files and links, entries of another kind, and
  symbolic links and a hard link planted in the upper tree that lead out of it. Nothing outside
  the upper tree may change, a file with another hard link is not changed, and a set-group-ID bit is
  kept only on a file the copy created itself, never on existing contents with a matching time.
- the stale-link case: a link an older install left (to the host's copy of the same path) where the lower
  tree now has a directory is replaced by it; any other link, whatever its time, is kept and not followed;
- the fill mode used for the user template: only missing entries are created, existing files, links
  and changes are never replaced, and links are not followed;
- an ordinary copy fills new nested read-only directories before applying their final
  permissions. Unreadable directories retain their lower mode even when copied empty;
- a repeated ordinary copy skips unreadable source directories and copies readable siblings,
  while an inaccessible destination still fails when its source is readable;
- an ordinary copy preserves regular-file hard links on a best-effort basis across subdirectories for files
  newly copied together. Writes through one name reach its peers after a refresh,
  leaving the installation and newer user files independent. Already split copies
  are never joined from their contents or timestamps. Unsupported links and groups
  beyond the bounded descriptor cache are copied independently. Incomplete groups
  with peers outside the copied tree do not exhaust a small descriptor limit;
- where the destination supports `O_TMPFILE`, terminating an ordinary copier, or one
  that only adds what is missing, after one byte leaves no partial file at the final name. A retry installs the complete
  contents, mode and timestamp. This case reports SKIP on filesystems without
  unnamed temporary files, where the existing exclusive-create behavior remains;
- reading the user's directories from an xdg-user-dirs `user-dirs.dirs` file: `$HOME` expansion,
  absolute paths, escapes, comments, the last line winning, and lines that are not a plain quoted
  value being ignored; and xdg-user-dir's fallback when the file or the entry is missing
  (`$HOME`, `$HOME/Desktop` for the desktop).

The copy and mirror cases fail against the old path-based copy (`copyAndSetAttributes`): it gave
the set-group-ID bit to the user's own file and changed the mode of the hard-linked file outside.

Not covered: the mounts, the descriptor-based mount targets and the id switching, which need root;
and changes made to the upper tree while a walk runs, which a single-threaded test cannot time.
