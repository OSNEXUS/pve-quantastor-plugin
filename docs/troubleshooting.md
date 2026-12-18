# Troubleshooting

Common errors and how to resolve them.

## `Authentication check failed ... [err=26]` from QuantaStor

QuantaStor reports err=26 whenever it processes a request whose HTTP Basic
credentials are missing, empty, or wrong. In the field this has three distinct
causes — the first was the subtle one, fixed in the build noted below:

0. **The plugin never sent the credentials at all (fixed in 0.2.1)** —
   builds before this fix authenticated via LWP's challenge-response
   (`$ua->credentials`), which only attaches the `Authorization` header if the
   appliance first issues a `401 WWW-Authenticate: Basic` challenge whose realm
   string matches exactly. Several QuantaStor versions answer an
   unauthenticated API request with an err=26 body under HTTP 200 instead of a
   401 challenge, or use a different realm string — so LWP sent no credentials
   and the appliance returned err=26 that looked exactly like a wrong password.

   The tell-tale sign: **`curl -u admin:'<pw>'` succeeds against the same
   appliance but the plugin still fails.** `curl` sends Basic auth
   preemptively; the old plugin waited for a challenge that never came. This
   build now sends Basic preemptively too, matching curl. If you can reproduce
   this, upgrade the plugin — no config change is needed. To confirm it's this
   case rather than a genuinely bad password, compare preemptive vs.
   challenge-response with curl:
   ```bash
   # Preemptive (what curl and the fixed plugin do) — expect success:
   curl -k -u admin:'<pw>' \
     "https://<api_host>:8153/qstorapi/storagePoolGet?storagePool=<pool>"

   # Challenge-response (what the OLD plugin did) — if this err=26's while the
   # line above succeeds, you hit exactly this bug:
   curl -k --anyauth -u admin:'<pw>' \
     "https://<api_host>:8153/qstorapi/storagePoolGet?storagePool=<pool>"

   # Inspect what (if any) auth challenge the appliance issues:
   curl -k -sD - -o /dev/null \
     "https://<api_host>:8153/qstorapi/storagePoolGet?storagePool=<pool>" \
     | grep -i www-authenticate    # empty output = no challenge issued
   ```

1. **The `.pw` file is missing on the local node** — builds before 0.2.0
   silently ship an empty password in this case. Check:
   ```bash
   ls -la /etc/pve/priv/storage/<storeid>.pw
   ```
   If absent or 0 bytes, write it manually:
   ```bash
   umask 077
   echo '<password>' > /etc/pve/priv/storage/<storeid>.pw
   chmod 0600 /etc/pve/priv/storage/<storeid>.pw
   ```
   pmxcfs will replicate it to the rest of the cluster within seconds.

2. **The credentials really are wrong** — verify with `curl` directly,
   which bypasses the plugin entirely:
   ```bash
   curl -k -u admin:'<password>' \
     "https://<api_host>:8153/qstorapi/storagePoolGet?storagePool=<pool>"
   ```
   If `curl` also returns err=26, fix the password in QuantaStor's UI then
   re-write `<storeid>.pw` on the PVE node.

3. **Special characters in the password got mangled** — if the password
   contains shell metacharacters (`$`, `!`, backticks) and you used
   `pvesm add` without single-quoting it, the shell may have expanded or
   eaten parts of it. Re-set with `pvesm set <storeid> -password '<pw>'`
   (single-quoted) and try again.

## `Failed to delete storage volume ... [err=493]` on destroy or snapshot delete

QuantaStor raised `OSN_ERR_DELETE_ZVOL_FAILED`: the backing ZFS volume was
busy when the appliance tried to destroy it.

**Appliance builds carrying the server-side fix eliminate all known causes** —
the stale NVMeoF export left by volume renames (the template-conversion
wedge), the ~5-minute undeletable-fresh-snapshot
window (a udev watch race, plus snapshots no longer auto-export at creation),
and the boot-time nvmet serial error. On such builds a persistent err=493 is
unexpected — capture `/var/log/qs/qs_service.log` around the failure and file
a ticket.

On **older appliance builds**:

1. **Brief post-teardown window:** the zvol can stay busy for a few seconds
   after iSCSI target teardown. The plugin already rides this out
   (`free_image` retries, and falls back to per-snapshot deletion if a cascade
   delete partially completed). If a destroy still fails, simply retry it.
2. **Fresh-snapshot window (~5 minutes):** deleting a snapshot within a few
   minutes of creating it is refused while the zvol is busy. The plugin
   retries `pct delsnapshot` / `qm delsnapshot` through this for about three
   minutes (the task log shows each attempt) before giving up. If it still
   fails, the guest is left locked — unlock with `pct unlock <ctid>` (or
   `qm unlock <vmid>`) and retry after a few minutes.
3. **Persistent — stale NVMeoF export after a rename** (`qm template` /
   `pct template` renames `vm-* -> base-*`): the nvmet subsystem keeps the OLD
   name, teardown never finds it, and its namespace holds the zvol open
   indefinitely. Confirm and clear on the appliance (the subsystem is named
   after the volume's *original* name):

   ```bash
   grep -H <volume-guid> /sys/kernel/config/nvmet/subsystems/*/namespaces/*/device_path
   SUBNAME=<matching subsystem nqn>
   rm -f /sys/kernel/config/nvmet/ports/*/subsystems/$SUBNAME
   SUB=/sys/kernel/config/nvmet/subsystems/$SUBNAME
   echo 0 > $SUB/namespaces/1/enable; rmdir $SUB/namespaces/1 $SUB
   ```

   then retry the delete. No reboot required. Upgrading the appliance is the
   real fix.

## Container fails to start: `run_buffer: ... Script exited with status 255` / `Failed to run lxc.hook.pre-start`

If a container on QuantaStor storage fails to start with only this opaque lxc
error, check that the storage still advertises the `Container` content type —
PVE's pre-start hook refuses to start a CT whose rootfs storage lacks
`rootdir`, and lxc swallows the real error message. This happens when someone
edits the storage's Content setting after containers were created on it:

```bash
pvesm set <storeid> --content images,rootdir
```

The iSCSI login and filesystem underneath are typically fine; re-adding the
content type and starting again is sufficient.

## `QuantaStor: no password configured for storage 'X' on node 'Y'`

Surfaced by 0.2.0 and later in exactly the situation
that used to produce err=26 above. The message names the storeid, the node,
the expected file path, and the `pvesm set` remediation command — follow it
verbatim.

## `Plugin "..." is implementing an older storage API, an upgrade is recommended`

Informational warning from every PVE daemon's plugin scan. It appears only on a
PVE release newer than the plugin has been tested against (storage `APIVER`
above 16). On PVE 9.3 it is expected with this release and can be ignored.
On PVE 9.2 it means the node runs a plugin release older than 1.2.0;
upgrade the plugin. See
[Known limitations](limitations.md#older-storage-api-warning-on-newer-pve-releases).

## `Error loading storage plugin: implements an API version newer than current (N > M)`

Hard-block — the plugin's declared API version is higher than your PVE
version supports, so PVE refuses to load it. The storage type `quantastor`
will not appear in `pvesm` or the UI. Resolution:

- **For 9.1.x customers**: ensure you are on plugin 0.2.0 or
  later (where `api()` was reverted from 14 back to 13).
- **For 8.4.0 customers**: not supported by this plugin (the archived
  patch-based alpha, GitHub tag `v0.1-alpha`, was the last to target 8.4).

## `QuantaStor API error in '...': TypeNotFound(Type not found: ...)`

Symptom: a storage operation or `pvesm list` fails now and then with, for
example, `TypeNotFound(Type not found: ipAddress)` or
`TypeNotFound(Type not found: freeSpace)`; the same command works when run
again.

Cause: the REST service on some QuantaStor releases fails a few concurrent
requests with this error. Every Proxmox node polls the appliance, so a busy
cluster, or several clusters on one appliance, sends concurrent requests all
the time.

The plugin retries read requests that fail this way (up to three attempts, a
`retrying` warning in the journal for each). It does not retry changes such as
creating or deleting a volume, because a failed change may still have been
applied: run the Proxmox operation again. If the error persists, contact
OSNEXUS support.

## `activate_volume: '...' did not attach although QuantaStor lists this node's ACL`

Symptom: the journal shows a line starting with this text during a guest
start, migration or backup. What follows it says what the plugin did.

Cause: QuantaStor lists this node's access to the volume, but the attach
failed. The plugin normally skips adding access the node already has, because
every ACL change pauses I/O on the whole target.

- `...; re-adding the ACL and retrying once: <error>`: the target refused the
  node's login, or the login worked and no LUN appeared. The plugin adds the
  ACL again once, which pushes the target configuration again, and retries. If
  the guest started, no action is needed.
- `...; not re-adding it: already repaired within 600s`: the same volume already
  needed this repair in the last 10 minutes on this node, and the start failed.
  Check the volume's assignments on QuantaStor (Storage Volume → Assign/Unassign),
  unassign and assign this node's host again, then retry. To allow the automatic
  repair again sooner, delete `/run/pve-storage-quantastor/acl-repair-<volume UUID>`
  on the node.
- `...; not re-adding it: another volume on this storage was repaired within 60s`:
  several volumes failed at once. The plugin repairs one volume per storage per
  minute, so a fault that refuses every volume pauses the target once rather
  than once per volume. Retry after a minute; if many volumes keep failing,
  check the appliance (target configuration, CHAP, host entries) rather than
  the individual volumes.
- `...; not re-adding it: the iSCSI portal did not answer`: `iscsiadm` reported
  a missing node record (exit code 21) and the portal did not accept a TCP
  connection, so this is a network problem, not a refusal. Check the path to
  the iSCSI portal.
- `...; not re-adding it: not a refusal by the target` (logged at info level):
  a network or `iscsid` failure, for example `iscsiadm` exit code 8 (login
  timeout). An ACL change cannot fix it and would pause the target.

Only one process repairs a volume at a time, but on storage without multipath
the logout before the retry can drop a session that another process on the same
node has just opened to the same volume. Retry that guest's start if it fails.

## Storage shows `active` on some nodes, `inactive` on others

If the inactive node prints the "no password configured" error, follow that
message. If it prints `[err=26]`, manually backfill the `.pw` file as in
**err=26** above. If it prints a network/SSL error, the inactive node
cannot reach `api_host:8153` — check firewall/routing, not the plugin.

## FC storage inactive after an upgrade

If the journal says `split across multiple QuantaStor hosts`, this node's
HBA ports belong to different QuantaStor host entries.
In 1.2.1, activation could succeed and a volume could be deleted despite
the split. An extra WWPN registered on another host now causes an activation
error rather than just a warning. `free_image` also refuses deletion when
it detects a host ownership conflict.

While this storage is inactive on the affected node, guest starts, migrations
into the node and backups (`vzdump`) that need the storage fail. The failed
activation does not interrupt I/O for running guests.

Compare the WWPNs in `/sys/class/fc_host/host*/port_name` on the node with
both host entries. Confirm which host should keep the node's ports before
removing **only the misplaced WWPN** from the other host:

```bash
qs host-initiator-list --host=<correct-host>
qs host-initiator-list --host=<other-host>
qs host-initiator-remove --host=<other-host> --iqn=<misplaced-wwpn>
```

The next activation adds the WWPN to the host that still holds the node's
other port. Run `pvesm status` on the node and check the host lists again.
If all the ports belong to one host and the node was renamed, use
`qs host-modify` as described below instead.

If the error says `non-local WWPN`, an administrator-named host lists a
port that the node cannot currently see in sysfs. It may belong to another
server, or to an offline or replaced HBA on this node. Compare
`qs host-initiator-list` with the node's HBA inventory. Restore an offline
port, or remove a confirmed stale WWPN and register its replacement. Keep
each node's ports on a separate host: an ACL grants access to every
initiator on that host.

## Storage only works on one cluster at a time

Symptom: two Proxmox clusters, or two nodes, use the same QuantaStor appliance.
Only one of them can reach the storage at a time, and shutting one down makes
the other work. Guests may also see I/O errors or stalls whenever the other
side starts a VM or stops one.

Cause: the nodes share an iSCSI initiator name. That usually happens when they
were cloned from the same template. The plugin registers each node with
QuantaStor by its initiator name, so QuantaStor sees both nodes as one host.
Their iSCSI sessions to the same volume can knock each other off. When the
initiator belongs to another node's `-pve` host, stopping a guest now leaves
that host's ACL in place. Proxmox already refused deletes in this case in
1.2.1: `vdisk_free` calls `activate_storage` before `free_image`.

The plugin refuses to activate the storage on a node whose initiator name is
already registered under another node's name, so `pvesm status` shows the
storage inactive there and the journal shows:

```
QuantaStor storage '<storage>': this node's iSCSI initiator name <iqn> is already
registered on QuantaStor as host '<other node>-pve', not '<this node>-pve'. ...
```

If the two names belong to the same node because it was renamed, rename the
host entry on QuantaStor instead and the storage activates again:

```bash
qs host-modify --host=<old node>-pve --hostname=<this node>-pve
```

Host entries whose names do not end in `-pve` were created or renamed by an
administrator. The plugin skips the hostname check for these entries but
still checks [FC port ownership](#fc-storage-inactive-after-an-upgrade).

A second cause gives the same symptom without any message: nodes in different
clusters with the same hostname. Both register as `<hostname>-pve`, and
QuantaStor adds the second node's initiator name to the first node's host
entry, so the two nodes share one host. To check, list the initiator names of
each node's host entry on QuantaStor; more than one means it is shared:

```bash
qs host-initiator-list --host=<hostname>-pve
```

The fix is a unique hostname for one of the nodes (see the Proxmox
documentation on renaming a node). The storage then stays inactive on the
renamed node, and its error message ends with the command that removes its
initiator name from the shared entry:

```bash
qs host-initiator-remove --host=<old hostname>-pve --iqn=<renamed node's iqn>
```

Run it, then `pvesm status` on the renamed node registers it under its new
name. Do not rename the shared entry instead: it still belongs to the other
node.

Check every node of every cluster:

```bash
cat /etc/iscsi/initiatorname.iscsi
```

On QuantaStor, `qs host-list` shows one host per initiator name. If a node is
missing from that list, it is sharing another node's initiator name.

Fix: give every node except one a new, unique name. Do it one node at a time,
on a node that has no running guests using this storage (migrate them off
first), because restarting `iscsid` drops the node's iSCSI sessions:

```bash
echo "InitiatorName=$(iscsi-iname)" > /etc/iscsi/initiatorname.iscsi
systemctl restart iscsid
pvesm status    # re-registers the node with QuantaStor under its new name
```

Run `qs host-list` again on QuantaStor and confirm each node now has its own
host entry.

## Backup fails with `job failed with err -61 - No data available` after a rollback

Symptom: after rolling a VM back to a snapshot taken before the disk was
resized, the guest sees the larger size, and `vzdump` fails with `err -61`.
The node's kernel log shows `Medium Error` / `Unrecovered read error` for the
disk.

Cause: plugin releases before 1.2.0 rolled back while the volume had no host
assigned, and QuantaStor then kept the iSCSI LUN at the size it had before the
rollback, larger than the volume itself. 1.2.0 assigns the node first, so the
LUN gets the right size.

Fix for a disk that is already affected: grow it, which makes QuantaStor
resync the LUN size, for example `qm resize <vmid> <disk> +1G`.

## A `qm move-disk` or VM migration to another cluster node fails

**First, verify the plugin is loaded on the destination:**

```bash
# On the destination node
pvesm status
ls -la /etc/pve/priv/storage/<storeid>.pw
journalctl -u pvedaemon --since '5 min ago' | grep -i quantastor
```

Common causes:

- **Plugin not installed on destination** — install the `.deb` on every cluster
  node and restart `pvedaemon pveproxy pvestatd`.
- **Missing `.pw` file** — the file lives in `/etc/pve/priv/` (pmxcfs), which
  replicates automatically. If a node is offline when the storage is added it
  may miss the file; backfill with `pvesm set <storeid> --password <pass>` from
  any node.
- **QEMU version skew** — if the source node runs a newer QEMU the default
  machine type (e.g. `pc-q35-11.0`) may be too new for the destination. Pin
  the VM's machine type: `qm set <vmid> --machine pc-q35-10.1` (or whichever
  version matches the older node). Check with `qemu-system-x86_64 --version`
  on both nodes.
- **Storage `shared` flag not set** — PVE's migration scanner classifies the
  storage as local if `shared=0` and blocks migration. Run
  `pvesm set <storeid> --shared 1` or re-add the storage via the UI.
