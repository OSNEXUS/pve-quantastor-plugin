# Fibre Channel

The plugin can attach QuantaStor volumes over Fibre Channel instead of iSCSI.
Volumes are still created, snapshotted, cloned and resized through the
QuantaStor REST API; only the step that connects a volume to the Proxmox node
changes. Choose the transport when you add the storage. It cannot be changed
afterwards, and a pool should not get a second entry with the other transport
(see [One storage entry per pool within a cluster](limitations.md#one-storage-entry-per-pool-within-a-cluster)).

## Requirements

- **QuantaStor:** FC target ports enabled on the appliance (QuantaStor's FC
  target driver supports QLogic HBAs). For an HA storage pool, both controllers
  need target ports, because the pool's standby controller also presents each
  LUN.
- **Every Proxmox node** that uses the storage needs an FC HBA. A node without
  one fails to activate the storage with `FCManager: no Fibre Channel HBA found`.
- **Zoning:** zone every HBA port of every Proxmox node to every QuantaStor
  target port that serves the pool, on both controllers of an HA pair. The plugin
  cannot see or change zoning.
- **multipath-tools:** installed with the package. FC volumes always use a
  device-mapper multipath map, whatever the storage's `multipath` setting.

Nothing needs to be created on QuantaStor beforehand. When the storage is first
activated on a node, the plugin registers the node as a QuantaStor host with all
of its HBA port names (WWPNs), so one access grant covers every path. If a host
already holds one of the node's WWPNs, the plugin can reuse it. If the ports
belong to different hosts or an administrator-named host also contains another
node's FC ports, [correct the registration](troubleshooting.md#fc-storage-inactive-after-an-upgrade).

## Adding the storage

Use the same options as for iSCSI, plus `--transport fc`:

```bash
pvesm add quantastor qs-fc \
  --api_host <failover group VIF or appliance IP> \
  --username admin \
  --password '<password>' \
  --pool_id <pool-name-or-uuid> \
  --content images,rootdir \
  --transport fc
```

In the web UI, choose **Fibre Channel** in the *Transport* field under the
advanced options of the Add dialog. `--portal` and `--multipath` are not used
with FC. For an HA storage pool, point `--api_host` at the failover group's
virtual interface (see [QuantaStor HA storage pools](configuration.md#quantastor-ha-storage-pools)).

## How a volume is attached

When a guest starts, the plugin:

1. grants this node's QuantaStor host access to the volume;
2. rescans the node's HBAs if the LUN is not visible yet;
3. builds the multipath map and waits up to 30 seconds for paths to join it,
   rescanning while the standby controller applies the ACL;
4. gives the guest `/dev/disk/by-id/dm-uuid-mpath-<wwid>`.

A reachable target may not present the LUN yet, even if it already serves
other volumes. The plugin rescans at five-second intervals and once more
near the deadline if time permits. Empty ports and ports whose LUNs cannot
yet be identified count as candidates. Ports already blocked at entry and
offline LUNs do not extend the wait. If a reachable port becomes blocked
during discovery, the plugin keeps waiting for it to recover. If no targets
are visible but the map has a running path, the plugin warns and returns
immediately. Activation fails without a running path for this WWID.

A second QuantaStor pair or an empty zoned target can add up to `max_wait`
(30 seconds by default) **per disk** on a cold start. A future change could
use `fcPortList` from QuantaStor's `storagePoolPortalEnum` to identify the
pool's exact target ports.

The plugin records a short map under `/run/pve-storage-quantastor` only
after at least one successful HBA rescan during map discovery. It must also
be able to read the map's `diskseq` and account for the missing paths.
If blocked ports or offline LUNs explain the short map before the first
rescan, the plugin saves no record.
An unchanged record triggers one rescan and rebuild on reactivation. If
all HBA scans fail, the plugin retries and does not save the failed repair.
A change in map identity, running path count, port state or LUN presentation
requires fresh discovery. Cloning and template conversion wait only for the
first running path and save no record.

The LUN is found by its WWID, which the plugin derives from the volume's
QuantaStor device identifier, so LUN numbers do not matter. Stopping the guest
flushes the map, removes the SCSI devices and revokes access. An online resize
rescans every path and grows the map.

On an HA pair the owner controller's paths are active and the standby
controller's paths are on standby. multipath-tools detects this (ALUA) and
groups the paths itself. The packaged device section needs no change for
FC with the default IDs. With [custom SCST IDs](multipath.md), add a
matching device section or settings such as `no_path_retry` will not apply.
A healthy map looks like this:

```
# multipath -ll
36200000093c105f26eec36319c9307ff dm-6 OSNEXUS,QUANTASTOR
size=1.0G features='1 queue_if_no_path' hwhandler='1 alua' wp=rw
|-+- policy='service-time 0' prio=50 status=active
| |- 1:0:2:64 sdg 8:96  active ready running
| `- 1:0:3:64 sdh 8:112 active ready running
`-+- policy='service-time 0' prio=1 status=enabled
  |- 1:0:0:64 sdi 8:128 active ghost running
  `- 1:0:1:64 sdj 8:144 active ghost running
```

`ghost` marks the standby paths. During a QuantaStor HA pool failover the
groups swap and guest I/O pauses; about 15 seconds was measured in each
direction, with guests continuing afterwards.

## Troubleshooting

### `FC multipath map for '<volume>' (<wwid>) did not appear after 30s`

Check `multipath -ll` for a running path. Check the zoning between this
node's HBAs and the appliance's target ports, and that the target ports are
enabled on the appliance. `lsscsi` should list `OSNEXUS QUANTASTOR` once the
volume is granted to this node. If SCST uses a custom `vendor_id` or
`product_id`, verify that [the multipath device section](multipath.md)
matches the IDs shown by `multipath -ll`.

### `FCManager: LUN <wwid> has N of M paths` (warning in the journal)

Check link and SCSI device states first. Compare the listed target WWPNs
with the zoning and LUN mapping on both controllers. A port on another
QuantaStor pair or an empty zoned port may not serve this LUN. If a
controller that should serve it has no paths,
failover to that controller would stop guest I/O. If all ports present
the LUN, check `multipath -ll` and the `multipathd` journal instead.

### `refusing to delete paths. Check 'dmsetup ls' and the host LVM filter`

Something on the node still holds the LUN, so the plugin will not remove its
paths. The usual cause is host LVM: it scans every block device, finds a volume
group inside a guest's disk, and activates it on the node. `pvs` then lists a
guest volume group on a `/dev/mapper/<wwid>` device, and `dmsetup ls` shows its
logical volumes.

Keep host LVM off QuantaStor LUNs. Proxmox VE defaults vary by release, so
read the current list with `lvmconfig devices/global_filter`. Check the WWID
prefix with `multipath -ll` (usually `3620000`). Add both entries to the existing
`global_filter` list in `/etc/lvm/lvm.conf`:

```
"r|/dev/disk/by-id/scsi-3620000.*|",
"r|/dev/disk/by-id/dm-uuid-(part[0-9]+-)?mpath-3620000.*|"
```

The first rule covers raw SCSI paths and partitions before multipath claims
them on first attach. The second covers maps and `kpartx` partitions even
with PVE aliases (`pve-aliases.conf`) or `user_friendly_names yes`.

Remove any catch-all accept rule such as `"a|.*|"` from that list. Even after
the rejects, it can accept the same device under another name like `/dev/dm-N`
or `/dev/mapper/mpatha`. LVM accepts unmatched devices by default.

If the node itself uses LVM on a QuantaStor LUN, put an accept pattern for that
WWID before the rejects. Then deactivate guest volume groups that are already
active with `vgchange -an <vg>`, and run `update-initramfs -u` if the node boots
from SAN.

### `this node's FC port <wwpn> is not registered on QuantaStor`

The storage has not been activated on this node since its HBA ports changed.
Run `pvesm status` on the node, which registers it.

For what has and has not been validated on FC hardware, see
[Known limitations](limitations.md#fibre-channel-validation).
