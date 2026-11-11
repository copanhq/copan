// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package collect

import (
	"slices"
	"strings"
)

// Partition is the part of a mount entry the filters need (gopsutil's
// disk.PartitionStat has the same fields).
type Partition struct {
	Device     string
	Mountpoint string
	Fstype     string
}

// Pseudo and ephemeral filesystems: never full in a way that matters, or not ours.
var skipFstypes = []string{
	"tmpfs", "devtmpfs", "ramfs", "overlay", "squashfs", "proc", "sysfs", "devpts",
	"securityfs", "debugfs", "tracefs", "configfs", "pstore", "bpf", "mqueue",
	"hugetlbfs", "nsfs", "autofs", "binfmt_misc", "fusectl", "efivarfs", "rpc_pipefs",
	"devfs", "nullfs", "nfs", "nfs4", "cifs", "smb3", // macOS
}

var skipMountPrefixes = []string{
	"/proc", "/sys", "/dev", "/run", "/snap/", "/var/lib/docker/", "/var/lib/containerd/",
	"/var/lib/kubelet/", "/boot/efi",
	"/System/Volumes/", // macOS APFS system volumes; the Data volume is "/" from the user's view
}

// KeepMounts returns the mounts worth reporting: real filesystems, one per
// device (bind mounts and btrfs subvolumes repeat the device), in input order.
func KeepMounts(parts []Partition) []Partition {
	var out []Partition
	seen := map[string]bool{}
	for _, p := range parts {
		if skipMount(p) {
			continue
		}
		if p.Device != "" && p.Device != "none" {
			if seen[p.Device] {
				continue
			}
			seen[p.Device] = true
		}
		out = append(out, p)
	}
	return out
}

func skipMount(p Partition) bool {
	if slices.Contains(skipFstypes, p.Fstype) || strings.HasPrefix(p.Fstype, "cgroup") || strings.HasPrefix(p.Fstype, "fuse.") {
		return true
	}
	// "/run" skips /run and everything below; "/var/lib/docker/" only what's
	// below: a dedicated docker data disk mounted at /var/lib/docker is real.
	for _, pre := range skipMountPrefixes {
		if strings.HasSuffix(pre, "/") {
			if strings.HasPrefix(p.Mountpoint, pre) {
				return true
			}
		} else if p.Mountpoint == pre || strings.HasPrefix(p.Mountpoint, pre+"/") {
			return true
		}
	}
	return false
}

var skipIfacePrefixes = []string{
	"lo", "docker", "br-", "veth", "virbr", "vnet", "vmenet", "cni", "flannel", "cali", "tun", "tap",
	"utun", "awdl", "llw", "anpi", "ap", "bridge", "gif", "stf", // macOS
}

// SkipInterface reports whether a network interface is loopback or virtual
// plumbing (containers, bridges, VPN tunnels) rather than the host's uplink.
func SkipInterface(name string) bool {
	for _, pre := range skipIfacePrefixes {
		if strings.HasPrefix(name, pre) {
			return true
		}
	}
	return false
}
