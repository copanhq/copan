// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Shyhyyev Shyhy

package collect

import (
	"slices"
	"testing"
)

func TestKeepMounts(t *testing.T) {
	in := []Partition{
		{"/dev/vda1", "/", "ext4"},
		{"/dev/vda15", "/boot/efi", "vfat"},
		{"/dev/vdb1", "/var/lib/postgresql", "ext4"},
		{"/dev/vdb1", "/srv/backup-bind", "ext4"}, // bind mount of the same device
		{"tmpfs", "/run", "tmpfs"},
		{"tmpfs", "/dev/shm", "tmpfs"},
		{"proc", "/proc", "proc"},
		{"cgroup2", "/sys/fs/cgroup", "cgroup2"},
		{"/dev/loop3", "/snap/core22/1612", "squashfs"},
		{"overlay", "/var/lib/docker/overlay2/abc/merged", "overlay"},
		{"/dev/vdc", "/var/lib/docker", "xfs"}, // the docker data disk itself is real
		{"sshfs#backup:", "/mnt/remote", "fuse.sshfs"},
		{"/dev/vdd1", "/running-jobs", "ext4"}, // starts with "/run" but isn't /run
		{"/dev/disk3s1s1", "/", "apfs"},
		{"/dev/disk3s5", "/System/Volumes/Data", "apfs"},
		{"devfs", "/dev", "devfs"},
	}
	var got []string
	for _, p := range KeepMounts(in) {
		got = append(got, p.Mountpoint)
	}
	want := []string{"/", "/var/lib/postgresql", "/var/lib/docker", "/running-jobs", "/"}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

func TestSkipInterface(t *testing.T) {
	for name, skip := range map[string]bool{
		"lo": true, "docker0": true, "vmenet0": true, "br-1a2b3c": true, "veth9f8e": true, "virbr0": true, "tun0": true,
		"eth0": false, "ens3": false, "enp0s31f6": false, "eno1": false, "bond0": false, "wg0": false, "en0": false,
	} {
		if got := SkipInterface(name); got != skip {
			t.Errorf("SkipInterface(%q) = %v, want %v", name, got, skip)
		}
	}
}
