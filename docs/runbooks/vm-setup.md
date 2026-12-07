# Ubuntu analysis VM

This runbook targets Ubuntu 24.04 LTS x86-64. Apply it on a dedicated local guest. The recorded hosted Debian environment provides development evidence only.

| Profile | vCPU | RAM | Disk | Use |
| --- | ---: | ---: | ---: | --- |
| Smoke | 2 | 4 GiB | 25 GiB | Python, small fixtures, and basic checks |
| Full | 4 | 8–12 GiB | 60 GiB | Recommended initial local setup. Use one analysis worker. |
| Extended | 6 | 12–16 GiB | 100 GiB | More fixtures and managed parallelism |

The table defines allocations. Measure consumption separately. Check host capacity, hardware virtualization, and disk space before allocating a guest.

## Provision

1. Create a fresh x86-64 guest in the local hypervisor using the official Ubuntu 24.04 LTS ISO. Verify the ISO against Ubuntu's signed checksums. Allocate the selected profile and record the hypervisor and guest settings.
2. Create separate provisioning and analysis accounts. Use the provisioning account for administrative tasks. Keep the analysis account out of sudo/admin and docker groups. Use an analysis work directory owned by that account, without host folder mounts, a shared clipboard, drag-and-drop, or credentials.
3. Enable guest network access only while provisioning. Use official Ubuntu repositories and record the package versions installed by APT. From the provisioning account run:

   ```sh
   sudo apt update
   sudo apt upgrade
   sudo apt install build-essential cmake ninja-build python3 python3-venv \
     python3-pip git binutils file ca-certificates
   ```

4. From the analysis account use the [toolchain setup](toolchain-setup.md) to create a Python venv, verify package hashes, install from the offline wheelhouse, and check the approved tool releases. Transfer only reviewed fixture source and manifests and verified tool packages. Use a detached, read-only transfer image or other reviewed transfer method. Copy into the guest and remove the transfer medium before analysis. Never attach a personal directory or the host Docker socket.
5. Shut down the guest and take a named baseline snapshot. Retain a separate backup of the project and verified packages. Disable every virtual NIC at the hypervisor level for the analysis profile. Confirm shared folders, clipboard, and drag-and-drop are disabled before booting the offline guest.

## Verify the offline guest

From the unprivileged account, observe the actual resources and isolation. Record the command results, hypervisor configuration, and snapshot ID in a private local evidence record.

```sh
uname -m
cat /etc/os-release
nproc
free -h
df -h /
id
ip -br link
ip -4 route
ip -6 route
findmnt
test ! -S /var/run/docker.sock
test ! -S /run/docker.sock
```

Check both address families. Expect no external network interface or external route, no host mounts, and no host credentials available to the analysis account. Confirm clipboard and host-share settings in the hypervisor. Run a bounded DNS/HTTPS attempt against a public endpoint you approved and verified from the provisioning configuration. Expect failure with the analysis NIC disconnected. Check guest routes and hypervisor settings as well because an individual endpoint can fail for other reasons. Record available CPU, RAM, and disk against the chosen profile. Run the target-free tool startup check and the contract tests. Never run a fixture.

## Recover

- Restore the known clean snapshot after a tool failure or suspected contamination. Recheck the hypervisor settings before booting the restored guest.
- If an archive or wheel hash differs, remove it from the transfer set and fetch the exact selected release again from the official publisher.
- Return to the provisioning profile for updates. Reverify the updated packages, take a new baseline, disable all NICs, and repeat the isolation checks.
- Check allocation and free space if builds fail. Revisit the chosen profile and record any deviation before accepting it.

A06 remains blocked until the operator verifies the actual guest resources and isolation. The optional Windows x64 build environment is separate. [Windows fixture builds](fixture-builds.md#windows-pe32-x64)
