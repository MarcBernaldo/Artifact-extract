# ESXi: the test machine and the tests

**The collector does not support ESXi yet.** This page has what is needed to add it: how to build a
host to test on, what to find out on it first, and what a version that claims to support it must
pass. The rules in section 2 of [`TESTING.md`](TESTING.md) apply here too. So does its report
template.

Why ESXi needs its own tests: its shell looks like Linux and is not. It has busybox, no systemd, no
package manager, a root filesystem in memory, and disks of virtual machines of hundreds of gigabytes
that must be listed and never copied. Continuous integration has no such machine, so everything here
depends on somebody running it.

There are three stages, in this order:

| Stage | Who | Result |
|---|---|---|
| A. Build the host and run the probe | Now | A report of what its shell can do |
| B. Write the support | After A | Catalog, live captures and changes to the script |
| C. Accept it | After B | One report for each version of ESXi |

## 1. Building the host

Use a host that can be lost. **Never test on one with real virtual machines**, not even the probe:
a full datastore or memory disk there stops other people's work.

### 1.1 Where it can run

| Option | Good for | Mind |
|---|---|---|
| A spare physical computer | The most faithful one | The network card must be one ESXi knows. Everything on its disks is erased. |
| VMware Workstation 16 or later | The usual choice, with snapshots | The computer must not be using Hyper-V. See below. |
| Another ESXi that is not in production | If there is one | Turn on "Expose hardware assisted virtualization" in the CPU of the virtual machine. |
| KVM or Proxmox | If that is what there is | Nested virtualisation on, CPU type `host`. Differences are likely. |

ESXi inside a virtual machine works, and Broadcom does not support it. That is fine for a
laboratory. Its list of combinations known to work has [ESXi 8 on Workstation 16 or
later](https://knowledge.broadcom.com/external/article/313547).

**On Windows, look at this first.** Workstation [cannot offer nested virtualisation while Hyper-V or
virtualisation-based security is on](https://knowledge.broadcom.com/external/article/389469), and
WSL 2, Docker Desktop and Credential Guard all use them:

```powershell
(Get-CimInstance Win32_ComputerSystem).HypervisorPresent
```

If it says `True`, use another computer. On a machine that belongs to an organisation do not turn
those protections off to make room for a laboratory.

### 1.2 What to install

A person downloads the image: it needs an account and accepting terms.

| Version | Why | Where from |
|---|---|---|
| **8.0 U3** | Start here. Current, and there is a [free edition from 8.0 U3e](https://knowledge.broadcom.com/external/article/399823) with its licence inside | Broadcom support portal, free downloads |
| 7.0 U3 | Still very common in incidents | Only with an existing contract or image |
| 6.7 | Old hosts, with an older busybox and the configuration not encrypted | Same |
| 9 | Newest. It has [no free edition](https://virtualizationreview.com/articles/2026/12/22/vmware-brought-back-free-esxi-then-left-version-9-behind.aspx) | Subscription |

Check the SHA-256 of the image against the one on the download page.

### 1.3 The virtual machine

| Setting | Value | Reason |
|---|---|---|
| Guest system | VMware ESX, "ESXi 8 and later" or the nearest one offered | It picks a network card ESXi knows |
| Memory | 8 GB, 10 if there is room | [8 GB is the minimum of version 8](https://docs.vmware.com/en/VMware-vSphere/8.0/vsphere-esxi-upgrade/GUID-DEB8086A-306B-4239-BF76-E354679202FC.html) |
| CPU | 2 cores or more, "Virtualize Intel VT-x/EPT or AMD-V/RVI" on | Without it virtual machines do not start inside |
| Disk 1 | 40 GB, thin | System |
| Disk 2 | 60 GB, thin | Datastore. On a small system disk the installer leaves no room for one |
| Network | Host-only, or NAT | An ESXi with a test password must not be reachable from other networks |

If the installer finds no network card, close the machine and set this in its `.vmx`:
`ethernet0.virtualDev = "vmxnet3"` (or `e1000e`).

### 1.4 Installing and opening the shell

1. Start from the image, install on disk 1, set a root password that is used nowhere else, restart.
2. Open `https://<address>/` from the computer and sign in as root.
3. Storage > New datastore, on disk 2, called `datastore1`. If one with that name already exists on
   disk 1, call it `lab` and use that name below.
4. Host > Actions > Services > Enable Secure Shell (SSH).
5. From the computer: `ssh root@<address>`. If copying with `scp` fails, try `scp -O`.
6. Turn the machine off and **take a snapshot called `clean`**.

### 1.5 Making it look used

A host with nothing in it proves little. Everything here is harmless, and is what a real intrusion
leaves in the places that matter. In the ESXi shell:

```sh
DS=/vmfs/volumes/datastore1
# Three virtual machines, turned off. One is deleted again, for its trace in the logs.
for n in web01 db01 gone01; do vim-cmd vmsvc/createdummyvm "$n" "$DS"; done
vim-cmd vmsvc/getallvms                                  # note the number of each
vim-cmd vmsvc/snapshot.create <number of web01> before 'lab snapshot'
vim-cmd vmsvc/destroy <number of gone01>                 # only gone01

# A large disk that takes no room: the collector must list it and not copy it.
vmkfstools -c 40G -d thin "$DS/web01/large.vmdk"

# Another account, a key, and the two usual ways of coming back after a restart.
esxcli system account add -i labuser -d 'lab account' -p '<test password>' -c '<test password>'
echo 'ssh-ed25519 AAAATESTKEYNOTREAL lab@test' >> /etc/ssh/keys-root/authorized_keys
cp -p /etc/rc.local.d/local.sh "$DS/local.sh.orig"
sed -i 's/^exit 0/logger LAB-PERSISTENCE\nexit 0/' /etc/rc.local.d/local.sh
echo '#7 3 * * * /bin/true LAB-CRON' >> /var/spool/cron/crontabs/root      # commented out

# Awkward names, as a ransom note would have beside the disks.
echo note > "$DS/web01/HOW TO \"RESTORE\".txt"
/sbin/auto-backup.sh                                     # makes the changes in /etc last
```

Also sign in once over SSH with a wrong password, once as `labuser`, and once in the web page. Then
restart, check that the marks are still there with `grep LAB- /etc/rc.local.d/local.sh`, turn it off
and **take a second snapshot called `used`**. All the tests start from `used`.

If a command here fails in your version, write down which one and its message. That is a finding.

## 2. Stage A: the probe

[`tests/probe-esxi.sh`](../tests/probe-esxi.sh) asks the shell what it has: which commands, which
options they take, which paths exist, how many files there are to walk, and how long each live
capture takes. It changes no setting and copies nothing. Everything it writes is in the folder it is
given, which has to be **on a datastore**: `/tmp` is a small disk in memory, and when it is full the
[host itself starts to fail](https://knowledge.broadcom.com/external/article/429012).

```sh
scp tests/probe-esxi.sh root@<address>:/vmfs/volumes/datastore1/
ssh root@<address> 'sh /vmfs/volumes/datastore1/probe-esxi.sh /vmfs/volumes/datastore1/probe'
scp root@<address>:/vmfs/volumes/datastore1/probe/report.txt esxi-8.0u3-probe.txt
```

Call it always with `sh` in front. ESXi 8 [does not run files that were not installed as
packages](https://docs.vmware.com/en/VMware-vSphere/8.0/vsphere-security/GUID-DF6A7974-62F9-47DB-A990-963F3B3AEA77.html)
(`execInstalledOnly`), and whether that covers a script given to `sh` is the first thing the probe
answers. If it is blocked, **do not turn the protection off**: write down the message and the output
of `esxcli system settings kernel list -o execInstalledOnly`, and stop. The design would have to
change, for instance to run each command over SSH from outside.

The report has no host name, address, account or name of a virtual machine. Read it before sharing
it all the same.

What the support will be decided with:

- [ ] Does `sh <file>` run, and does Python?
- [ ] Which of these are missing: `sha256sum`, `timeout`, `stat -c` with fractions, `find -exec {} +`,
      `tar`, `df -Pk`, `/proc/mounts`, `/proc/uptime`? The collector uses them all, some with a
      second way of doing it and some without.
- [ ] Are the numbers of the shell of 64 bits? Sizes of virtual disks need it.
- [ ] Which of the paths exist, and which are links to a datastore?
- [ ] Does any `esxcli` take more than 30 seconds, or not exist?
- [ ] How many files are there outside `/vmfs`, and how long does it take to walk them?

Four more by hand, because their output has names in it. Write only yes or no:

- [ ] While a virtual machine is running, can its `vmware.log` and `.vmx` be copied with `cp -p`?
      What does `cp` say of its `-flat.vmdk`? Try with `cp <it> /dev/null`, not with a real copy.
- [ ] Can `/etc/vmware/configstore/current-store-1` be read, and copied, with the host working?
- [ ] Is `/bootbank/state.tgz` encrypted? In 7.0 U2 and later it holds a `local.tgz.ve`.
- [ ] Does what was typed in this session appear in `/var/run/log/shell.log`?

Then try the collector as it is, to see how it fails and that it does so without harm:

```sh
mkdir /vmfs/volumes/datastore1/out
sh /vmfs/volumes/datastore1/artifact-extract.sh --volatile --output /vmfs/volumes/datastore1/out; echo "exit $?"
```

Only `--volatile`. Without it, it would walk the datastores with rules that were not written for
them. Keep the lines of the manifest that are not `ok`.

**Stage A is finished** with one report for 8.0 U3. One from 7.0 U3 is worth almost as much.

## 3. Stage B: what the support should collect

A proposal, to be corrected with the probe. For each one, the question it answers:

| Source | Question |
|---|---|
| `/var/run/log/`: `shell.log`, `auth.log`, `hostd.log`, `vobd.log`, `vmkernel.log`, `syslog.log`, `vmauthd.log`, `esxcli.log`, `rhttpproxy.log`, `vpxa.log`, with the rotated ones | Who came in, what they typed, which machines were turned off or deleted |
| `/etc/rc.local.d/`, `/etc/init.d/`, `/var/spool/cron/crontabs/`, `/etc/profile.local` | What comes back after a restart |
| `/etc/ssh/keys-*/authorized_keys`, `/etc/ssh/sshd_config`, `/etc/passwd`, `/etc/shadow`, `/etc/pam.d/` | Who can come in |
| `/etc/vmware/esx.conf`, `configstore`, `hostd/`, `/etc/vmsyslog.conf*`, `/bootbank/state.tgz`, `boot.cfg` | Which settings were changed, and where logs are sent |
| `esxcli software vib list`, `software acceptance get`, `system module list` | Was an unsigned package installed? |
| `esxcli system settings kernel list -o execInstalledOnly`, `system settings advanced list -d` | Was a protection turned off? |
| `esxcli network ip connection list`, `system process list`, `vm process list`, `network firewall *` | What is running and talking now |
| `vim-cmd vmsvc/getallvms`, `vimsvc/task_list` | Which machines there are, and the latest tasks |
| On each datastore: a list of everything, and copies of `*.vmx`, `*.vmxf`, `*.vmsd` and `vmware*.log` | What was encrypted, and when. A ransom note is in the list; its content is not copied without being asked for |

It should **not** copy virtual disks, snapshots of memory (`.vmem`, `.vmsn`), or anything
from them, nor call `vm-support`, which takes long and writes a lot.

## 4. Stage C: accepting it

Go back to the snapshot `used` before each one. The first is the ordinary run:

```sh
vdf -h > /tmp/before.txt; esxcli system settings kernel list > /tmp/settings.txt
sh artifact-extract.sh --all --profile full --output /vmfs/volumes/datastore1/out; echo "exit $?"
```

**That it does no harm.** One failure here is enough to reject the version:

- [ ] No virtual machine changed its state, and one that was on answered during the whole run.
- [ ] The web page of the host answered during the run.
- [ ] `vdf -h` shows no memory disk noticeably fuller than before, neither during nor after.
- [ ] `/bootbank` is as it was, and so are the settings of the kernel and the firewall.
- [ ] With no `--output` and the script in `/tmp`, it refuses to start or goes to a datastore, and
      says so. It never fills `/tmp`.
- [ ] With 1 GB left on the datastore, it stops before filling it.
- [ ] It ends, and leaves nothing but its archive. `ps -c | grep artifact` finds nothing.

**That it finds everything:**

- [ ] The marks of section 1.5: `LAB-PERSISTENCE`, `LAB-CRON`, the key and `labuser`.
- [ ] The wrong password, the session of `labuser` and the one in the web page.
- [ ] The deletion of `gone01`, in `hostd.log`.
- [ ] What was typed when preparing the host, in `shell.log`.
- [ ] `large.vmdk` and the note are in the bodyfile, with their dates. The disk was not copied.
- [ ] The `.vmx` and `vmware.log` of a machine that was running.
- [ ] The rotated logs, `.gz`, and the ones that are links to a datastore.
- [ ] Each datastore appears once, although it has two names (its label and its number).

**That it can be trusted:** the archive and the manifest match their seals when checked on another
computer; there is no `error` line; and what could not be read has one saying why.

**Under bad conditions:**

| Case | How | Expected |
|---|---|---|
| Interrupted | Ctrl+C half-way | Ends in seconds, sealed, exit code 2 |
| The connection is lost | Close the SSH window half-way | The same, or it goes on to the end. Never a process left over |
| `hostd` is stopped | `/etc/init.d/hostd stop`, and `start` when done | Captures that need it are marked, each within its time limit. The rest is collected |
| No logs on disk | A host whose `/scratch` is in memory | It says that the logs do not survive a restart |
| A datastore that does not answer | An NFS one, with its server turned off | One line saying so, and no wait |
| Lockdown, or another account | As `labuser`, with the shell allowed | Exit code 2, with everything it could not read listed |
| Many files | A datastore with 100 000 small files | It ends. Note how long it took |

Repeat the ordinary run on each version of section 1.2 that you have, and once on a host with Secure
Boot and TPM, where the configuration is encrypted with a key of that host.

## 5. When finished

Copy out only the reports. Turn the machine off and go back to `clean`, or delete it. The archives
have the password hashes of the host: delete those too.
