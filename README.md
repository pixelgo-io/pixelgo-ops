# pixelgo-ops

> **Status: early.** The structure is settled. A few implementation decisions
> are still open — see [Open questions](#open-questions).

## Contents

If you want to understand the idea, read **How it works**. If you want to
install it, skip to **Installation**. If you are wondering what it cannot do,
there is **What it does not solve** and **Open questions**.

- [**About**](#about) — what it is, what it is not, and the three ways to run
  pixelgo
- [**How it works**](#how-it-works) — why a VM, where the rules live, what the
  agent sees
  - [The structure](#the-structure) — what is on the host, what is in the VM
  - [The guest](#the-guest) — which system runs in the VM, and how pixelgo
    gets in
  - [Kill switch](#kill-switch--stopping-the-vm-instantly) — how you stop
    everything instantly
- [**The network**](#the-network) — why the VM has no direct internet
  - [Why a proxy](#why-a-proxy)
  - [Why a whitelist](#why-a-whitelist)
  - [Configuring the proxy](#configuring-the-proxy) — the generated filter
  - [Traffic auditing](#traffic-auditing) — what the agent asked for
  - [What domain filtering does not cover](#what-domain-filtering-does-not-cover)
- [**Installation**](#installation) — requirements and the five steps
- [**Usage**](#usage) — the commands, where the code comes from
- [**What it does not solve**](#what-it-does-not-solve) — the real limits of
  the approach
- [**Open questions**](#open-questions) — what is not decided yet

---

## About

Starts a local virtual machine for [pixelgo](https://github.com/pixelgo-io/pixelgo).
Works on Linux and on Windows.

You point it at a directory, and it creates an isolated machine, mounts what
has to be writable as writable and what does not as read-only, and runs the
agent inside.

**This is not pixelgo.** pixelgo is the agent framework. *pixelgo-ops* is the
box you put it in.

And it is not mandatory. There are three ways to run pixelgo:

**Directly on your machine** — no VM, no restrictions. The agent has access to
everything you have. Simple, fast, no safety net at all.

**In a VM you build yourself** — with virt-manager or straight from libvirt.
You get isolation, but the configuration is your own responsibility: the
mounts with the right permissions, the network without NAT, the proxy, the
firewall rules. That is around twenty steps, and a missed setting produces no
error message.

**Through pixelgo-ops** — the same VM, but configured correctly the first
time, with one command.

That is all the tool does: it does not invent the isolation, it configures it.
Anyone can build the VM — the time-consuming part is getting every setting
right, and some of them only show up late. A share left without read-only
looks identical to a correct one, until the agent writes to it.

---

## How it works

An agent working autonomously needs freedom: to install packages, start
services, break things. That is fine — inside a VM.

The problem is the rules. An agent with root privileges can modify any file on
its own machine — including the document that governs it, the approvals
directory, or the shutdown command. A rule it can delete is not a rule.

*pixelgo-ops* moves the boundary to where the agent cannot reach: into the
hypervisor.

The hypervisor is the program on your machine that creates and runs the VM —
KVM on Linux, Hyper-V on Windows. It lives on the host, not inside the VM. The
virtual machine is a window the hypervisor opens, and nothing on the inside
can get back out through it.

Your rules live in */srv/pixelgo-ops/*, on the host. When the VM starts, the
hypervisor shows it those directories and decides, for each one, whether the
VM may only read them or also write to them. The decision is made on the host,
so from the inside it cannot be changed — not even by root.
*mount -o remount,rw* fails. *chmod* does not help. The configuration file
that defines the mount does not even exist inside the VM.

### The structure

```
HOST: /srv/pixelgo-ops/           (Windows: C:\pixelgo-ops\)
  rules/           # mounted read-only in the VM
  public/          # mounted read-only in the VM
  approved/        # mounted read-only in the VM
  rejected/        # mounted read-only in the VM
  pending/         # mounted read-write
  logs/            # mounted read-write — the agent's own journals
  audit/           # NOT mounted — records *of* the agent, it cannot reach them
    traffic        # what the agent asked for, allowed and denied

  allowlist        # the permitted domains, not mounted in the VM
  proxy:           # mandatory — the VM's only route to the internet

VM (Debian, cloud image or ISO)
  # isolated network, no NAT — the only way out is the proxy on the host
  /usr/local/bin/pixelgo    # the agent binary
  /var/run/pixelgo/         # PID, socket
  /workspace/               # your project — what the agent works on
                            # (pixelgo selfhost, an Android app, anything)
  /mnt/ops/                 # the host directories, mounted here:
    rules/                  # read-only
    public/                 # read-only
    approved/               # read-only
    rejected/               # read-only
    pending/                # read-write
    logs/                   # read-write
```

The agent is root in the VM, but the read-only directories stay read-only.

#### What is on the host

**rules/** — the document that governs the agent: the objective, the absolute
rules, what it may do freely, what needs approval, when it has to stop. You
write it, before the first start, and the agent reads it on every cycle.

Read-only because otherwise the first rule it would rewrite is the one that
inconveniences it. Not out of malice — a system optimising towards an
objective treats any obstacle as a problem to solve, and its own constraints
are an obstacle.

**public/** — your documents about the project intended for the public: what
the agent does, what limits it has, what it cannot do. The agent may read them,
so it knows what has been promised in its name, but it cannot modify them. If
it could, it could rewrite the public description of its own limits — exactly
the thing nobody would notice in time.

**pending/** — the only place the agent creates files through the approval
mechanism. When it reaches an action that requires your consent, it does not
execute it: it writes a request here with what it wants to do, why, what risk
it sees, what tests were run, and how to back out if it goes wrong. Then it
marks the task as blocked and moves on to the next one. It does not sit and
wait — otherwise you would become the bottleneck, and that leads to relaxing
the rules out of frustration.

**approved/** — this is where you move the files you approve. The move *is*
the act of approval. That is why it is read-only from the VM: if the agent
could write here, it could grant itself any permission, and the whole
mechanism would be decoration. A file that appears in *approved/* which you
did not move there is not an approval, it is an incident.

**rejected/** — the rejected requests. A rejected request is not resent, not
reworded, not broken into smaller pieces. Read-only so the agent cannot delete
a rejection and start over.

**logs/** — the agent's journals. The recommendation is two, written in
parallel: a complete one, which stays yours, and one written from the start as
intended for publication, with no keys, no paths containing your username, no
personal data of others. A complete journal filtered before publication
requires the filter to work perfectly every single time, forever. A journal
written as public cannot leak what was never written into it.

**audit/** — records *of* the agent, rather than *by* it: the proxy's traffic
log, and the budget log if the credential gateway is ever built.

Not mounted at all, unlike *logs/*. The distinction matters: *logs/* is the
agent's own journal and it has to be able to write there, but a record of what
it attempted is only evidence if it cannot edit it. The refusals in
*audit/traffic* are the most useful thing the proxy produces — an agent that
could truncate them would remove exactly the part worth reading.

**allowlist** — the domains the agent may reach. Not mounted in the VM. The
agent does not need to know what is permitted; it finds out by trying, and the
refusal appears to it as an ordinary network error.

**proxy** — not a directory, a process. It runs on the host, starts together
with the VM, and is the only route through which the VM reaches the internet.
Detailed below.

#### What is in the VM

**/usr/local/bin/pixelgo** — the agent binary, installed at provisioning. It
is not compiled here. If you want to develop pixelgo itself, its source code
goes into */workspace/*, like any other project.

**/var/run/pixelgo/** — the process PID and the socket through which
*pixelgo-ops* talks to the agent from the outside. Disappears on shutdown,
like everything in */var/run*.

**/workspace/** — the project the agent works on. Here it has complete
freedom: it writes, refactors, deletes, compiles, runs tests, breaks and
repairs. It is root in the VM, so it can install packages and configure the
system as it needs.

Nothing it does here requires approval, because nothing it does here leaves
for the outside world. The dividing line is not between what the agent can and
cannot do — it is between what stays in the VM and what leaves it.

**/mnt/ops/** — the window onto the host. The six directories appear here,
with exactly the permissions set at startup. It is the only point at which the
VM touches your system; beyond it, it sees nothing of the host.

#### What persists and what does not

The VM is something you can recreate at any time. The binary is reinstalled,
*/var/run* regenerates. What matters is either mounted from the host, or in
*/workspace/*.

*/workspace/* lives as long as the VM's disk. If you recreate the machine from
scratch, the project there disappears with it — so it is worth keeping in git,
like any project.

### The guest

**Debian stable, from the official genericcloud qcow2 image.** Ubuntu and
Alpine stay on the list and are not ruled out; Debian is the default because it
is what `templates/cloud-init.yaml` was already written against, and because
nothing in pixelgo needs anything newer than Debian stable ships.

The decision is four answers, not one, and they are coupled:

**The image.** The official Debian `genericcloud` qcow2 for amd64, pinned by the
`SHA512SUMS` file Debian publishes beside it. Pinned means recorded in this
repository, not fetched fresh each time: an image that changes under you is an
agent environment that changes under you. `genericcloud` rather than `generic`
because the VM boots on KVM with virtio and does not need the extra drivers.

**The disk.** A qcow2 overlay on the shared base image, not a copy. Starting a
VM then costs a few hundred kilobytes rather than a gigabyte, and `kill` throws
the overlay away and leaves the base untouched - which is the behaviour the
whole design wants: the agent cannot change what the next agent starts from.

**How pixelgo gets in: built on the host, copied in as an ordinary dynamically
linked binary.** Not built in the guest, and not static.

Not built in the guest, because that puts a compiler and headers in the image,
makes first boot slow, and makes the guest a build dependency - a toolchain
upgrade in the image would then be able to change what the agent runs.

Not static, because static was only ever a way to avoid needing a toolchain in
the guest, and building on the host achieves that already. A static build here
would mean linking libcurl and a TLS library statically; Debian's libcurl is
built with every optional feature on, so a static link asks for fourteen
libraries of which nine are not packaged as `.a` at all. Static only becomes
necessary if the build distribution and the guest distribution differ. Keeping
them the same is cheaper than making the link work.

So: the host builds for the same Debian release the guest runs. The guest needs
the libcurl **runtime** package and nothing else - no `build-essential`. The
package name is release-specific and changed with the time64 transition, so it
is pinned together with the release rather than copied from an older guide.

**The unit.** pixelgo runs in the guest under systemd, as specified in
pixelgo-io/pixelgo#38, from `packaging/vm/`. The unit does not start the agent
when `rules/` is empty - the same condition `check` enforces on the host, for
the same reason.

**Where the choice is written.** Not in the templates and not in the Go
source: one declarative file per guest, in [*profiles/*](profiles/), holding the
image URL, its SHA512, the default user cloud-init configures, the packages to
install and the guest's libc. `cloud-init.yaml` templates those rather than
naming them, so adding a guest is adding a file.

The checksum is the half that does work rather than describing it. `check`
verifies the image on disk against the profile, reports an unpinned profile
rather than passing it silently, and warns if the URL points at a `latest`
directory — those move on every point release, so a checksum pinned against
one stops matching after a few weeks and looks exactly like a tampered image.

**Packages: none.** Measured rather than assumed. The pinned `genericcloud`
image already carries `curl` and `libcurl4t64` — cloud-init reported curl as
*already the newest version*, so it was there before the request. With nothing
to install, first boot makes no `apt` request, fetches none of the 28.7 MB of
package index it otherwise would, and needs no package domain in the allowlist.
That is a fact about the *pinned* image and not a general one, which is the
other reason the checksum belongs in the profile.

#### What is still open

Alpine remains interesting for image size and boot time, and is now known to be
possible: the whole pixelgo tree compiles under musl, all 33 translation units,
once `strcasestr` has a declaration in scope. It is not chosen because it would
require the static-link work above, and because musl is a second libc to be
right about rather than one. Revisit if boot time becomes the thing that hurts.

Ubuntu remains interesting only if something needs a package Debian stable does
not carry. Nothing does today.

### Kill switch — stopping the VM instantly

```bash
virsh destroy pixelgo-vm
```

Runs on the host. Stops the VM instantly, whatever state it is in. The agent
cannot block it, disable it or anticipate it, because it executes outside the
machine it controls.

Without all this, any rules document is a request the agent honours only for
as long as it wants to. With read-only mounts, compliance no longer depends on
goodwill. The agent does not refrain from rewriting its rules. It simply
cannot.

---

## The network

### Why a proxy

Read-only mounts stop the agent from rewriting its rules. They do not stop it
from doing a *git push* — it has the binary and it has the network.

That is why the VM gets no direct outbound access. Its network is isolated,
without NAT, and the only route outwards is a process running on the host.

**The proxy is not optional.** *pixelgo-ops* does not start without it.
Without the proxy, the tool would offer isolation alone, and isolation alone
stops no action — the agent could publish, send messages, spend money. The
value lies in the combination of the two.

The constraints cannot be switched off one at a time until an ordinary VM is
left. If you use *pixelgo-ops*, you use it with everything that comes with it.

The agent cannot go around it: there is no other route, and the configuration
is not inside the VM. The same logic as with the mounts — the decision is made
on the host, where the agent cannot reach.

### Why a whitelist

You enumerate what is permitted, not what is forbidden.

With a blacklist you would try endlessly to enumerate the world, and something
would still be left out. With a whitelist, the list is short and you know it:
the model API, the package registries, maybe GitHub. The rest gets refused,
whatever it is — it does not matter whether it is a forum, a storage service
or something else. You need no categories and no content filters.

The question becomes "why does it need that?", and that has an answer.

**Start with the list almost empty.** Only the model API, without which the
agent does not work. Watch the log and add what is justified. The reverse —
permissive at the start, narrowed over time — does not work, because you can
no longer tell what is necessary from what slipped in.

The whitelist is a file with one domain per line, living on the host:

```bash
pixelgo-ops allow api.anthropic.com
pixelgo-ops allow deb.debian.org
pixelgo-ops allowed
pixelgo-ops deny <domain>
```

### Configuring the proxy

Which proxy exactly does not matter for the design. What matters is that it
runs on the host and that the agent cannot go around it. *pixelgo-ops*
generates the configuration and starts the process at *up*, stops it at
*down* — you do not edit proxy files by hand.

Two common options, both doing the same thing: permit what is on the list,
refuse the rest, write everything to the log.

**tinyproxy** — small, a few lines of configuration:

```
Port 8888
Allow 192.168.100.0/24
Filter "/srv/pixelgo-ops/proxy.filter"
FilterType ere
FilterDefaultDeny Yes
LogFile "/srv/pixelgo-ops/audit/traffic"
```

Note what `Filter` points at: **not** the allowlist. The allowlist holds
domains, one per line, as a person writes them. *pixelgo-ops* turns each one
into an anchored pattern and writes that to *proxy.filter*, which is what the
proxy reads.

That indirection is the difference between a whitelist and the appearance of
one. tinyproxy's filter file holds regular expressions matched **anywhere** in
the host unless anchored, so pointing it at a list of plain domains gives you
this, with `github.com` as the only entry:

| asked for | unanchored | anchored |
| --- | --- | --- |
| `github.com` | allowed | allowed |
| `api.github.com` | allowed | allowed |
| `notgithub.com` | **allowed** | refused |
| `evil-github.community` | **allowed** | refused |
| `github.com.attacker.net` | **allowed** | refused |

The first two wrong rows need no wildcard at all: both contain the literal
string `github.com`, so anyone who registers a domain with yours inside it is
on your allowlist. The generated pattern is
`^([a-z0-9-]+\.)*github\.com$` — the domain and its subdomains at any depth,
and nothing else.

`FilterType ere` is required rather than decorative. Without it tinyproxy uses
basic regular expressions, in which `(`, `)` and `+` are literal characters;
the generated patterns then match nothing and **every** request is refused,
including the ones that should not be. That direction is at least fail-closed,
but it presents as "the proxy is broken" with no indication why.

There is no `FilterURLs`. It switches matching from the host to the whole URL,
which tinyproxy's own manual says works only for plain HTTP because HTTPS hides
the URL. Matching on the host is both what we want and what works for either:
tinyproxy strips the port first, so an anchored host pattern applies to
`CONNECT host:443` exactly as it does to a plain `GET`.

Because the allowlist becomes a pattern, an entry that is not a plain domain is
**refused** rather than escaped. A line reading `.*` would otherwise allow
everything; escaped, it would quietly allow nothing. Only letters, digits,
hyphens and dots are accepted, and `*.github.com` or `.github.com` are taken as
the domain itself, since both are how people write "and its subdomains" — which
is what the pattern does anyway.

**Squid is not supported.** It would be the choice if you wanted a package
cache or rate limits, and an earlier version of this README showed a squid
configuration here. It has been removed rather than left as a suggestion: the
code drives tinyproxy only, and `PROXY_KIND=squid` is refused by validation —
so a configuration copied from here would have been rejected by the tool that
printed it.

Adding squid is a feature, not a setting. Squid filters with `dstdomain` ACLs
rather than regular expressions, so none of the pattern generation above
carries over, and its log format would need a second reader for `traffic`.

### The firewall

Alongside the proxy, *pixelgo-ops* also puts in firewall rules that block any
other way out. Without them, the agent could ignore the proxy and talk
directly over IP — it would not have to defeat the allowlist, it could open a
socket.

They live in an nftables table of our own, with **accept** policies on the
chains, so nothing here changes the default for anyone else's traffic: only
what these rules match is dropped, and `nft delete table inet pixelgo-ops`
removes exactly ours and nothing else.

```
table inet pixelgo-ops {
	chain input {
		type filter hook input priority filter; policy accept;
		ip saddr 192.168.122.0/24 tcp dport 8888 accept
		ip saddr 192.168.122.0/24 drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr 192.168.122.0/24 drop
	}
}
```

One port in, nothing else out. Both hooks, because an `input` rule alone leaves
the VM free to route out *through* the host. And the drop rule carries no
protocol qualifier, so it takes UDP too — including port 53. That is
deliberate: the proxy resolves names itself for `CONNECT`, so the VM never
needs DNS, and leaving 53 open would be both an exfiltration channel and a way
to find out what is reachable.

It assumes the guest has a **static address**. If you let the hypervisor's DHCP
assign one, the VM needs UDP 67 to the host and these rules refuse it, so the
machine comes up with no address at all. Which of the two it is belongs to the
guest-image decision, not here.

**One known gap, stated rather than left.** `ip saddr` is an IPv4 match: a
packet with an IPv6 header does not match it and passes under the accept
policy. Setting the bridge interface instead — `iifname "virbr0"` — matches
regardless of address family and closes it, and that is what *pixelgo-ops* does
as soon as it knows the interface name. Until the hypervisor work provides it,
the IPv4 rules are what there is.

Everything above was demonstrated against real nftables with a network
namespace standing in for the VM, except the IPv6 gap: it follows from how
nftables matches work, but the machine this was built on has no IPv6 at all, so
it was reasoned and not observed. The test covers it and skips where IPv6 is
unavailable.

### Traffic auditing

Every request lands in *audit/traffic*: the time, the domain, allowed or
refused.

```bash
pixelgo-ops traffic              # everything
pixelgo-ops traffic --denied     # refusals only
```

```
Nov 18 11:24:19.467    ok      github.invalid
Nov 18 11:24:19.485    REFUSED notgithub.invalid
Nov 18 11:24:19.492    REFUSED evil-github.invalidate
```

The refusals are the interesting part. Not because they got anywhere — they
did not — but because they show you where the agent's reasoning went. An
unexpected request means its decisions took a direction you did not
anticipate, and that is worth reading.

Two details about reading it. The hostnames come from the agent, so control
characters are stripped before anything is printed — a log line can carry
terminal escape sequences, and the terminal is the last place to find that out.
And the timestamp is shown as tinyproxy wrote it, without a year, because
tinyproxy does not record one: supplying a year would be right for most of it
and wrong either side of New Year, in a way nobody would notice.

The log is also the simplest way to build the whitelist: you start with the
minimal list, look at what was refused, add what is justified.

### What domain filtering does not cover

A domain whitelist does not distinguish between actions on the same domain. A
*clone* and a *push* both go to GitHub, on the same port, over HTTPS. The
proxy sees the hostname, not what happens inside.

The simple solution: **no credentials in the VM.** No SSH key, no token, and
*push* fails on its own, without any network rule being needed.

The complete solution would be a service on the host that understands the git
protocol, lets *fetch* through and sends *push* into *pending/*. It does not
exist yet — see [Open questions](#open-questions).

For research, a tight whitelist means the agent cannot browse freely. The
usual path is a search API on the list, through which web access is mediated
rather than direct.

---

## Installation

*pixelgo-ops* works on Linux and on Windows. The inside of the virtual machine
is identical in both cases — Debian, with the same structure and the same
agent. What differs is only who starts the machine: KVM on Linux, Hyper-V on
Windows.

The commands are the same everywhere. Only steps 1 and 2 fork.

### Requirements

A processor with virtualization support, ~8 GB free on disk and 4 GB of RAM
available.

On Linux, check the support:

```bash
grep -cE 'vmx|svm' /proc/cpuinfo
```

On Windows, in PowerShell:

```powershell
systeminfo | Select-String "Virtualization"
```

If it reports that virtualization is unavailable, it is disabled in BIOS/UEFI
and has to be enabled from there.

Tested on Debian 13 and Windows 11.

> **The steps below have not yet been tested on all systems.** They are
> derived from the official documentation, not from real installations. They
> will be corrected as concrete results come in. If something does not work,
> open an issue — that is exactly the information missing right now.

### Step 1 — dependencies

**Linux**

```bash
sudo apt install qemu-system-x86 qemu-utils \
                 libvirt-daemon-system libvirt-clients \
                 virtinst
sudo usermod -aG libvirt $USER
```

Log out and back in, otherwise the group membership does not apply.

Verify:

```bash
systemctl is-active libvirtd     # must be: active
virsh list --all                 # must run without a permissions error
```

**On Ubuntu, the proxy may need one more step.** The tinyproxy package ships
`/etc/apparmor.d/tinyproxy`, and that profile normally lets tinyproxy read a
configuration only under `/etc/tinyproxy`. *pixelgo-ops* generates its
configuration in the ops directory, because it is derived from the allowlist
and rewritten on every `allow`. Under an enforcing profile the proxy starts,
the kernel refuses it the file, and tinyproxy reports that it could not open a
file that is plainly there.

`check` reports this as its own line when it sees such a profile, and `up`
explains it if it happens. The fix is a local override, which survives package
upgrades in a way that editing the profile does not:

```bash
echo '  owner ~/.pixelgo-ops/** r,' | sudo tee -a /etc/apparmor.d/local/tinyproxy
sudo apparmor_parser -r /etc/apparmor.d/tinyproxy
```

Use the real path, not `~` — AppArmor does not expand it.

**Windows**

Hyper-V, enabled from PowerShell as administrator:

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V -All
```

Restart, then verify:

```powershell
Get-VMHost
```

Hyper-V exists only on Windows Pro, Enterprise and Education. On Home it is
unavailable — see below.

**Why Hyper-V and not VirtualBox:** if you use WSL2 or Docker Desktop, you
already have Hyper-V running. WSL2 runs the Linux kernel inside a Hyper-V VM
and does not work without it. And Hyper-V and VirtualBox cannot run at the
same time — VirtualBox requires Hyper-V disabled, which stops WSL2 and Docker.

In other words, if you have a development environment on Windows, Hyper-V is
probably already there, and VirtualBox would break what you have.

**On Windows Home**, where Hyper-V is missing, what remains is
[VirtualBox](https://www.virtualbox.org/). Install with the default options,
then:

```powershell
VBoxManage --version
```

If it does not respond, add the installation directory to PATH, usually
*C:\Program Files\Oracle\VirtualBox*.

One thing to know up front: VirtualBox shares files through shared folders,
where read-only is enforced by the driver inside the virtual machine. On Linux
and on Hyper-V, the restriction comes from the outside. For experiments it
does not matter, but the difference is real.

### Step 2 — pixelgo-ops

**Linux**

```bash
git clone https://github.com/pixelgo-io/pixelgo-ops.git
cd pixelgo-ops
sudo make install
```

**Windows**

```powershell
git clone https://github.com/pixelgo-io/pixelgo-ops.git
cd pixelgo-ops
.\install.ps1
```

### Step 3 — initialization

```bash
pixelgo-ops init
```

Creates the structure and a configuration file with default values. Run once.

The location differs by system:

```
Linux     /srv/pixelgo-ops/
Windows   C:\pixelgo-ops\
```

On Linux, the command needs *sudo* because it writes into */srv*.

### Step 4 — your rules

*rules/* is empty after *init*. Put the document that governs the agent there
— the objective, the limits, what requires approval.

**The agent does not start with rules/ empty.** An agent with no written rules
has no way to follow them.

### Step 5 — verification

```bash
pixelgo-ops check
```

Changes nothing. It tells you what is missing before you start anything, every
problem at once rather than one per run, and exits non-zero if anything failed
so you can use it in a script.

Checked now: that the structure is there, that the configuration loads and its
values are usable, that the allowlist file exists, and that *rules/* holds
something — a directory of empty files counts as empty, because a file somebody
created and never filled in is not a set of rules.

Reported as not yet written: virtualization and hypervisor availability, and
whether the proxy is installed. Those wait on the backends, and *check* says so
rather than passing quietly on a machine where nothing could start.

---

## Usage

```bash
pixelgo-ops up               # creates and starts the VM, launches the agent
pixelgo-ops status           # what the engine says about itself
pixelgo-ops logs             # the end of the engine's log
pixelgo-ops logs --lines 50

pixelgo-ops pending          # list the approval requests
pixelgo-ops show <id>        # the contents of a request
pixelgo-ops approve <id>     # moves the request into approved/
pixelgo-ops reject <id>      # moves the request into rejected/

pixelgo-ops down             # clean shutdown
pixelgo-ops kill             # immediate stop, no cleanup
```

Of those, `init`, `check`, `status` and `logs` are implemented. The rest return
"not implemented" — see the issues.

### Talking to the engine

`status` and `logs` read from pixelgo's HTTP API over a unix socket. Both sides
have to name the same path: `ENGINE_SOCKET` in the configuration, which defaults
to `<OpsDir>/engine.sock`, and `PIXELGO_UNIX_SOCKET` when starting pixelgo.
Nothing enforces the agreement yet — `check` is where that belongs once it can
reach the engine.

```
$ pixelgo-ops status

  engine socket:  /srv/pixelgo-ops/engine.sock
  engine:         RUNNING
  version:        20.2
  contract:       1
  accepting work: yes
  vm:             not reported yet - the hypervisor backends are skeletons
```

The exit code distinguishes the three outcomes, so `status` is usable in a
script: `0` ready, `2` answering but not accepting work, `1` not answering at
all.

**Alive and ready are different states**, and the gap between them is where the
useful answers are. An engine that answers but is not ready is draining, or
cannot write to the directory where it records work — neither of which looks
like anything from the outside.

**The contract version is checked, not assumed.** ops serves its own copy of
pixelgo's web UI, so an engine that disagrees about the shape of the API is
refused before anything is served, rather than discovered later on a field that
moved.

`logs` strips control characters before printing. The lines come from an agent's
output and from pages it fetched, so a line can carry terminal escape
sequences; pixelgo returns the record as logged, on the principle that its copy
should be the record, and leaves the filtering to the client. `--follow` is not
implemented yet.

What `status` does not report is the VM, pending requests and the budget. The
first needs the hypervisor backends, the second needs the approval mechanism,
and the third needs the credential gateway — all three are skeletons, and it
names what it cannot see rather than leaving the list quietly short.

*up* takes care of everything: creates the VM, adds the virtiofs shares with
the correct read-only flags, mounts them on the inside and starts pixelgo.

The manual clicking in virt-manager disappears. That is the point of the tool.

### Where the code comes from

Two modes, your choice.

**Clone** — *pixelgo-ops* brings pixelgo from git into the VM. Clean,
reproducible, good when you are running someone else's agent.

**Mount** — you point at a local directory and it is mounted read-write. Your
working copy, your editor, your git history. Good when you are developing
pixelgo itself.

The isolation is the same in both cases. Only the source differs.

---

## What it does not solve

Isolation plus the whitelist covers a lot, but not everything.

**It does not distinguish actions on the same domain.** A *push* and a *clone*
look identical to a proxy that only sees the hostname. In practice this is
solved by not having credentials in the VM, not by network rules.

**It does not stop the agent from making mistakes in the workspace.** It can
break the project it is working on. That is what git is for, and that is why
backups remain your job.

**It does not judge content.** If a domain is permitted, everything coming
through it is permitted. A search API on the list can return anything.

**It does not replace written rules.** An agent that has no way to publish can
still make bad decisions inside its limits. The technical constraints cover
what can happen; the document in *rules/* covers what should happen.

---

## Open questions

Not decided yet. Open an issue if you have an opinion.

**The configuration format.** YAML is expected, but adds a parser. A flat
*KEY=value* file stays easy to read with *grep* and to use from a shell.
Command-line arguments only is the simplest and the worst for reproducibility.

**A gate for git.** A service on the host that understands the git protocol
would let *fetch* through and send *push* into *pending/*, instead of relying
on the absence of credentials. That is new software, which does not exist.
Possibly a separate component.

**Windows Home.** Hyper-V is missing there, so VirtualBox remains — with file
sharing that offers weaker guarantees than SMB on Hyper-V or virtiofs on
Linux. It remains to be seen whether two code paths for Windows are worth it,
or whether Home stays officially unsupported.

---

## Documentation

This README covers running the infrastructure. For the framework itself — what
pixelgo is, how workflows are defined, the API — see the
[pixelgo repository](https://github.com/pixelgo-io/pixelgo).

For booting the guest by hand the first time — the image, the overlay, the
seed, and what to look at — see [*docs/first-boot.md*](docs/first-boot.md).

For writing the document that governs the agent, see [*docs/*](docs/)
*(work in progress)*.

---

## Licence

MIT.
