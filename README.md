# VibePerf

Real network speed between two PCs or to any iperf3 server, and how much the delay grows under
load. For Windows.

VibePerf is a client and a server that speak iperf3's protocol, so it tests against any iperf3
server that asks for no password (Linux, a NAS, OPNsense, pfSense) or against VibePerf on another
PC. TCP and UDP; normal, reverse and both ways at once; 1 to 8 streams. A live graph while it runs,
retransmitted bytes as Windows counts them (never a made-up number), the latency while the link is
loaded with a bufferbloat grade, and a history of your tests. It is written in Rust with a native
Slint interface, with no browser engine inside.

## What it does and doesn't do

- **As a client** it connects only to the host you type, on the port you choose (5201 unless you
  change it).
- **As a server** it listens on that port (TCP and UDP) until you stop it. A per-user app can't
  open Windows Firewall, so the first **Start server** asks once for admin rights (one Windows
  prompt) and a short helper adds two inbound rules for VibePerf alone, for your local subnet
  only and on Private networks only. The helper removes them again when you stop the server or
  close VibePerf, and after a crash too. On a network Windows calls Public (a cafe's Wi-Fi, and
  often a new network at home) the rule would not apply, so VibePerf asks nothing and tells you to
  set the network to Private in Windows Settings and start the server again if other PCs should
  reach the server. A Domain network (a company's) cannot be used for this. Where a firewall rule
  of your own already lets other PCs in on that port, they reach the server on any network. If you say
  no to the Windows prompt, VibePerf still works as a client. VibePerf itself never runs elevated. The helper is this
  same program, VibePerf.exe, started again with administrator rights. The Windows prompt shows
  its publisher. Check it before you agree. It also works when a standard user types an
  administrator's name and password (or PIN) at the Windows prompt.
- **A test it serves** lasts at most an hour, and ends when the other PC stops sending data, or
  stops taking a TCP test's data, for 120 seconds. A UDP test in which only the server sends
  (reverse) is not watched so: it runs for the time the client asked plus 40 seconds, or an hour
  when the client asked for an amount of data instead of a time, unless the client closes its
  connection or you stop the server. A both-ways UDP test is watched on the data the server
  receives. A client may ask for socket buffers of up to 64 MiB each and 256 MiB for the whole test.
  An iperf3 client that asks for more, such as a test longer than an hour or a buffer over 64 MiB a
  socket, is refused with iperf3's own error, which may not name the limit.
- **Keeps** its settings in `%APPDATA%\com.tedkj.vibeperf` and the last 200 tests in
  `%LOCALAPPDATA%\com.tedkj.vibeperf`. Run from a USB stick (or with a file named `portable` next
  to the exe) it keeps them in `VibePerf-data` beside the exe instead, and writes nothing to the
  PC's profile or registry. A copy on the drive that holds Windows or your AppData folder is never
  taken for a stick: only a file named `portable` makes it portable. What stays on the PC: the
  firewall rules the server asks for (only while it runs), any block rules you choose to remove, and
  what Windows records of every program run (Prefetch, recent-programs lists). A rule left behind,
  by a power cut for example, is cleared when you next start the server on a Private network and agree to the firewall
  question, or when you press Remove in server mode (one Windows prompt). Just running VibePerf
  does not clear it. On a stick that cannot be written, the settings and tests it finds there are
  used and new ones last until VibePerf closes.

## What it connects to

Only the PCs you test with, your router and your DNS servers (for the latency under load and the
names), and getvibeware.com when you press About's "Check this install". No accounts, no ads, no
telemetry.

"Check this install" fetches the signed release list from there. The signature part of the check
stays offline, so it does not ask whether the signing certificate was revoked. It compares each
file with the signed release list instead. An old copy of that list can hide that a newer version
exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibePerf-cli.exe`, installed beside `VibePerf.exe` (by default in
`%LOCALAPPDATA%\Programs\VibePerf`), is VibePerf for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibePerf-cli.exe run 192.168.1.10` in PowerShell waits for it and captures the answer.
`VibePerf-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibePerf can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibePerf's own data folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `run <host[:port]> [--udp] [--reverse\|--both] [--streams 1-8] [--for 10s] [--rate 100M] [--no-latency] [--outside] [--private] [--keep [--label text]]` | One test against a machine running the other end, as the window's client does: each way's rate (the receiver's count, the sender's beside it), retransmitted bytes, UDP loss and jitter, the latency while the link is loaded with its grade, the link, the per-second series, and the window's One line and As text copies |
| `serve [--port 5201] [--for 10m] [--loopback]` | The other end of a test, as the window's **Start server**, with an end (`--for`, 24 h at most), only where Windows Firewall asks nothing |
| `start run ...`, `start serve ...`, `status <id>`, `stop <id>`, `runs` | The same in the background, its answer so far, ending it early, and the list |
| `info [--private]` | This PC's adapters and links: which networks count as its own, each link's speed, the addresses another PC reaches it at (the window's Reach me at), and whether the connection is metered |
| `history [--host text] [--limit 20] [--private]` | The window's saved tests, newest first, to compare a new run with older ones |
| `label <id> <text> \| --remove` | The window's label field for a saved test |

`serve` makes this PC the other end, as the window's **Start server** does, on every address of
this PC, but only where Windows Firewall would ask nothing for `VibePerf-cli.exe`: the firewall
off on the active networks, or an allow rule for `VibePerf-cli.exe` already covering the port
(the window's own rule names `VibePerf.exe`). Otherwise it is refused (`error.state` `firewall`,
the reason in `detail`) before anything listens; `--loopback` serves on 127.0.0.1 with no
question at all. It never writes the firewall or starts the admin helper, and it always ends
(`--for`, 10 minutes by default). While it serves, any machine that reaches the port can run a
test against it, as with the window's server. A test floods every link it crosses, so `run` tests only machines on this PC's
own network: an address on the subnet of an adapter that is up and is a hardware Ethernet or Wi-Fi
adapter (or Hyper-V's virtual switch on one), reached on that adapter directly, and this PC itself.
VPN, tunnel, PPP and mobile adapters don't count; a public address, a private range behind a VPN
or a router, CGNAT and link-local need `--outside`. A name is looked up once, through Windows (a
name of one label may go out by LLMNR or mDNS to every device on the local network, as for any app
on this PC), the address class is judged on what it resolved to, and the test goes to exactly that
address. One test or serve at a time, foreground or background; `--for` is whole seconds, 10 s by
default and 5 minutes at most (a metered connection is said in `metered`, never refused); 1 to 8
streams; UDP from 1 kbit/s to 100 Gbit/s each way: the window's limits. A test that fails (nothing listening, the server busy)
is a result with `outcome.why` as a code, not an error. Numbers the server sends that cannot be
true (more received than this PC sent, lost above the packets counted) are left out and named in
`peer_claim_rejected`, and where a rate is the server's own count the result says so
(`counted_by`). IPv6 addresses that identify your network or a device (global ones, and ones built
from a hardware address, as a router's link-local address often is) are masked, and the labels you
gave tests in the window withheld, unless `--private`. The command line adds to the window's
history only when asked: `run --keep` (with `--label`) files the finished test as the window files
its own, and `label` names a saved test, both under the lock the window's history takes for its
own writes, so neither drops the other's change; a damaged history is never written.

A background run (`start`) leaves the terminal's job when the job allows it, so it keeps running
after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old file is
gone once the run starts.

A real run against this PC, where nothing listened, trimmed where it says `...`:

```text
> VibePerf-cli.exe run 127.0.0.1 --for 2s --no-latency
{
  "app": "vibeperf",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "run",
  "ok": true,
  "result": {
    "summary": "The test against 127.0.0.1 failed: nothing listens on port 5201 there (no VibePerf or iperf3 server runs).",
    "one_line": "failed: nothing is listening on 127.0.0.1:5201 (connection refused) (2 s TCP)",
    ...
    "target": {
      "host": "127.0.0.1",
      "address": "127.0.0.1",
      "zone": null,
      "port": 5201,
      "network": "loopback",
      "outside_why": null
    },
    ...
    "metered": false,
    "phase": "done",
    "elapsed_s": 0.0,
    "outcome": {
      "kind": "failed",
      "at_s": null,
      "why": "nothing_listening",
      "reason": "nothing is listening on 127.0.0.1:5201 (connection refused)"
    },
    "directions": [],
    ...
  }
}
```

It never opens a window or a dialog, never asks for administrator rights, listens only for
`serve`, never changes the firewall, never checks for updates, and changes the window's history
only when asked (`run --keep`, `label`), never its settings or recent hosts. `VibePerf.exe` itself
is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibeperf/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, `VibePerf.exe`, `VibePerf-cli.exe` and the uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (the certificate's name; right-click, Properties › Digital Signatures). Compare
the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePerf_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibePerf_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibePerf.exe`; it keeps what it saves in `VibePerf-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

Uninstalling (Settings › Apps) removes the two exes, the licence files, the Start menu shortcut and
the uninstall entry. Your settings (`%APPDATA%\com.tedkj.vibeperf`) and test history
(`%LOCALAPPDATA%\com.tedkj.vibeperf`, also where the command line keeps its background runs) stay
where they are, so a reinstall finds them. A `VibePerf-data` folder beside the exe stays too, with
the tests of every PC that copy was used on, and the uninstaller says where it is. Delete those
folders if you want them gone.

## What is in this repository

| Folder | What it is |
|--------|-----------|
| `src/` | The app: iperf3's protocol, the client and the server, latency under load, the firewall helper, and the command line (`cli.rs`, `bin/vibeperf-cli.rs`). |
| `ui/` | The Slint interface (the VibeWare design system in `ui/vibeware/`). |
| `assets/` | The icon and the manifest. |
| `installer/` | The NSIS installer and its build script. |
| `vendor/` | No crates: Slint 1.19.1 has the repaint fix the app once patched in; `vendor/README.md` says what it was. |

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins version 1.99.1, and
rustup picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibeperf.exe`, its command line at
`target\release\vibeperf-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities and a handful of
"unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibePerf_<version>_x64-setup.exe`, and the portable zip beside it. It
needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
