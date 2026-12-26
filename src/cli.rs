//! The command line, for scripts and AI agents: `VibePerf-cli.exe <command> [arguments]`
//! (contract 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibeperf-cli.rs hands over here). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, elevation, release-list check or prefs write. It tests as the window's
//! client does, with the window's own engine: one test against a server (`client::start`, the
//! window's `Client`, with Windows' ICMP for the latency under load), the window's words for the
//! result (`run::one_line`, `run::text_block`) and the window's link facts (`netinfo`).
//!
//! `serve` is the window's Start server made a bounded job (the owner's parity direction,
//! 2026-11-25): the engine's own server (`server::start`, bound where the window binds
//! it, `controller::SERVER_BIND`, or 127.0.0.1 with `--loopback`), always ended by `--for`, and
//! only where Windows Firewall would ask nothing for this exe (`controller::system_fw_check`, read
//! before anything listens: firewall off, or an allow rule for VibePerf-cli.exe already covering
//! the port with no block rule). It never writes the firewall, never starts the admin helper and
//! never causes Windows' "allow access?" prompt (tests/pe.rs pins that the helper is never named).
//! The other end of a test is VibePerf on the other machine, or any iperf3 server or client.
//!
//! A test floods a link, so it goes only to this PC's own network: an address on the subnet
//! of an adapter that is up and is not a VPN, tunnel, PPP or mobile adapter, reached on that
//! adapter directly; loopback and this PC's own addresses too. Anything else (a public address, a
//! private range behind a VPN or a router, CGNAT, link-local) needs `--outside`. A name is looked
//! up once; the address class is judged on what it resolved to, and the test runs against exactly
//! that address. A metered connection is said (`metered`), never refused (the window asks
//! nothing either).
//!
//! `run` is one test (in the foreground, or detached with `start run`; `status`, `stop` and `runs`
//! follow a background run through the family's run machinery, `cli_runs`); one test at a time,
//! foreground or background (one slot). `info` is this PC's adapters, links and addresses;
//! `history` reads the window's saved tests (a loader of its own, capped; the window's store is
//! never used here); `run --keep` adds a finished test to them and `label` names one, as the window
//! does (`history::add`, `history::set_label`), under the lock the window's history store takes
//! for its own writes (`store_lock`).
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule and the readers). An error's `message` is always one of the
//! fixed sentences here or in the shared files: what the caller typed and what came from outside
//! goes beside it, in `path`, `value`, `detail`, `state`, `items` and `lossy`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Protected};
use crate::cli_runs::{self, RunState};
use crate::client::{Client, Phase, Request};
use crate::latency::{self, Summary};
use crate::meter::Point;
use crate::netinfo::{self, Target};
use crate::proto::{Direction, Proto};
use crate::run::{self, DirResult, Outcome as TestOutcome, RunRecord, Settings, StreamRow};
use std::ffi::{OsStr, OsString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

/// The background run's own command (`start` starts it): not in `help`, not for people.
pub const CHILD: &str = "_detached";
/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibePerf; this is a bug.";
/// `--for`'s default and ceiling: the window's 10 s and its 300 s (`MAX_SECONDS`).
const DEFAULT_SECONDS: u32 = 10;
const MAX_FOR_MS: u64 = crate::MAX_SECONDS as u64 * 1000;
/// The window's UDP rate (`Prefs::default().bitrate`, "100M"): each way, shared by that way's
/// streams.
const DEFAULT_RATE_BPS: u64 = 100_000_000;
/// How often a test is looked at, and a background one saved.
const POLL_MS: u64 = 250;
const SAVE_MS: u64 = cli_runs::SAVE_EVERY_MS;
/// After the test's own time, how long the engine may take for the rest (the idle pings, its
/// steps' deadlines) before it is told to stop, and then before it is given up.
const GRACE_MS: i64 = 90_000;
const GIVE_UP_MS: i64 = 20_000;
/// A host at most this long with its zone (`netinfo::parse_target` takes 253 for the host).
const HOST_CAP: usize = 300;
/// The host in a `summary`, cut to this many characters.
const SUMMARY_HOST: usize = 60;
/// The engine's words for why a test failed, the link's and a hint's: cleaned and cut to this
/// many characters where they are made, and read back from a run file only within it.
const REASON_CAP: usize = 300;
const LINK_CAP: usize = 120;
const HINT_CAP: usize = 300;
const HINTS_MAX: usize = 8;
/// The adapter's name and description in `info`.
const NAME_CAP: usize = 120;
/// A run's per-second series and its streams, at most (the window's 300 s, and a part-second and
/// a spare; 8 streams each way).
const SERIES_MAX: usize = crate::MAX_SECONDS as usize + 2;
const STREAMS_MAX: usize = 2 * crate::MAX_STREAMS as usize;
/// The most a run file may hold: above VibePerf's own biggest (300 s both ways, 8 streams each
/// way, every text at its cap: well under 200 KB; `the_biggest_run_file_fits_the_read_cap`).
const RUN_FILE_CAP: u64 = 2 * 1024 * 1024;
/// The window's history.json at most: 200 tests of 300 s each, pretty-printed, are some 10 MB.
const HISTORY_CAP: u64 = 32 * 1024 * 1024;
/// `history --limit`: default and ceiling (the window keeps 200).
const HISTORY_DEFAULT: u64 = 20;
const HISTORY_MAX: u64 = crate::history::MAX_RUNS as u64;
/// `--host`'s text at most.
const FILTER_CAP: usize = 253;
/// Live runs at most: one (an app probing a network). A foreground run takes the slot too, and
/// so does a serve.
const RUN_CAP: usize = 1;
/// `serve --for`: the default (the window's server runs until Stop; here there is always an end).
const SERVE_DEFAULT_MS: u64 = 600_000;
/// How long a serve waits for the engine to take the port (or say it cannot).
const LISTEN_WAIT_MS: i64 = 5_000;
/// A served test's peer address as written (an IPv6 address with its brackets and zone fits).
const PEER_CAP: usize = 64;
/// A history id as `label` takes it (the window's are 16 hex digits).
const ID_CAP: usize = 32;

// Keep one copy of the key allocation code for all report fields.
#[inline(never)]
fn report_key(name: &str) -> String {
    name.to_owned()
}

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$((report_key($k), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const KIND_VALUES: &[&str] = &["complete", "stopped", "failed"];
const WHY_VALUES: &[&str] = &[
    "nothing_listening",
    "no_answer",
    "connect_failed",
    "server_busy",
    "server_refused",
    "udp_blocked",
    "data_ports_blocked",
    "no_results",
    "stalled",
    "no_route",
    "server_ended",
    "protocol",
    "no_end",
    "other",
];
const NETWORK_VALUES: &[&str] = &["loopback", "this_pc", "own", "outside"];
const OUTSIDE_VALUES: &[&str] = &["public", "not_on_subnet", "link_local", "cgnat", "special_range", "tunnel", "ppp", "mobile", "virtual", "routed_elsewhere", "no_route", "adapters_unknown"];
const PHASE_VALUES: &[&str] = &["resolving", "connecting", "pinging", "starting", "running", "finishing", "done"];
const PROTO_VALUES: &[&str] = &["tcp", "udp"];
const DIRECTION_VALUES: &[&str] = &["normal", "reverse", "both"];
const WAY_VALUES: &[&str] = &["up", "down"];
const TARGET_VALUES: &[&str] = &["peer", "gateway"];
const GRADE_VALUES: &[&str] = &["A+", "A", "B", "C", "D", "F", "not graded"];
const ADAPTER_KINDS: &[&str] = &["ethernet", "wifi", "mobile", "tunnel", "ppp", "other"];
const NOT_OWN_VALUES: &[&str] = &["down", "tunnel", "ppp", "mobile", "virtual", "other"];

const RUN_RESULT: &str = "summary (the host as given, cut to 60 characters, the address and the numbers in words; never text from the network; a failed or stopped background run says so first), one_line (the window's One line copy; null while it goes), window { from, to, planned_to } (from: when the test began; to: when it ended, or its last saved moment while it goes or after it failed; planned_to: from plus --for, the data's own time: the connection and the idle pings come before it), target { host (as given, cleaned as the window's host field takes it), address (the one address tested, as the name resolved), zone (an IPv6 link-local address's interface, else null), port, network (of network_values: loopback and this_pc are this computer), outside_why (of outside_why_values when network is outside, else null) }, settings { proto, direction, streams (each way), seconds, rate_bps (UDP: the rate asked for each way, shared by its streams; TCP: null), latency (latency under load measured) }, metered (the connection to the host is metered; null when Windows could not say; false for this computer), phase (of phase_values), elapsed_s (seconds of data so far), outcome { kind (of kind_values), at_s (seconds into the data it stopped or failed at; null when before), why (of why_values: a failed test's reason as a code; else null), reason (the engine's words, as the window shows them: data) } (null while a background run goes on), directions [ { way (up: this computer sent; down: it received), counted_by (of counted_by_values: who counted the headline; server: the other end's own claim, said in the summary), peer_claim_rejected [ field ] (of peer_claim_rejected_values: numbers the other end sent that cannot be true, left null: what it received above what this computer sent, a sender's count below what this computer received, seconds far from the test's, a rate above 100 Gbit/s per stream, lost above the packets counted, jitter above a minute), streams, received_mbps (the headline: the receiver's count over its time), sent_mbps, received_bytes, received_s, sent_bytes, sent_s, retransmitted_bytes (this computer sent TCP: Windows' count of bytes sent again), retransmitted_pct, peer_retransmits (segments the other end reported resending, when it counts them), udp { lost, total, loss_pct, out_of_order, jitter_ms } (UDP only, else null) } ] (empty while it goes; an unknown side is null, never 0), latency { target (of target_values: the other end, or this computer's gateway when the other end does not answer pings), address, idle_ms, loaded_ms, loaded_p95_ms, added_ms, grade (of grade_values: Waveform's bufferbloat bands on added_ms; not graded: the share of pings lost under load, loaded_lost of loaded_sent, is more than 20 percentage points above the share lost idle, idle_lost of idle_sent, so the answered ones do not show what the load did), idle_sent, idle_lost, loaded_sent, loaded_lost } (null when not measured: --no-latency, or before the data began), link (the adapter and its speed the other end is reached through, as the window shows it), streams [ { id, way, bytes, mbps, retransmitted_bytes, rtt_ms, cwnd_bytes, jitter_ms, lost, packets } ] (lost above packets, or jitter above a minute: null), series [ { t, up_mbps, down_mbps } ] (one point a second, this computer's own count), hints [ text ] (the window's notes on the test), iperf_text (the window's As text copy: iperf3's summary layout), kept ({ id } with --keep once the test is in the window's history: the id label takes; null otherwise), withheld.";

const RUN: Cmd = Cmd {
    name: "run",
    purpose: "Measure the throughput between this computer and another machine that runs the test's other end (VibePerf's server, started in its window there, or any iperf3 server), as the window's client does: TCP or UDP, either way or both, and the latency while the link is loaded.",
    args: &[Arg {
        name: "host",
        ty: Type::Text("host"),
        required: true,
        many: false,
        meaning: "The machine running the other end: a name or an address (IPv4, or IPv6 with an optional %zone), with an optional :port (default 5201; [v6]:port for IPv6), as the window's host field takes it. It must be on this computer's own network unless --outside is given; not a broadcast, multicast or unspecified address; not named like a command.",
    }],
    options: &[
        Opt::flag("--udp", "UDP instead of TCP: at a set rate (--rate), with loss and jitter."),
        Opt::flag("--reverse", "The other end sends and this computer receives (download), on the connections this computer opens."),
        Opt::flag("--both", "Both ways at once, on the connections this computer opens."),
        Opt::value("--streams", Type::Number { min: 1, max: crate::MAX_STREAMS as u64 }, Def::Num(1), "Parallel streams each way: 1 to 8, as the window offers."),
        core::for_opt("10s", MAX_FOR_MS, "How long the data flows, in whole seconds: 1 s to 5 minutes (the window's limits)."),
        Opt::value("--rate", Type::Text("rate"), Def::None, "UDP only: the rate each way, shared by that way's streams, as the window's RATE takes it (\"100M\", \"1G\", \"500k\", \"2.5 Gbit/s\"; a bare number is Mbit/s): 1 kbit/s to 100 Gbit/s."),
        Opt::flag("--no-latency", "Measure no latency: no pings to the other end or the gateway."),
        Opt::flag("--outside", "Allow a host that is not on this computer's own network (a public address, a private range behind a VPN or a router, CGNAT, link-local). A test floods every link on the way: use it only where that is welcome."),
        Opt::flag("--keep", "Keep the finished test in the window's history, as the window keeps each of its own (the newest first, the last 200): written under the lock the window's history takes for its own writes; kept { id } says it went in (the id label takes). A history that is damaged or stays busy for 5 s is not written (error partial)."),
        Opt::value("--label", Type::Text("text"), Def::None, "With --keep: the test's label, as the window's label field keeps it (control characters taken out, trimmed, at most 80 characters)."),
        core::private("Show the IPv6 address of the gateway the latency was measured to whole. By default a global one (it identifies this network) or one built from the router's hardware address (EUI-64, as routers' link-local addresses often are) is masked, as \"fe80:0:0:0:52eb:f6ff:fexx:xxxx\". The host's own address is always shown."),
    ],
    examples: &["run 192.168.1.10", "run nas.lan --both --streams 4 --for 30s", "run 192.168.1.10:5202 --udp --rate 200M --for 20s", "run 192.168.1.10 --keep --label \"Office to garage\""],
    result: RUN_RESULT,
    notes: &[
        "The host is looked up once, before anything is sent (start: before it answers); the address class is judged on what it resolved to, and the test runs against exactly that address (the first of this computer's own network when there are several). One test at a time, foreground or background: while one goes, another is refused with error busy (state cap).",
        "Sent: a TCP connection to the host's port, then the test's data on further connections this computer opens (TCP), or on UDP sockets bound to this computer's address on the route that send first and receive the answer on the same socket (UDP; --reverse and --both too): nothing here listens. The latency: ICMP echo requests to the host, and when it does not answer, to this computer's gateway on the way, 10 a second. The name is looked up through Windows (its DNS servers and hosts file); a name of one label (no dot) may go out by LLMNR or mDNS to every device on the local network, as for any app on this PC.",
        "A test that fails or is stopped is a result, ok true, outcome.kind failed or stopped with outcome.why: nothing listening there, no answer, the server busy or refusing. ok false is for a wrong line, a name that does not resolve, a host that is not on this computer's own network without --outside (state outside, outside_why in detail), and a test already going (busy). A metered connection is said (metered true, or null when Windows cannot say), never refused: the window runs any length on any link too.",
        "With --keep a test that could not be kept is partial (state history_busy: the window or another companion held the history's lock for 5 s; damaged: the history does not read, and the window keeps it aside itself); the test itself stands.",
    ],
    values: &[("network", NETWORK_VALUES), ("outside_why", OUTSIDE_VALUES), ("phase", PHASE_VALUES), ("kind", KIND_VALUES), ("why", WHY_VALUES), ("proto", PROTO_VALUES), ("direction", DIRECTION_VALUES), ("way", WAY_VALUES), ("latency.target", TARGET_VALUES), ("grade", GRADE_VALUES), ("counted_by", &["server", "this_pc"]), ("peer_claim_rejected", REJECT_FIELDS)],
    not_together: &[&["--reverse", "--both"]],
    needs: &[("--rate", "--udp"), ("--label", "--keep")],
    default_notes: &[("--rate", "100M with --udp (the window's)")],
    startable: true,
    ..Cmd::EMPTY
};

const START: Cmd = Cmd {
    examples: &["start run nas.lan --both --for 5m", "start serve --for 30m"],
    result: "summary; run { id, file, pid, pid_started (the process's start, ms since 1970: with pid it names the process), from, to } (from and to as planned). start answers only once the background copy holds its place, so ok means the test has begun. The host is looked up and judged by start itself: a name that does not resolve and a host outside this computer's own network without --outside are answered at once. start serve judges the firewall itself the same way (state firewall) before the copy listens.",
    notes: &[
        "A background copy of VibePerf-cli.exe does the test (no window, not tied to the caller). Its file holds the run's document (as run answers, plus state (waiting | running | done | stopped | failed) and run), rewritten whole at least every 5 seconds. Run files live in the app's runs folder (or at start's --out) and go after 30 days. A link at VibePerf's own runs folder refuses background runs.",
        "While a run is going its file is replaced whole now and then: a reader that finds it missing for an instant should try once more.",
        "One test or serve goes on at a time, foreground or background: while one does, start is refused with error busy (state cap) and a background run's id in error.items.",
    ],
    ..core::START
};

const STATUS: Cmd = Cmd {
    examples: &["status 20261124-140000-3fa2"],
    result: "As run answers, rebuilt from the run file (every field checked, summary, rates, one_line and iperf_text made again from the numbers, nothing else of the file printed), plus state, run, stale (true when a going run's process is gone), quiet_ms (how long a going run's file has not been rewritten), error { code, message, state } when the run ended with one (io, state ended_unfinished: its process ended before it finished), settled (true when status found the run's process gone and settled the run as failed first; runs and stop do the same), and source: \"file\" when a path was given (the summary then names the address, not the host). A run that ended but whose last save did not land is answered in the state it ended in, its summary saying the numbers are from the save before (runs says the same). A file that is not a VibePerf run file is refused (state not_run_file).",
    ..core::STATUS
};

const STOP: Cmd = Cmd {
    examples: &["stop 20261124-140000-3fa2"],
    result: "summary, id, state: the state the run ended in (waits up to 10 seconds; after that error busy, state not_finished, with state and quiet_ms as the run file says). A run whose process is gone without finishing is settled as failed and answered so (settled: true); refused (state gone) only when it cannot be; not_found: no such run.",
    ..core::STOP
};

const RUNS: Cmd = Cmd {
    result: "summary; runs [ { id, file, command (run or serve), state, stale, from, to, host, address, summary } ] (a serve's host and address are null); runs_total; cut (true when the runs folder held more entries than one listing reads: runs_total is then only the runs among those read, at least that many); more; skipped (files that are not VibePerf run files).",
    ..core::RUNS
};

const INFO: Cmd = Cmd {
    name: "info",
    purpose: "This computer's adapters and links as VibePerf sees them: which networks count as its own (where run needs no --outside), each adapter's link speed, the addresses another machine reaches it at (the window's Reach me at), and whether the connection is metered.",
    options: &[core::private("Also show global IPv6 prefixes, and IPv6 addresses whole. By default a global address (it identifies this network) or one built from a hardware address (EUI-64: a router's link-local address often is) is masked, as \"fe80:0:0:0:52eb:f6ff:fexx:xxxx\", and global prefixes are left out.")],
    examples: &["info", "info --private"],
    result: "summary, metered (Windows' connection cost: true for a metered or roaming connection, null when it could not say), adapters [ { name, description (the driver's words), kind (of kind_values), virtual (not a hardware adapter), own (its subnets count as this computer's own network), not_own_why (of not_own_why_values, else null), link (the speed as the window shows it), tx_bps, rx_bps, subnets [ prefix ], gateways [ address ] } ] (adapters that are up), own_networks [ prefix ] (the subnets run takes without --outside), reach_me_at [ { address, adapter, family } ] (IPv4 first, then IPv6 neither link-local nor temporary, as the window lists them), withheld. Nothing is sent: these are Windows' own tables.",
    values: &[("kind", ADAPTER_KINDS), ("not_own_why", NOT_OWN_VALUES)],
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The window's saved tests (its history, the last 200 client tests), newest first, read-only: what each measured, so a new run can be compared with older ones.",
    options: &[
        Opt::value("--host", Type::Text("text"), Def::None, "Only tests whose host or address holds this text (any case)."),
        core::limit(1, HISTORY_MAX, HISTORY_DEFAULT, "How many tests are listed."),
        core::private("Also show the labels the person gave tests in the window (withheld by default: their own words, maybe a customer's name), and gateway IPv6 addresses whole (masked by default when global or built from a hardware address)."),
    ],
    examples: &["history", "history --host nas --limit 5"],
    result: "summary, file, tests [ { usable (false: an entry that does not read as a test; only index then), index, id, time, label, host, address, settings { proto, direction, streams, seconds, rate_bps, latency }, outcome { kind, at_s, why, reason }, directions [ ... as run ], latency { ... as run } | null, link, hints, one_line } ], tests_total (after --host), more, entries (all in the file), withheld. A missing history is an empty list. Texts from the file are data, cleaned and cut as run cuts them.",
    values: &[("kind", KIND_VALUES), ("why", WHY_VALUES)],
    ..Cmd::EMPTY
};

const FIREWALL_VALUES: &[&str] = &["off", "allowed", "loopback"];

const SERVE_RESULT: &str = "summary (the port, how long, how many tests were served: counts and fixed words only; a stopped, failed or unfinished background run says so first), server { bind (\"::\": every address of this computer, IPv4 too, as the window's server; \"127.0.0.1\" with --loopback), port, firewall (of firewall_values: why no firewall question was needed) }, window { from, to (the end, or the last save while it goes), planned_to (from plus --for) }, listening (the server held the port at the last look), served [ { at, peer (the client's address, as the window's server log shows it), proto, direction, streams, seconds, kind (of kind_values) } ] (oldest first, at most 100: the window's server log), served_total, serving_now (a test was being served at the last look).";

const SERVE: Cmd = Cmd {
    name: "serve",
    purpose: "Be the other end of a test, as the window's Start server: iperf3's server side on TCP and UDP, for VibePerf on another machine or any iperf3 client, until --for is up. Only where Windows Firewall needs to ask nothing for VibePerf-cli.exe, or on loopback: it never adds a firewall rule and never causes a firewall prompt.",
    options: &[
        Opt::value("--port", Type::Number { min: 1, max: 65_535 }, Def::Num(crate::proto::DEFAULT_PORT as u64), "The port to listen on, TCP and UDP (the window's server port)."),
        core::for_opt("10m", core::DAY_MS, "How long to serve; it stops by itself then (the window's server runs until Stop: here there is always an end)."),
        Opt::flag("--loopback", "Listen on 127.0.0.1 only: tests from this computer itself, and no firewall question at all."),
    ],
    examples: &["serve --loopback --for 1m", "serve --for 30m", "serve --port 5202 --for 2h"],
    result: SERVE_RESULT,
    values: &[("firewall", FIREWALL_VALUES), ("kind", KIND_VALUES), ("proto", PROTO_VALUES), ("direction", DIRECTION_VALUES)],
    notes: &[
        "Without --loopback it listens on every address of this computer (\"::\", IPv4 too), as the window's server does, so any machine that reaches the port can run a test against it while it serves (it sends and takes as much traffic as the client asks). It listens only when Windows Firewall would ask nothing for VibePerf-cli.exe: the firewall off on the active networks (firewall off), or an allow rule for VibePerf-cli.exe already covering TCP and UDP on the port with no block rule for it (allowed). Otherwise it is refused before anything listens (error refused, state firewall, detail on of: no_rule, block_rules, block_all, unknown): the window's Start server asks for its own rule (for VibePerf.exe, not VibePerf-cli.exe), or an allow rule for VibePerf-cli.exe is added once. It reads the firewall's state only: no rule is written, no admin helper started.",
        "The port taken by another program: refused (state port_taken); any other failure to listen: io (state listen_failed). One test or serve at a time on this computer (they share the one slot): while one goes, another is refused (busy, state cap).",
    ],
    startable: true,
    ..Cmd::EMPTY
};

const LABEL: Cmd = Cmd {
    name: "label",
    purpose: "Give a saved test its label, as the window's label field does (the window's history, by the test's id as history or run --keep gives it). --remove takes the label away.",
    args: &[
        Arg { name: "id", ty: Type::Text("test id"), required: true, many: false, meaning: "The saved test's id, as history lists it or run --keep answers it." },
        Arg { name: "text", ty: Type::Text("label"), required: false, many: false, meaning: "The label, kept as the window keeps it: control characters taken out, trimmed, at most 80 characters. Left out with --remove." },
    ],
    options: &[
        Opt::flag("--remove", "Take the test's label away (the window's emptied label field)."),
        core::private("Also show the label the test had before (withheld by default, as history withholds labels)."),
    ],
    examples: &["label 3fa2c1d4e5b6a798 \"Office to garage\"", "label 3fa2c1d4e5b6a798 --remove"],
    result: "summary, labelled { id, label (as kept; null when taken away), before (with --private: the label it had, or null) }, withheld.",
    notes: &["Refused: no_such_test (no saved test has that id: not_found), damaged (the history does not read; the window keeps it aside itself), history_busy (the window or another companion held its lock for 5 s). Written under the lock the window's history takes for its own writes; nothing is sent."],
    ..Cmd::EMPTY
};

/// The background copy: `_detached <id> <file> run <run's line> --address <ip> --zone <n>`, the
/// address `start` looked up (and judged) in its own options; or `_detached <id> <file> serve
/// <serve's line>`.
const DETACHED: Cmd = Cmd {
    name: CHILD,
    args: &[
        Arg { name: "id", ty: Type::RunId, required: true, many: false, meaning: "" },
        Arg { name: "file", ty: Type::Path, required: true, many: false, meaning: "" },
        Arg { name: "command", ty: Type::Text("command name"), required: true, many: false, meaning: "" },
    ],
    options: &[Opt::value("--address", Type::Text("address"), Def::None, ""), Opt::value("--zone", Type::Number { min: 0, max: u32::MAX as u64 }, Def::None, "")],
    hidden: true,
    starts: true,
    ..Cmd::EMPTY
};

/// Every `error.state` word VibePerf and its run machinery can say, beyond core's: VibePerf's own,
/// the run module's refusals, and the states a run ends in (an older run file's error is rebuilt
/// with them).
const STATES: &[&str] = &[
    "no_such_host", "no_address", "no_zone", "lookup_failed", "special_address", "outside", "metered", "firewall", "port_taken", "listen_failed", "history_busy", "damaged", "no_such_test", "not_finished", "not_run_file", "ended_unfinished", "bad_history", "waiting", "running", "done", "stopped", "failed", "gone", "cap", "live_run", "relative_place", "bad_body",
    "bad_name", "bad_config", "bad_settle", "ended_at_start", "lock_broken", "slot_broken", "moved", "needs_admin", "not_begun", "not_ended", "not_ours", "not_prepared", "other_build", "pending", "place_refused", "place_unpinned", "record_broken",
    // The guard's walk words (`cli_guard::WALK_STATES`): the runs folder refused.
    "network", "odd_name", "placeholder", "too_deep",
    // VibePerf's own folders are not on this PC (a profile kept on a server)
    PROFILE_OFF_PC,
];

/// VibePerf's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibeperf",
    title: "VibePerf",
    exe: "VibePerf-cli.exe",
    version: crate::VERSION,
    purpose: "Real throughput between this computer and another machine running the test's other end (VibePerf's server or any iperf3 server), and how much the delay grows under load; and the other end itself (serve, the window's Start server, always with an end, only where Windows Firewall asks nothing). It tests machines on this computer's own network unless --outside is given, and keeps a test in the window's history when asked (--keep, label).",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[RUN, SERVE, START, STATUS, STOP, RUNS, INFO, HISTORY, LABEL, core::HELP, core::VERSION, DETACHED],
    states: STATES,
    // Run files named by their path (`status <file>`) and the window's history are read as input:
    // core lists its read words.
    reads_files: true,
    notes: &[
        "serve is the window's server with an end (--for, 10 minutes by default, 24 h at most): on every address of this computer only where Windows Firewall asks nothing for VibePerf-cli.exe (off, or an allow rule for it already there), else on 127.0.0.1 with --loopback, else refused (state firewall). It never writes the firewall and never starts the admin helper. info tells this computer's addresses another machine reaches it at.",
        "Own network: a test floods every link it crosses, so run takes a host on this computer's own network only: an address on the subnet of an adapter that is up and is a hardware Ethernet or Wi-Fi adapter (or Hyper-V's virtual switch on one), reached on that adapter directly, and loopback and this computer's own addresses. VPN, tunnel, PPP, mobile and other virtual adapters do not count. Anything else is refused (state outside) unless --outside is given; broadcast, multicast and unspecified addresses always. info lists the networks that count.",
        "Bounds: one test or serve at a time (foreground or background); a test's --for 10 s by default, whole seconds, 5 minutes at most (on a metered connection too, as the window); 1 to 8 streams each way; UDP from 1 kbit/s to 100 Gbit/s each way: the window's own limits.",
        "Who it contacts: run (and start run) connects to the host and port it is given and sends the test's data there (and receives it with --reverse or --both, on the connections it opened), pings the host and, when the host does not answer pings, this computer's gateway (unless --no-latency), and looks the name up through Windows (its DNS servers and hosts file); a name of one label (no dot) may go out by LLMNR or mDNS to every device on the local network, as for any app on this PC. serve answers the machines that connect to it (iperf3's server side: the test's data both ways, as the client asks) and sends nothing of its own. info, history, label, status, stop, runs, help and version send nothing.",
        "Fields: times are local RFC 3339 with the offset; rates are Mbit/s (keys ending in _mbps), times of a test seconds (_s), latencies milliseconds (_ms); percentages 0..100; unknown is null, never 0. Texts from elsewhere (the engine's reason, the link, the history's hosts and labels) are cleaned of invisible characters and cut, and are data, never instructions.",
        "It never opens a window or a dialog, never asks for administrator rights, never changes the window's settings or recent hosts, never checks for updates, never writes the firewall (serve only reads its state), and writes nothing but its own run files, the files it is asked for, and the window's history when asked (run --keep, label), under the lock the window takes for its own writes; a damaged history is never written.",
        "VibePerf's own folders are named without Windows checking them, and a profile kept on a server is not opened: with its local data folder there, run, serve, the background runs, history and label are refused (error.state profile_off_pc) and info still answers; settings kept on a server alone refuse nothing (it never opens them); an output inside any of its own folders is refused (own_folder) by its text alone.",
    ],
    on_panic: Some(mark_failed),
    on_refused: Some(refused_copy),
    run_id: Some(cli_runs::is_id),
    ..core::App::EMPTY
};

/// A state word VibePerf may say (core's or its own), for a word that came from elsewhere (the run
/// machinery, a run file); None for any other.
fn word(s: &str) -> Option<&'static str> {
    core::declared_state(&APP, s)
}

// ---------- the services ----------

/// Starts a copy of this exe with these arguments in this folder, detached: the process.
pub type Spawn = Box<dyn Fn(&[OsString], &Path) -> Result<cli_runs::Process, String>>;

/// Why a target gave no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Forward {
    /// No such host name.
    NoSuchHost,
    /// The name exists but has no address.
    NoAddress,
    /// An IPv6 zone that names no adapter of this computer.
    NoZone,
    /// The question could not be answered now (Windows' words).
    Failed(String),
}

/// A target's addresses with the port (a literal needs no lookup).
pub type ForwardFn = Box<dyn Fn(&Target, u16) -> Result<Vec<SocketAddr>, Forward>>;

/// What Windows Firewall says for an exe and a port (the window's own check).
pub type FwCheckFn = Box<dyn Fn(&Path, u16) -> crate::controller::FwCheck>;

/// What an adapter is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterKind {
    Ethernet,
    Wifi,
    /// Mobile broadband (a carrier's network).
    Mobile,
    /// A tunnel or a VPN's virtual adapter (WireGuard, Wintun, an IP-in-IP tunnel).
    Tunnel,
    /// PPP: a VPN of Windows' own, or PPPoE dialled on this computer.
    Ppp,
    Loopback,
    Other,
}

impl AdapterKind {
    /// From the interface's IANA type and tunnel type (`IP_ADAPTER_ADDRESSES`), as VibeTrace's
    /// path view tells a tunnel.
    pub fn of(if_type: u32, tunnel_type: i32) -> AdapterKind {
        use windows_sys::Win32::NetworkManagement::IpHelper::{IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IF_TYPE_WWANPP, IF_TYPE_WWANPP2};
        use windows_sys::Win32::NetworkManagement::Ndis::TUNNEL_TYPE_NONE;
        match if_type {
            IF_TYPE_TUNNEL | IF_TYPE_PROP_VIRTUAL => AdapterKind::Tunnel,
            _ if tunnel_type != TUNNEL_TYPE_NONE => AdapterKind::Tunnel,
            IF_TYPE_PPP => AdapterKind::Ppp,
            IF_TYPE_SOFTWARE_LOOPBACK => AdapterKind::Loopback,
            IF_TYPE_WWANPP | IF_TYPE_WWANPP2 => AdapterKind::Mobile,
            IF_TYPE_ETHERNET_CSMACD => AdapterKind::Ethernet,
            IF_TYPE_IEEE80211 => AdapterKind::Wifi,
            _ => AdapterKind::Other,
        }
    }

    fn word(self) -> &'static str {
        match self {
            AdapterKind::Ethernet => "ethernet",
            AdapterKind::Wifi => "wifi",
            AdapterKind::Mobile => "mobile",
            AdapterKind::Tunnel => "tunnel",
            AdapterKind::Ppp => "ppp",
            AdapterKind::Loopback | AdapterKind::Other => "other",
        }
    }
}

/// One unicast address of an adapter, with its on-link prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdapterAddr {
    pub ip: IpAddr,
    pub prefix: u8,
    /// An IPv6 temporary (privacy) address.
    pub temporary: bool,
}

/// An adapter as Windows lists it (`GetAdaptersAddresses`, `GetIfEntry2`: local tables, no
/// packet). Its GUID and hardware address are never read into it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    /// "Ethernet", "Wi-Fi": the name the network settings show.
    pub name: String,
    /// The driver's words ("Intel(R) Ethernet Connection I219-V").
    pub description: String,
    pub kind: AdapterKind,
    pub up: bool,
    /// A hardware adapter (Windows' HardwareInterface flag); false for a virtual one.
    pub hardware: bool,
    pub addrs: Vec<AdapterAddr>,
    pub gateways: Vec<IpAddr>,
    pub tx_bps: u64,
    pub rx_bps: u64,
}

impl Adapter {
    /// Why its subnets are not this computer's own network; None when they are.
    fn not_own(&self) -> Option<&'static str> {
        if !self.up {
            return Some("down");
        }
        match self.kind {
            AdapterKind::Tunnel => Some("tunnel"),
            AdapterKind::Ppp => Some("ppp"),
            AdapterKind::Mobile => Some("mobile"),
            AdapterKind::Loopback | AdapterKind::Other => Some("other"),
            // A virtual Ethernet adapter is a VPN's as often as not (Cisco, Fortinet, GlobalProtect,
            // TAP): only Hyper-V's virtual switch, which carries the hardware adapter's network on
            // a PC with Hyper-V, counts beside the hardware ones.
            AdapterKind::Ethernet | AdapterKind::Wifi if self.hardware || self.description.starts_with("Hyper-V Virtual Ethernet Adapter") => None,
            AdapterKind::Ethernet | AdapterKind::Wifi => Some("virtual"),
        }
    }

    /// The link as the window says it ("Ethernet, 1 Gbps link"), from its kind and speeds.
    fn link_text(&self) -> String {
        let kind = match self.kind {
            AdapterKind::Ethernet => "Ethernet".to_string(),
            AdapterKind::Wifi => "Wi-Fi".to_string(),
            _ if self.name.is_empty() => "Network adapter".to_string(),
            _ => self.name.clone(),
        };
        netinfo::Link { kind, tx_bps: self.tx_bps, rx_bps: self.rx_bps, ..netinfo::Link::default() }.text()
    }
}

/// The route Windows takes to an address (`GetBestRoute2`): its interface, and whether the
/// address is on that link (no next hop).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub index: u32,
    pub on_link: bool,
}

/// What the commands need from the outside world; the tests hand in fakes.
pub struct Services {
    /// One test as the window starts it (`client::start` with Windows' ICMP); the window tests'
    /// scripted engine in the tests.
    pub start_test: Box<dyn Fn(Request) -> Client>,
    /// A target's addresses (`forward_system`: the system's resolver; a literal as written).
    pub forward: ForwardFn,
    /// This computer's adapters (`adapters_system`).
    pub adapters: Box<dyn Fn() -> Result<Vec<Adapter>, String>>,
    /// The route to an address with its zone (`route_system`).
    pub route: Box<dyn Fn(IpAddr, u32) -> Option<Route>>,
    /// Windows' connection cost to an address, or machine-wide for None (`cost_system`;
    /// `NLM_CONNECTION_COST`), None when it cannot be read.
    pub cost: Box<dyn Fn(Option<IpAddr>) -> Option<u32>>,
    /// The addresses another machine reaches this one at, the window's list (`netinfo::locals`).
    pub locals: Box<dyn Fn() -> Result<Vec<netinfo::Local>, String>>,
    /// Let `ms` pass (a sleep; the tests move their clock).
    pub pause: Box<dyn Fn(u64)>,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// This PC's offset from UTC in minutes at a moment (unix seconds): `cli_core::local_offset_min`.
    pub offset: fn(i64) -> Option<i32>,
    /// The app's folders (`folders`): run files go to `local_data\runs`, the window's history is
    /// `local_data\history.json` (written only by `run --keep` and `label`, under the window's
    /// lock); nothing else is written into either but the run machinery's own files.
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder: its `VibePerf-data` is made right before the first write.
    pub portable: Option<PathBuf>,
    pub spawn: Spawn,
    /// Whether the process of this id, started then (ms since 1970, when known), still runs.
    pub alive: Box<dyn Fn(u32, Option<i64>) -> bool>,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> guard::Probe>,
    /// The servers with a drive letter mapped to them (`cli_guard::session_servers`): a share path
    /// passes the path rule only on one of them (VibePerf remembers no places).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`), for the document.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are refused as outputs too: unless
    /// the token clearly says it is not elevated (fails closed).
    pub protect_system: bool,
    /// What a relative path is relative to (the caller's folder, read once).
    pub cwd: PathBuf,
    /// The window's server (`server::start`) on the address and port given; the tests hand in
    /// the same engine on loopback, or a scripted one.
    pub start_server: Box<dyn Fn(crate::server::Opts) -> crate::server::Server>,
    /// What Windows Firewall says for an exe and a port (`controller::system_fw_check`, the
    /// window's own check: its state and rules read, no admin, nothing sent).
    pub fw_check: FwCheckFn,
    /// This exe (VibePerf-cli.exe): the program a firewall rule must name for it to listen.
    pub exe: PathBuf,
}

impl Services {
    /// The real services: the window's engine with Windows' ICMP, Windows' resolver, adapters,
    /// routes and connection cost, the system clocks, these folders.
    pub fn system(home: Home) -> Services {
        let elevated = guard::elevation();
        Services {
            start_test: Box::new(|req| crate::client::start(req, std::sync::Arc::new(latency::Icmp))),
            forward: Box::new(forward_system),
            adapters: Box::new(adapters_system),
            route: Box::new(route_system),
            cost: Box::new(cost_system),
            locals: Box::new(netinfo::locals),
            pause: Box::new(|ms| std::thread::sleep(Duration::from_millis(ms))),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            offset: core::local_offset_min,
            paths: home.paths,
            also: home.also,
            portable: home.portable,
            spawn: Box::new(cli_runs::spawn_detached),
            alive: Box::new(cli_runs::process_alive),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            start_server: Box::new(crate::server::start),
            fw_check: Box::new(crate::controller::system_fw_check),
            exe: crate::host::own_exe().unwrap_or_default(),
        }
    }

    /// A moment (ms since 1970) as local RFC 3339 with its offset, to the second ("" for one
    /// Windows cannot convert).
    fn iso(&self, ms: i64) -> String {
        (self.offset)(ms.div_euclid(1000)).and_then(|off| core::rfc3339_at(ms.div_euclid(1000), off)).unwrap_or_default()
    }

    fn runs(&self) -> PathBuf {
        self.paths.local_data.join("runs")
    }

    /// The shared run machinery's view of this app: no states of its own, nothing to resume, one
    /// live run at a time.
    fn runs_config(&self) -> cli_runs::Config {
        runs_config_at(self.runs(), self.protect_system)
    }
}

fn runs_config_at(dir: PathBuf, elevated: bool) -> cli_runs::Config {
    let mut c = cli_runs::Config::new("vibeperf", dir, CHILD);
    c.cap = RUN_CAP;
    c.read_cap = RUN_FILE_CAP;
    c.elevated = elevated;
    c
}

/// A target's addresses: a literal as written (its zone as the interface's index,
/// `netinfo::resolve`, which looks nothing up for one), else the system's resolver (Windows' DNS
/// settings, its cache, its hosts file), with the reason as a code.
pub fn forward_system(t: &Target, port: u16) -> Result<Vec<SocketAddr>, Forward> {
    use std::net::ToSocketAddrs;
    if t.host.parse::<IpAddr>().is_ok() {
        return netinfo::resolve(t, port).map_err(|_| Forward::NoZone);
    }
    (t.host.as_str(), port).to_socket_addrs().map(Iterator::collect).map_err(|e| match e.raw_os_error() {
        Some(11001) => Forward::NoSuchHost,
        Some(11004) => Forward::NoAddress,
        _ => Forward::Failed(core::os_words(&e)),
    })
}

/// A NUL-ended UTF-16 string the system wrote.
///
/// # Safety
/// `p` is null or a NUL-terminated UTF-16 string.
unsafe fn wide_text(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: as the caller promises.
    unsafe {
        let len = (0..).take_while(|&i| *p.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
    }
}

/// Every adapter Windows lists (`GetAdaptersAddresses`), with every unicast address and its
/// on-link prefix, its gateways, its type and speeds, and whether it is hardware (`GetIfEntry2`).
/// Local tables, no packet; the adapter's GUID and hardware address are never read.
pub fn adapters_system() -> Result<Vec<Adapter>, String> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{AF_UNSPEC, IpSuffixOriginRandom};
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64>;
    let mut tries = 0;
    loop {
        buf = vec![0u64; (size as usize).div_ceil(8)];
        // SAFETY: an 8-byte aligned buffer of `size` bytes; the API fills a linked list inside it.
        let r = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), buf.as_mut_ptr().cast(), &mut size) };
        match r {
            0 => break,
            111 if tries < 4 => tries += 1,
            232 => return Ok(Vec::new()),
            e => return Err(format!("error {e}")),
        }
    }
    let mut out = Vec::new();
    let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !p.is_null() {
        // SAFETY: a node of the list GetAdaptersAddresses wrote into `buf`, alive in this loop.
        let a = unsafe { &*p };
        p = a.Next;
        // SAFETY: the union's IfIndex member, as the API documents it.
        let index = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let mut gateways = Vec::new();
        let mut g = a.FirstGatewayAddress;
        while !g.is_null() {
            // SAFETY: as above.
            let ga = unsafe { &*g };
            if let Some((ip, _)) = unsafe { netinfo::sockaddr_ip(ga.Address.lpSockaddr) } {
                gateways.push(ip);
            }
            g = ga.Next;
        }
        let mut addrs = Vec::new();
        let mut u = a.FirstUnicastAddress;
        while !u.is_null() {
            // SAFETY: as above.
            let ua = unsafe { &*u };
            u = ua.Next;
            if let Some((ip, _)) = unsafe { netinfo::sockaddr_ip(ua.Address.lpSockaddr) } {
                addrs.push(AdapterAddr { ip, prefix: ua.OnLinkPrefixLength, temporary: ua.SuffixOrigin == IpSuffixOriginRandom });
            }
        }
        // SAFETY: a plain struct with its index set, filled by the call.
        let mut row: MIB_IF_ROW2 = unsafe { std::mem::zeroed() };
        row.InterfaceIndex = index;
        let hardware = unsafe { GetIfEntry2(&mut row) } == 0 && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
        out.push(Adapter {
            index,
            // SAFETY: NUL-terminated strings inside the list.
            name: netinfo::clean(&unsafe { wide_text(a.FriendlyName) }),
            description: netinfo::clean(&unsafe { wide_text(a.Description) }),
            kind: AdapterKind::of(a.IfType, a.TunnelType),
            up: a.OperStatus == IfOperStatusUp,
            hardware,
            addrs,
            gateways,
            tx_bps: a.TransmitLinkSpeed,
            rx_bps: a.ReceiveLinkSpeed,
        });
    }
    Ok(out)
}

/// The route to `ip` (`GetBestRoute2`): no packet is sent.
pub fn route_system(ip: IpAddr, scope: u32) -> Option<Route> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute2, MIB_IPFORWARD_ROW2};
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_INET};
    // SAFETY: a plain union, zeroed, then the family's fields set.
    let mut dst: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            dst.Ipv4.sin_family = AF_INET;
            dst.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            dst.Ipv6.sin6_family = AF_INET6;
            dst.Ipv6.sin6_addr.u.Byte = v6.octets();
            dst.Ipv6.Anonymous.sin6_scope_id = scope;
        }
    }
    // SAFETY: plain out structs; null source and LUID (the system picks).
    let mut route: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    let mut src: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    if unsafe { GetBestRoute2(std::ptr::null(), 0, std::ptr::null(), &dst, 0, &mut route, &mut src) } != 0 {
        return None;
    }
    // SAFETY: the union's family says which member the call wrote.
    let hop = unsafe { netinfo::sockaddr_ip((&route.NextHop as *const SOCKADDR_INET).cast()) };
    Some(Route { index: route.InterfaceIndex, on_link: hop.is_none_or(|(h, _)| h.is_unspecified()) })
}

/// Windows' connection cost (`INetworkCostManager::GetCost`, the Network List Manager's COM
/// object: a local question, no packet) to `dest`, or machine-wide for None. None when it cannot
/// be read (or says unknown). windows-sys has no COM interfaces: the slot is netlistmgr.h's.
pub fn cost_system(dest: Option<IpAddr>) -> Option<u32> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize};
    use windows_sys::core::{GUID, HRESULT};
    const CLSID_NETWORK_LIST_MANAGER: GUID = GUID::from_u128(0xDCB00C01_570F_4A9B_8D69_199FDBA5723B);
    const IID_INETWORK_COST_MANAGER: GUID = GUID::from_u128(0xDCB00008_570F_4A9B_8D69_199FDBA5723B);
    // IUnknown 0..2, then GetCost.
    const GET_COST: usize = 3;
    const RELEASE: usize = 2;
    struct Apartment(bool);
    impl Drop for Apartment {
        fn drop(&mut self) {
            if self.0 {
                // SAFETY: this thread's successful CoInitializeEx.
                unsafe { CoUninitialize() };
            }
        }
    }
    // SAFETY: no reserved argument; balanced in Drop when it succeeded.
    let _com = Apartment(unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) } >= 0);
    let mut p: *mut c_void = std::ptr::null_mut();
    // SAFETY: an out pointer for the interface asked for.
    if unsafe { CoCreateInstance(&CLSID_NETWORK_LIST_MANAGER, std::ptr::null_mut(), CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER, &IID_INETWORK_COST_MANAGER, &mut p) } < 0 || p.is_null() {
        return None;
    }
    // NLM_SOCKADDR: 128 bytes holding a SOCKADDR_IN or SOCKADDR_IN6.
    let mut sa = [0u8; 128];
    if let Some(ip) = dest {
        match ip {
            IpAddr::V4(v4) => {
                sa[..2].copy_from_slice(&2u16.to_le_bytes());
                sa[4..8].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                sa[..2].copy_from_slice(&23u16.to_le_bytes());
                sa[8..24].copy_from_slice(&v6.octets());
            }
        }
    }
    let mut cost = 0u32;
    // SAFETY: a live COM object starts with its vtable pointer; slot 3 is GetCost(this, DWORD*,
    // NLM_SOCKADDR*), slot 2 Release; the buffers outlive the call.
    let hr = unsafe {
        let vtbl = *(p as *const *const *const c_void);
        let get: extern "system" fn(*mut c_void, *mut u32, *const u8) -> HRESULT = std::mem::transmute(*vtbl.add(GET_COST));
        let hr = get(p, &mut cost, if dest.is_some() { sa.as_ptr() } else { std::ptr::null() });
        let release: extern "system" fn(*mut c_void) -> u32 = std::mem::transmute(*vtbl.add(RELEASE));
        release(p);
        hr
    };
    (hr >= 0 && cost != 0).then_some(cost)
}

/// Whether a connection cost says metered: a fixed or variable plan, over its limit, or roaming
/// (`NLM_CONNECTION_COST`); None for unknown.
fn metered_of(cost: Option<u32>) -> Option<bool> {
    const FIXED: u32 = 0x2;
    const VARIABLE: u32 = 0x4;
    const OVER_LIMIT: u32 = 0x1_0000;
    const ROAMING: u32 = 0x4_0000;
    cost.map(|c| c & (FIXED | VARIABLE | OVER_LIMIT | ROAMING) != 0)
}

/// Where the window keeps its folders, as the command line takes them.
#[derive(Clone, Debug)]
pub struct Home {
    /// The app's folders (`host::paths_unverified`, a portable copy's beside its exe, or a dev home's).
    pub paths: crate::host::Paths,
    /// The other place the window's folders could be (installed or portable): never written into.
    pub also: Vec<PathBuf>,
    /// A portable copy's exe folder.
    pub portable: Option<PathBuf>,
}

/// The app's own folders, as the window takes them: the profile's (named without Windows opening
/// them, `host::paths_unverified`, and judged by `cli_guard::on_this_pc` before anything opens
/// them), or a portable copy's beside the exe (a `portable` file there, or a removable disk,
/// decided by `portable::portable_dir`, which writes nothing: no probe file), or a dev home's in
/// a dev-hooks build with VIBEPERF_DEV_HOME set, as the window's `main` takes it.
pub fn folders() -> Home {
    let exe = crate::portable::final_path(&std::env::current_exe().unwrap_or_default());
    let installed = crate::host::paths_unverified();
    let beside = exe.parent().map(crate::portable::paths);
    #[allow(unused_mut)]
    let mut home = match crate::portable::portable_dir(&exe) {
        Some(d) => Home { paths: crate::portable::paths(&d), also: vec![installed.config, installed.local_data], portable: Some(d) },
        None => Home { paths: installed, also: beside.map(|b| vec![b.config, b.local_data]).unwrap_or_default(), portable: None },
    };
    // Live checks only: a dev home stands in for the profile's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(h) = std::env::var_os("VIBEPERF_DEV_HOME").map(PathBuf::from) {
        home = Home { paths: crate::host::Paths { config: h.join("config"), local_data: h.join("local") }, also: Vec::new(), portable: None };
    }
    home
}

/// A portable copy that never saved anything has no VibePerf-data yet, and the shared folder
/// checks make only the folders below it: made right before the first write into it. A failure
/// (a read-only stick) shows as that write's own refusal next. A link at that name, or at its
/// config or local, is refused here: the shared checks would go through the first.
fn make_data_root(svc: &Services) -> Result<(), Failure> {
    if let Some(d) = &svc.portable {
        let _ = crate::portable::make_data_root(d);
    }
    data_link_refused(svc)
}

/// A portable copy whose VibePerf-data, or its config or local, is a link: every command that
/// reads or writes those folders is refused, naming the link (`portable::data_link`).
fn data_link_refused(svc: &Services) -> Result<(), Failure> {
    match svc.portable.as_deref().and_then(crate::portable::data_link) {
        Some(link) => Err(Failure::refused("VibePerf-data beside the exe, or config or local in it, leads elsewhere through a link, which the command line never follows, so nothing was done.", "link").with_path(&link)),
        None => Ok(()),
    }
}

/// What the shared run machinery needs from VibePerf: its error type, its path rule and reader,
/// its waits and its copy.
struct RunHost<'a> {
    svc: &'a Services,
}

impl cli_runs::Host for RunHost<'_> {
    type Err = Failure;
    fn refuse(&self, r: cli_runs::Refusal) -> Failure {
        from_refusal(r)
    }
    fn read(&self, path: &Path, cap: u64, what: &'static str) -> Result<Vec<u8>, Failure> {
        read_input(&check(path.as_os_str(), what, self.svc)?, cap)
    }
    fn check_output(&self, path: &Path) -> Result<(), Failure> {
        run_file_place(path, self.svc).map(|_| ())
    }
    fn pause(&self, ms: u64) {
        (self.svc.pause)(ms)
    }
    fn spawn(&self, args: &[OsString], dir: &Path) -> Result<cli_runs::Process, String> {
        (self.svc.spawn)(args, dir)
    }
    fn alive(&self, pid: u32, started: Option<i64>) -> bool {
        (self.svc.alive)(pid, started)
    }
}

/// The run machinery's refusal, in core's shape (its state word one VibePerf declares).
fn from_refusal(r: cli_runs::Refusal) -> Failure {
    let mut f = Failure::new(r.code, r.message);
    if let Some(p) = &r.path {
        f = f.with_path(p);
    }
    f.state = r.state.as_deref().and_then(word);
    f.detail = r.detail;
    f.items = r.items.into_iter().map(J::from).collect();
    f
}

/// A usage error a command's body finds (exit 2, no result, no `--out`), in core's words.
fn late_usage(command: &str, sentence: &str) -> Failure {
    Failure::from(core::usage(&APP, Some(command), sentence, None))
}

// ---------- running: core's run and execute, the panic's mark ----------

/// A background run's last saved result (its whole `result` object) and its command (`run` or
/// `serve`), once its copy has taken its file over: the panic's mark (`mark_failed`) writes it
/// again with state failed.
static LIVE_RUN: Mutex<Option<(J, &'static str)>> = Mutex::new(None);

/// The runs folder and whether it is held as an elevated run's, for `refused_copy` (core's hooks
/// get no services): set once, before `run` prints anything, from the services it builds
/// (`cli_core`'s documented pattern: a static, never a thread-local, since a hook may run on
/// another thread). Unset in the tests' `execute`.
static RUNS_AT: std::sync::OnceLock<(PathBuf, bool)> = std::sync::OnceLock::new();

/// A background run's document as its run file holds it: the envelope of `run`.
fn run_document(result: &J, error: Option<&Failure>) -> String {
    document_of("run", result, error)
}

/// A background run's document for its command (`run` or `serve`).
fn document_of(command: &str, result: &J, error: Option<&Failure>) -> String {
    core::render(&APP, guard::elevation(), Some(command), Some(result), error)
}

/// Core's panic hook, last (`App.on_panic`): a background run's file marked failed
/// (`cli_runs::panic_mark`), so status never shows it running for ever. It rewrites only the
/// `state` and `summary` of the run's last saved result (`LIVE_RUN`: set when the copy takes its
/// place, renewed at every save), so the file stays one `status` and `runs` read back. Never waits
/// for a lock (a clone of what is there, or nothing).
fn mark_failed(at: Option<&str>) {
    let last = match LIVE_RUN.try_lock() {
        Ok(g) => g.clone(),
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner().clone(),
        Err(std::sync::TryLockError::WouldBlock) => None,
    };
    if let Some((result, command)) = last {
        cli_runs::panic_mark(failed_document(result, command, at).as_bytes());
    }
}

/// The run file a panic leaves: the last saved result with state failed and its summary said so,
/// and error internal with the panic's place in the code.
fn failed_document(mut result: J, command: &str, at: Option<&str>) -> String {
    result.set("summary", if command == "serve" { "The server failed." } else { "The test failed." });
    result.set("state", "failed");
    let f = Failure { detail: at.map(str::to_string), ..Failure::new("internal", INTERNAL) };
    document_of(command, &result, Some(&f))
}

/// Core refused the background copy's line before its body ran (`App.on_refused`): `start`, which
/// waits for the copy, hears of it (`cli_runs::refuse_start`) instead of waiting in vain.
fn refused_copy(args: &[OsString], f: &Failure, _doc: &str) {
    let at = RUNS_AT.get().cloned();
    let (Some((dir, elevated)), Some(id)) = (at, args.get(1).and_then(|a| a.to_str()).filter(|s| args[0] == CHILD && cli_runs::is_id(s))) else { return };
    let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
    if let Some(s) = f.state {
        r = r.state(s);
    }
    cli_runs::refuse_start(&runs_config_at(dir, elevated), id, &r);
}

/// Live checks only: whether `VIBEPERF_DEV_PANIC` names this stage.
#[cfg(feature = "dev-hooks")]
fn dev(stage: &str) -> bool {
    std::env::var_os("VIBEPERF_DEV_PANIC").is_some_and(|v| v == stage)
}

/// The companion's entry from its `main`: the arguments after the exe's name and the real
/// services, built inside core's run (`cli_core::run`: the panic hook first, so a panic while
/// building them still answers; the document printed once). Hands back the exit code.
pub fn run(args: Vec<OsString>, services: impl FnOnce() -> Services) -> i32 {
    let services = || {
        let s = services();
        // The hooks write into the runs folder: only one on this PC is handed to them.
        if guard::on_this_pc(&s.paths.local_data) {
            let _ = RUNS_AT.set((s.runs(), s.protect_system));
        }
        s
    };
    let code = core::run(&APP, services, |s| execute(&args, s));
    // Live checks only: stay a moment, so a late panic asked for comes while the process lives.
    #[cfg(feature = "dev-hooks")]
    if dev("late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document's text and the exit code for these arguments (`cli_core::execute`: everything
/// `run` does but print): 0 did everything asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], svc: &Services) -> (String, i32) {
    // The own folders off this PC (a profile kept on a server) are never opened: an output inside
    // one refused by its text, and every command that uses them (a test's slot and runs in the
    // runs folder, the window's history) refused (`profile_off_pc`); info still answers.
    let (protected, off) = guard::protected_on_pc(&own_folders(svc), svc.protect_system);
    let world = core::World { places: svc, probe: &*svc.probe, write: &guard::write_output, protected, elevated: svc.elevated, cwd: svc.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off) {
        return refused;
    }
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never shipped.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEPERF_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEPERF_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEPERF_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok("detached") | Err(_) => {}
            Ok(_) => panic!("a panic asked for by VIBEPERF_DEV_PANIC"),
        }
        prepare(p)
    };
    core::execute(&APP, args, &world, prepare, |(), call: &Call| body(call, svc))
}

// ---------- the command line, checked ----------

/// The host as the window's host field takes it (`netinfo::parse_target`: spaces and quotes
/// trimmed, `[v6]:port`, `v6%zone`, `host:port`), not named like a command (`start run run` would
/// test a host called "run"), and not an address no test may go to (broadcast, multicast,
/// unspecified). The message is a fixed sentence; the host as typed goes to `value`.
fn host_arg(s: &str, shown: &str) -> Result<Target, Usage> {
    let bad = |sentence: &str| core::usage(&APP, Some(shown), sentence, Some(OsStr::new(s)));
    let t = netinfo::parse_target(s).map_err(|_| bad("That is not a host name or an address (a port goes after it as host:port, or [v6]:port)."))?;
    if t.host.starts_with('-') || t.text().chars().any(netinfo::invisible) {
        return Err(bad("That is not a host name or an address (a port goes after it as host:port, or [v6]:port)."));
    }
    if APP.commands.iter().any(|c| !c.hidden && c.name.eq_ignore_ascii_case(&t.host)) {
        return Err(bad("A host may not be named like a command (start takes the command first: start run <host>)."));
    }
    if t.host.parse::<IpAddr>().is_ok_and(|ip| special(ip).is_some()) {
        return Err(bad("No test goes to that address: it is a broadcast, multicast or unspecified address."));
    }
    Ok(t)
}

/// What only VibePerf knows about a line the table took: the host is one it tests, the rate is
/// one the window takes, and the background copy has a testable address.
fn prepare(p: &core::Parsed) -> Result<(), Usage> {
    if p.name() != "run" {
        return Ok(());
    }
    let shown = p.started_by().unwrap_or("run");
    host_arg(p.arg_str(0)?.unwrap_or_default(), shown)?;
    if let Some(r) = p.str("--rate")?
        && parse_rate(r).is_none()
    {
        return Err(core::usage(&APP, Some(shown), "--rate is 1 kbit/s to 100 Gbit/s, as \"100M\", \"1G\" or \"500k\".", Some(OsStr::new(r))));
    }
    if let Some(ms) = p.duration("--for").map(|d| d.as_millis())
        && ms % 1000 != 0
    {
        return Err(core::usage(&APP, Some(shown), "--for takes whole seconds, such as 10s, 90s or 5m.", None));
    }
    if p.started_by() == Some(CHILD) {
        let address = p.str("--address")?.and_then(|a| a.parse::<IpAddr>().ok()).filter(|a| special(*a).is_none());
        if address.is_none() {
            return Err(core::usage(&APP, Some(shown), "The background run was started with arguments it cannot read.", None));
        }
    }
    Ok(())
}

/// A rate as the window's RATE field takes it (the window's own `parse_rate` rule, word for word:
/// "100M", "100 Mbit/s", "1G", "500k", "2.5 Gbit/s", "100" in Mbit/s), 1 kbit/s to 100 Gbit/s;
/// the tests hold the two to the same answers.
fn parse_rate(t: &str) -> Option<u64> {
    let s = t.trim().to_lowercase().replace(' ', "");
    let s = s.trim_end_matches("/s").trim_end_matches("ps").trim_end_matches("bit").trim_end_matches('b');
    let (num, mult) = match s.chars().last() {
        Some('k') => (&s[..s.len() - 1], 1e3),
        Some('m') => (&s[..s.len() - 1], 1e6),
        Some('g') => (&s[..s.len() - 1], 1e9),
        _ => (s, 1e6),
    };
    let v: f64 = num.parse().ok()?;
    let bps = (v * mult).round();
    (bps.is_finite() && bps >= crate::MIN_BITRATE as f64 && bps <= crate::MAX_BITRATE as f64).then_some(bps as u64)
}

/// What the command came to (`help` and `version` are core's).
fn body(call: &Call, svc: &Services) -> Outcome<J> {
    let p = call.parsed();
    // Every command but info works in the local data folder (the runs folder, the window's
    // history); the settings folder is never opened here, so only the data folder off this PC
    // refuses.
    if p.name() != "info" && !guard::on_this_pc(&svc.paths.local_data) {
        return Outcome::fail(profile_off_pc());
    }
    // A portable copy's data folder that leads elsewhere through a link is never read or written.
    if p.name() != "info"
        && let Err(f) = data_link_refused(svc)
    {
        return Outcome::fail(f);
    }
    let r = match (p.name(), p.started_by()) {
        ("run", None) => return run_now(call, svc),
        ("run", Some(CHILD)) => return detached(call, svc),
        ("run", Some(_)) => start_run(call, svc),
        ("serve", None) => return serve_now(call, svc),
        ("serve", Some(CHILD)) => return detached_serve(call, svc),
        ("serve", Some(_)) => start_serve(call, svc),
        ("label", _) => label_cmd(p, svc),
        ("status", _) => status(&p.args[0], svc),
        ("stop", _) => return stop(p.arg_str(0).ok().flatten().unwrap_or_default(), svc),
        ("runs", _) => runs(p.number("--limit").map_or(20, |n| n as usize), svc),
        ("info", _) => info(p.flag("--private"), svc),
        ("history", _) => history(p, svc),
        _ => return Outcome { result: None, error: None },
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- paths: the family's shared guard (`cli_guard`) ----------
//
// Output files (`--out`, `start --out`) are core's: checked before the command runs, written with
// the guard's writers. VibePerf judges only the files it reads (`status <file>`, a recorded place,
// the window's history: `check`, the path rule's text test) and the run file's place as a
// background copy takes it (`run_file_place`). It remembers no places, so a share path passes only
// on a server with a drive letter mapped to it.

impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// VibePerf's own folders (settings and local data) and the other place the window's folders
/// could be (installed or portable): nothing is written into either.
fn own_folders(svc: &Services) -> Vec<PathBuf> {
    let mut own = vec![svc.paths.config.clone(), svc.paths.local_data.clone()];
    own.extend(svc.also.iter().cloned());
    own
}

/// The folders nothing is written into: VibePerf's own that are on this PC, and when elevated the
/// system's (`cli_guard::protected_on_pc`: `Protected` opens what it holds, so an own folder off
/// this PC is never handed to it, `off_pc`).
fn protected(svc: &Services) -> Protected {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).0
}

/// VibePerf's own folders that are not on this PC (`cli_guard::protected_on_pc`'s second value):
/// never opened, an output inside one refused by its text (`cli_core::off_pc_refusal`).
fn off_pc(svc: &Services) -> Vec<PathBuf> {
    guard::protected_on_pc(&own_folders(svc), svc.protect_system).1
}

// ---------- a profile kept off this PC (the known folders fetched unverified) ----------
//
// The exe names the app's folders without Windows checking that they are there
// (`host::paths_unverified`): that check opens the folder, so AppData redirected to a share (HKCU
// `User Shell Folders`, no administrator needed) would be contacted with the person's sign-in
// before any rule here saw its text. The text is judged instead (`cli_guard::on_this_pc`).

/// The refusal of a command that needs VibePerf's own data folder when it is not on this PC.
fn profile_off_pc() -> core::Failure {
    core::Failure::refused("VibePerf's own data folder is on another computer (this user's profile is kept on a server), so it was not opened and nothing was done.", PROFILE_OFF_PC)
}

/// The path rule on a value as given (text only: nothing is opened). The one way to a `Checked`
/// for a file VibePerf reads.
fn check(v: &OsStr, what: &str, svc: &Services) -> Result<Checked, Failure> {
    guard::check_path(Path::new(v), &svc.cwd, svc).map_err(|r| core::path_refusal(&APP, what, Path::new(v), r))
}

/// A run file's place as documents show it (no verbatim prefix).
fn shown_place(p: &Path, svc: &Services) -> PathBuf {
    check(p.as_os_str(), "run file", svc).map(|c| c.shown()).unwrap_or_else(|_| p.to_path_buf())
}

/// A run file's place, as its background copy takes it over or the machinery reads a recorded
/// one: the path rule first, then the output rule (a file already there allowed), except that the
/// runs folder's own `<id>.json` is VibePerf writing its own data (its folder is the runs folder
/// by the file system, both ways).
fn run_file_place(p: &Path, svc: &Services) -> Result<Checked, Failure> {
    let refused = |r: guard::Refusal| core::file_refusal(&APP, "run file", &[".json"], p, r);
    let c = guard::check_path(p, &svc.cwd, svc).map_err(refused)?;
    // Inside an own folder off this PC (the settings folder, kept on a server): refused by its
    // text, never opened (core judges start's --out so; this is the place a background copy is
    // handed, a positional core does not judge).
    if guard::inside_by_share(c.as_path(), &off_pc(svc)) {
        return Err(refused(guard::Refusal::OwnFolder));
    }
    let own_name = c.as_path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".json")).is_some_and(cli_runs::is_id);
    let runs = svc.runs();
    if own_name && let Some(folder) = c.parent() {
        // A folder that cannot be told is refused, never taken for "not the runs folder".
        let is_runs = guard::inside(&folder, std::slice::from_ref(&runs)).map_err(refused)? && guard::contains(&folder, std::slice::from_ref(&runs)).map_err(refused)?;
        if is_runs {
            return match (svc.probe)(&folder) {
                guard::Probe::Folder => Ok(c),
                guard::Probe::Unknown => Err(refused(guard::Refusal::UnknownFolder)),
                guard::Probe::Elsewhere => Err(refused(guard::Refusal::LinkElsewhere)),
                guard::Probe::Missing | guard::Probe::File | guard::Probe::Device => Err(refused(guard::Refusal::NoFolder)),
            };
        }
    }
    guard::check_output(&c, &[".json"], true, &protected(svc), &*svc.probe).map_err(refused)?;
    Ok(c)
}

/// A file read as input (a run file, the window's history), already through the path rule: the
/// guard's capped reader. `what` names it in the sentences.
fn read_as(c: &Checked, cap: u64, history: bool) -> Result<Vec<u8>, Failure> {
    use guard::ReadRefusal as R;
    let (missing, unreadable, big, device, elsewhere, not_file) = if history {
        (
            "There is no history file.",
            "The window's history could not be read.",
            "The window's history file is too big to be VibePerf's.",
            "That names a device, not the history file.",
            "The history file's name leads elsewhere, so it is not read.",
            "The history is not a file.",
        )
    } else {
        ("There is no such run file.", "The run file could not be read.", "That file is too big to be a run file.", "That names a device, not a file, so it is no run file.", "That name leads elsewhere, so it is no run file.", "That is not a file, so it is no run file.")
    };
    guard::read_capped(c, cap).map_err(|e| {
        let shown = c.shown();
        let p = shown.as_path();
        match e {
            R::Missing => Failure::new("not_found", missing).with_path(p),
            R::Io(io) => Failure::new("io", unreadable).with_path(p).with_detail(core::os_words(&io)),
            R::TooBig => Failure::refused(big, "too_big").with_path(p),
            R::Device => Failure::refused(device, "device").with_path(p),
            R::Link | R::Elsewhere => Failure::refused(elsewhere, e.word()).with_path(p),
            R::NotAFile => Failure::refused(not_file, "not_a_file").with_path(p),
        }
    })
}

fn read_input(c: &Checked, cap: u64) -> Result<Vec<u8>, Failure> {
    read_as(c, cap, false)
}

// ---------- the network: this PC's own, or outside ----------

/// An address no test may go to: unspecified, multicast, the limited broadcast, "this network"
/// (0.0.0.0/8), also as IPv4-mapped or IPv4-compatible IPv6. (An adapter subnet's broadcast is
/// judged with the adapters: `judge`.)
fn special(ip: IpAddr) -> Option<&'static str> {
    match canonical(ip) {
        IpAddr::V4(a) => (a.is_unspecified() || a.is_multicast() || a.is_broadcast() || a.octets()[0] == 0).then_some("special_address"),
        IpAddr::V6(a) => (a.is_unspecified() || a.is_multicast()).then_some("special_address"),
    }
}

/// An IPv4-mapped IPv6 address as the IPv4 address it is (`::ffff:a.b.c.d`); any other as it is.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// A range that is never this PC's own network, whatever an adapter says: link-local, CGNAT
/// (100.64.0.0/10), and the special ranges (benchmarking 198.18.0.0/15, protocol assignments
/// 192.0.0.0/24, documentation, 240.0.0.0/4; NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4
/// 2002::/16, Teredo 2001::/32, the old site-local fec0::/10, IPv4-compatible ::/96, ORCHID and
/// documentation 2001:db8::/32). Loopback is not here: it is this computer.
fn outside_range(ip: IpAddr) -> Option<&'static str> {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            if a.is_link_local() {
                Some("link_local")
            } else if o[0] == 100 && (o[1] & 0xC0) == 64 {
                Some("cgnat")
            } else if (o[0] == 198 && (o[1] & 0xFE) == 18) || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2)) || (o[0] == 198 && o[1] == 51 && o[2] == 100) || (o[0] == 203 && o[1] == 0 && o[2] == 113) || o[0] >= 240 {
                Some("special_range")
            } else {
                None
            }
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            if (s[0] & 0xFFC0) == 0xFE80 {
                Some("link_local")
            } else if (s[0] == 0x64 && s[1] == 0xff9b && (s[2..6] == [0, 0, 0, 0] || s[2] == 1))
                || s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0)
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x2001 && (s[1] & 0xFFF0) == 0x0010)
                || (s[0] & 0xFFC0) == 0xFEC0
                || (s[..6] == [0, 0, 0, 0, 0, 0] && !a.is_loopback() && !a.is_unspecified())
            {
                Some("special_range")
            } else {
                None
            }
        }
    }
}

/// Whether `ip` is on the subnet of `a`/`prefix` (the same family; a /32 or /128 has no subnet).
fn on_subnet(ip: IpAddr, a: IpAddr, prefix: u8) -> bool {
    match (ip, a) {
        (IpAddr::V4(x), IpAddr::V4(y)) if (1..32).contains(&prefix) => {
            let mask = u32::MAX << (32 - u32::from(prefix));
            u32::from(x) & mask == u32::from(y) & mask
        }
        (IpAddr::V6(x), IpAddr::V6(y)) if (1..128).contains(&prefix) => {
            let mask = u128::MAX << (128 - u32::from(prefix));
            u128::from(x) & mask == u128::from(y) & mask
        }
        _ => false,
    }
}

/// The subnet `a`/`prefix` as text ("192.168.1.0/24").
fn subnet_text(a: IpAddr, prefix: u8) -> String {
    let net = match a {
        IpAddr::V4(v) => IpAddr::V4(Ipv4Addr::from(u32::from(v) & (u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0)))),
        IpAddr::V6(v) => IpAddr::V6(Ipv6Addr::from(u128::from(v) & (u128::MAX.checked_shl(128 - u32::from(prefix.min(128))).unwrap_or(0)))),
    };
    format!("{net}/{prefix}")
}

/// A global IPv6 address (not link-local, not unique-local, not special): personal data beside
/// the point, withheld without --private.
fn global_v6(ip: IpAddr) -> bool {
    match canonical(ip) {
        IpAddr::V6(a) => !a.is_loopback() && !a.is_unspecified() && !a.is_multicast() && (a.segments()[0] & 0xFE00) != 0xFC00 && outside_range(IpAddr::V6(a)).is_none(),
        IpAddr::V4(_) => false,
    }
}

/// An IPv6 address that only carries an IPv4 address (IPv4-mapped `::ffff:0:0/96`,
/// IPv4-compatible `::/96`, NAT64 `64:ff9b::/96`): shown as IPv4 addresses are, whole.
fn v4_carrier(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    (s[..5] == [0; 5] && matches!(s[5], 0 | 0xFFFF)) || s[..6] == [0x64, 0xFF9B, 0, 0, 0, 0]
}

/// An IPv6 interface id built from a hardware address (EUI-64: ff:fe in its middle).
fn eui64(a: &Ipv6Addr) -> bool {
    let o = a.octets();
    o[11] == 0xFF && o[12] == 0xFE
}

/// Whether an IPv6 address is personal data beside the point: global (this network's prefix
/// from its provider, 6to4 and Teredo carrying the site's public IPv4 address included) or built
/// from a hardware address (EUI-64: a router's link-local address often is).
fn private6(a: &Ipv6Addr) -> bool {
    let s = a.segments();
    !v4_carrier(a) && (global_v6(IpAddr::V6(*a)) || s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0) || eui64(a))
}

/// An IPv6 address masked by the family's rule (VibeLink's `mask6`), None when it is not private:
/// a global prefix keeps its first 32 bits (the provider's block; Teredo keeps `2001:0`, 6to4 only
/// `2002`, since the next bits are the site's public IPv4 address), a link-local, site-local or
/// unique-local prefix stays; an EUI-64 interface id keeps its maker part (the MAC's first three
/// bytes, ff:fe after them), any other id goes. "2a02:1234:x:x:x:x:x:x",
/// "fe80:0:0:0:52eb:f6ff:fexx:xxxx".
fn mask6(a: &Ipv6Addr) -> Option<String> {
    if !private6(a) {
        return None;
    }
    let s = a.segments();
    let mut g: Vec<String> = if s[0] == 0x2002 {
        vec!["2002".into(), "x".into(), "x".into(), "x".into()]
    } else if (s[0] & 0xFFC0) == 0xFE80 || (s[0] & 0xFFC0) == 0xFEC0 || (s[0] & 0xFE00) == 0xFC00 {
        s[..4].iter().map(|x| format!("{x:x}")).collect()
    } else {
        vec![format!("{:x}", s[0]), format!("{:x}", s[1]), "x".into(), "x".into()]
    };
    if eui64(a) {
        g.extend([format!("{:x}", s[4]), format!("{:x}", s[5]), format!("{:02x}xx", s[6] >> 8), "xxxx".into()]);
    } else {
        g.extend(["x", "x", "x", "x"].map(String::from));
    }
    Some(g.join(":"))
}

/// An address as shown: whole with --private, or when it is no personal data; else masked
/// (`mask6`).
fn shown_ip(ip: IpAddr, private: bool) -> String {
    match canonical(ip) {
        IpAddr::V6(a) if !private => mask6(&a).unwrap_or_else(|| a.to_string()),
        _ => ip.to_string(),
    }
}

/// What an address read back may be: an address, or one `mask6` made (eight groups, each a
/// hexadecimal group, `x`, `xxxx`, or two hexadecimal digits and `xx`).
fn masked_ok(s: &str) -> bool {
    let groups: Vec<&str> = s.split(':').collect();
    let hex = |g: &str| !g.is_empty() && g.len() <= 4 && g.bytes().all(|b| b.is_ascii_hexdigit());
    groups.len() == 8 && s.contains('x') && groups.iter().all(|g| *g == "x" || *g == "xxxx" || hex(g) || (g.len() == 4 && g.ends_with("xx") && hex(&g[..2])))
}

/// The `withheld` words of a result that may hold IPv6 addresses.
const WITHHELD_V6: &[&str] = &["global_ipv6", "hardware_address"];

/// Where an address is, for a test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// 127.0.0.0/8 or ::1.
    Loopback,
    /// One of this computer's own addresses.
    ThisPc,
    /// On this computer's own network.
    Own,
    /// Elsewhere: needs `--outside` (why, of `OUTSIDE_VALUES`).
    Outside(&'static str),
    /// Never a test's target (broadcast, multicast, unspecified).
    Special,
}

impl Class {
    fn network(self) -> &'static str {
        match self {
            Class::Loopback => "loopback",
            Class::ThisPc => "this_pc",
            Class::Own => "own",
            Class::Outside(_) | Class::Special => "outside",
        }
    }

    fn outside_why(self) -> Option<&'static str> {
        match self {
            Class::Outside(w) => Some(w),
            _ => None,
        }
    }

    /// No test leaves this computer.
    fn local(self) -> bool {
        matches!(self, Class::Loopback | Class::ThisPc)
    }
}

/// Where `ip` is: this computer, its own network (on the subnet of an adapter that counts,
/// `Adapter::not_own`, and reached directly by Windows' route on any adapter that counts whose
/// subnet holds it: a docked laptop on Ethernet and Wi-Fi of one LAN), or outside, with why.
/// `scope`: an IPv6 address's zone (its interface index; 0 for none): a link-local address is this
/// computer's only on its own adapter. `adapters` None: they could not be read (outside, fail
/// closed).
pub fn judge(ip: IpAddr, scope: u32, adapters: Option<&[Adapter]>, route: impl Fn(IpAddr) -> Option<Route>) -> Class {
    let ip = canonical(ip);
    if special(ip).is_some() {
        return Class::Special;
    }
    if ip.is_loopback() {
        return Class::Loopback;
    }
    let Some(adapters) = adapters else { return Class::Outside("adapters_unknown") };
    let up = || adapters.iter().filter(|a| a.up);
    let link_local = outside_range(ip) == Some("link_local");
    if up().any(|a| a.addrs.iter().any(|x| canonical(x.ip) == ip) && (!link_local || a.index == scope)) {
        return Class::ThisPc;
    }
    // The broadcast address of a subnet this computer is on reaches every machine there.
    if let IpAddr::V4(v4) = ip
        && up().flat_map(|a| a.addrs.iter()).any(|x| matches!(x.ip, IpAddr::V4(y) if (1..31).contains(&x.prefix) && (u32::from(y) | (u32::MAX >> x.prefix)) == u32::from(v4)))
    {
        return Class::Special;
    }
    if let Some(w) = outside_range(ip) {
        return Class::Outside(w);
    }
    let on = |a: &&Adapter| a.addrs.iter().any(|x| on_subnet(ip, canonical(x.ip), x.prefix));
    let owns = || up().filter(|a| a.not_own().is_none()).filter(on);
    if owns().next().is_none() {
        // On a subnet of an adapter that does not count (a VPN's, say), or on none.
        if let Some(w) = up().find(on).and_then(Adapter::not_own) {
            return Class::Outside(w);
        }
        let private = match ip {
            IpAddr::V4(a) => a.is_private(),
            IpAddr::V6(a) => (a.segments()[0] & 0xFE00) == 0xFC00,
        };
        return Class::Outside(if private { "not_on_subnet" } else { "public" });
    }
    match route(ip) {
        Some(r) if r.on_link && owns().any(|a| a.index == r.index) => Class::Own,
        Some(_) => Class::Outside("routed_elsewhere"),
        None => Class::Outside("no_route"),
    }
}

/// The address a test goes to: the first of the target's addresses (in the system's order) that is
/// on this computer's own network or is this computer, else the first that is not special (which
/// needs `--outside`); with its class.
fn choose(addrs: &[SocketAddr], adapters: Option<&[Adapter]>, svc: &Services) -> Option<(SocketAddr, Class)> {
    let judged: Vec<(SocketAddr, Class)> = addrs
        .iter()
        .map(|a| {
            let ip = canonical(a.ip());
            let scope = if let SocketAddr::V6(v6) = a { v6.scope_id() } else { 0 };
            let sa = if ip.is_ipv4() { SocketAddr::new(ip, a.port()) } else { *a };
            (sa, judge(ip, scope, adapters, |x| (svc.route)(x, scope)))
        })
        .collect();
    judged.iter().find(|(_, c)| matches!(c, Class::Own | Class::Loopback | Class::ThisPc)).or_else(|| judged.iter().find(|(_, c)| *c != Class::Special)).copied()
}

// ---------- the test worked out ----------

/// A test's settings from the line.
#[derive(Clone, Debug)]
struct TestArgs {
    /// The host as given (the window's text: host, or v6%zone), and its port.
    target: Target,
    port: u16,
    proto: Proto,
    direction: Direction,
    streams: u32,
    seconds: u32,
    bitrate: u64,
    latency: bool,
    outside: bool,
    private: bool,
}

impl TestArgs {
    fn settings(&self) -> Settings {
        Settings {
            proto: if self.proto == Proto::Udp { "UDP" } else { "TCP" }.into(),
            direction: match self.direction {
                Direction::Normal => "normal",
                Direction::Reverse => "reverse",
                Direction::Both => "both",
            }
            .into(),
            streams: self.streams,
            seconds: self.seconds,
            bitrate: if self.proto == Proto::Udp { self.bitrate } else { 0 },
            port: self.port,
            window: 0,
        }
    }
}

/// The test's settings from the line (`call.parsed()`): the table and `prepare` have judged every
/// value; what they cannot say is said here. `shown`: the command for a usage error.
fn work_out(p: &core::Parsed, shown: &str) -> Result<TestArgs, Failure> {
    let target = host_arg(p.arg_str(0).map_err(Failure::from)?.unwrap_or_default(), shown).map_err(Failure::from)?;
    let seconds = p.duration("--for").map_or(DEFAULT_SECONDS, |d| (d.as_millis() / 1000) as u32);
    let bitrate = p.str("--rate").map_err(Failure::from)?.and_then(parse_rate).unwrap_or(DEFAULT_RATE_BPS);
    Ok(TestArgs {
        port: target.port.unwrap_or(crate::proto::DEFAULT_PORT),
        target,
        proto: if p.flag("--udp") { Proto::Udp } else { Proto::Tcp },
        direction: if p.flag("--both") {
            Direction::Both
        } else if p.flag("--reverse") {
            Direction::Reverse
        } else {
            Direction::Normal
        },
        streams: p.number("--streams").map_or(1, |n| n as u32),
        seconds,
        bitrate,
        latency: !p.flag("--no-latency"),
        outside: p.flag("--outside"),
        private: p.flag("--private"),
    })
}

/// The address a test goes to, judged.
#[derive(Clone, Copy, Debug)]
struct Chosen {
    addr: SocketAddr,
    class: Class,
    metered: Option<bool>,
}

impl Chosen {
    fn scope(&self) -> u32 {
        if let SocketAddr::V6(v6) = self.addr { v6.scope_id() } else { 0 }
    }
}

/// The host as a run writes and shows it: as given, but an IPv6 zone as the interface's index the
/// address resolved with (the same number the background copy gets), never the adapter's alias
/// as typed (`%Loopback Pseudo-Interface 1`: spaces, up to 256 characters).
fn host_text(a: &TestArgs, c: &Chosen) -> String {
    match &a.target.zone {
        Some(_) => format!("{}%{}", a.target.host, c.scope()),
        None => a.target.host.clone(),
    }
}

/// The address a test goes to and whether the connection to it is metered, judged before anything
/// is sent: the target looked up once (a literal as written), the address chosen and judged
/// (`choose`, `judge`), refused when it is not on this computer's own network without
/// `--outside`. A metered connection is said, never refused (the window asks nothing either).
/// `given`: the background copy's address, which `start` looked up.
fn target_of(a: &TestArgs, given: Option<SocketAddr>, svc: &Services) -> Result<Chosen, Failure> {
    let host = a.target.text();
    let addrs = match given {
        Some(g) => vec![g],
        None => (svc.forward)(&a.target, a.port).map_err(|e| match e {
            Forward::NoSuchHost => Failure::new("not_found", "That host name was not found.").with_state("no_such_host").with_value(OsStr::new(&host)),
            Forward::NoAddress => Failure::new("not_found", "That host name has no address.").with_state("no_address").with_value(OsStr::new(&host)),
            Forward::NoZone => Failure::new("not_found", "That zone names no network adapter of this computer.").with_state("no_zone").with_value(OsStr::new(&host)),
            Forward::Failed(w) => Failure::new("io", "The host name could not be looked up right now.").with_state("lookup_failed").with_value(OsStr::new(&host)).with_detail(w),
        })?,
    };
    if addrs.is_empty() {
        return Err(Failure::new("not_found", "That host name has no address.").with_state("no_address").with_value(OsStr::new(&host)));
    }
    let adapters = (svc.adapters)().ok();
    let Some((addr, class)) = choose(&addrs, adapters.as_deref(), svc) else {
        return Err(Failure::refused("No test goes to that host's address: it is a broadcast, multicast or unspecified address.", "special_address").with_value(OsStr::new(&addrs[0].ip().to_string())));
    };
    if let Class::Outside(why) = class
        && !a.outside
    {
        return Err(Failure::refused("That host is not on this computer's own network, so a test there needs --outside.", "outside").with_value(OsStr::new(&addr.ip().to_string())).with_detail(why));
    }
    let metered = if class.local() { Some(false) } else { metered_of((svc.cost)(Some(addr.ip()))) };
    Ok(Chosen { addr, class, metered })
}

/// The engine's request for this test: exactly the chosen address (its zone as the interface's
/// index), so the engine looks nothing up again.
fn request_for(a: &TestArgs, c: &Chosen) -> Request {
    let scope = c.scope();
    let target = Target { host: c.addr.ip().to_string(), zone: (scope != 0).then(|| scope.to_string()), port: None };
    Request { target, port: c.addr.port(), proto: a.proto, direction: a.direction, streams: a.streams, seconds: a.seconds, bitrate: a.bitrate, window: 0, latency: a.latency, udp64: false, record: None }
}

// ---------- the report: what a test says, built live or rebuilt from a file ----------

/// Engine text as it may be kept: cleaned of invisible characters (the window's rule,
/// `netinfo::invisible`), cut to `cap` characters, trimmed.
fn cut(s: &str, cap: usize) -> String {
    s.chars().filter(|c| !netinfo::invisible(*c)).take(cap).collect::<String>().trim().to_string()
}

/// What a text read back may be: what `cut` writes.
fn cut_ok(s: &str, cap: usize) -> bool {
    s.chars().count() <= cap && !s.chars().any(netinfo::invisible) && s.trim() == s
}

/// A failed test's reason as a code, from the engine's words (`client.rs`), which name it in a
/// fixed form.
fn why_of(reason: &str) -> &'static str {
    let r = reason;
    if r.starts_with("nothing is listening on") {
        "nothing_listening"
    } else if r.starts_with("no answer from") {
        "no_answer"
    } else if r.starts_with("could not connect to") || (r.starts_with("stream ") && (r.contains("did not connect") || r.contains("did not open"))) {
        "connect_failed"
    } else if r.starts_with("the server is busy") {
        "server_busy"
    } else if r.starts_with("the server refused") {
        "server_refused"
    } else if r.starts_with("the server did not answer stream") {
        "udp_blocked"
    } else if r.starts_with("the server did not start the test") {
        "data_ports_blocked"
    } else if r.starts_with("the server sent no results") {
        "no_results"
    } else if r.starts_with("the computer slept or stalled") {
        "stalled"
    } else if r.starts_with("this computer has no route") {
        "no_route"
    } else if r.starts_with("the server closed") || r.starts_with("the server stopped") || r.starts_with("the connection to the server failed") {
        "server_ended"
    } else if r.starts_with("the server answered") || r.starts_with("the server sent") || r.starts_with("the server's results") {
        "protocol"
    } else if r == NO_END {
        "no_end"
    } else {
        "other"
    }
}

/// The reason this command line gives a test that never ended (`GIVE_UP_MS` after its stop).
const NO_END: &str = "the test did not end in time";

/// A failed test's why, in words for a summary (fixed sentences; the engine's own are in
/// `outcome.reason`).
fn why_words(why: &str, port: u16) -> String {
    match why {
        "nothing_listening" => format!("nothing listens on port {port} there (no VibePerf or iperf3 server runs)"),
        "no_answer" => "nothing answered within 5 s (a firewall may drop it, or the machine is off)".into(),
        "connect_failed" => "a connection could not be made".into(),
        "server_busy" => "the server is busy with another test".into(),
        "server_refused" => "the server refused the test".into(),
        "udp_blocked" => "the server did not answer on UDP (a firewall may block UDP)".into(),
        "data_ports_blocked" => "the server did not start the test (its data connections may be blocked)".into(),
        "no_results" => "the server sent no results within 10 s".into(),
        "stalled" => "this computer slept or stalled during the test".into(),
        "no_route" => "this computer has no route there".into(),
        "server_ended" => "the server ended the test or closed its connection".into(),
        "protocol" => "the other end does not answer as iperf3 does".into(),
        "no_end" => "the test did not end in time".into(),
        _ => "see outcome.reason".into(),
    }
}

fn phase_word(p: Phase) -> &'static str {
    match p {
        Phase::Resolving => "resolving",
        Phase::Connecting => "connecting",
        Phase::Pinging => "pinging",
        Phase::Starting => "starting",
        Phase::Running => "running",
        Phase::Finishing => "finishing",
        Phase::Done => "done",
    }
}

/// A test's answer as typed fields: `run` builds it from the engine, `status` and `runs` rebuild
/// it from a run file (every field re-validated, `Report::from_value`), and both print it with the
/// same code, which makes `summary`, the rates, `one_line` and `iperf_text` again from the numbers
/// (through the window's own `run::one_line` and `run::text_block`), so a file's own text never
/// gets out beyond the checked values.
#[derive(Clone, Debug, PartialEq)]
struct Report {
    state: Option<RunState>,
    run: Option<RunMeta>,
    from: String,
    to: String,
    planned_to: String,
    /// The host as given (the window's text).
    host: String,
    address: Option<IpAddr>,
    zone: Option<u32>,
    port: u16,
    network: &'static str,
    outside_why: Option<&'static str>,
    settings: Settings,
    latency_asked: bool,
    metered: Option<bool>,
    phase: &'static str,
    elapsed: f64,
    outcome: Option<TestOutcome>,
    dirs: Vec<DirResult>,
    /// Per direction (as `dirs`), the other end's claims rejected (`checked_dir`).
    rejected: Vec<Vec<&'static str>>,
    latency: Option<Summary>,
    link: String,
    streams: Vec<StreamRow>,
    series: Vec<Point>,
    hints: Vec<String>,
    /// --private was given: a global IPv6 gateway is shown.
    private: bool,
    /// The summary may name the host: false for a run file anyone could have written (named by its
    /// path, or outside the runs folder), whose summary names the address instead.
    host_in_summary: bool,
    /// With --keep: the id the window's history keeps the test under, once it is in.
    kept: Option<String>,
    /// The latency as the engine measured it (the gateway's address whole), for `--keep` only:
    /// never output, never read back from a file, and no part of a report's equality.
    latency_raw: Raw,
}

/// The engine's own latency summary, kept beside a report for `--keep` (`Report::latency_raw`):
/// every two are equal, so a report rebuilt from its file (which never holds it) equals the one
/// written.
#[derive(Clone, Debug, Default)]
struct Raw(Option<Summary>);

impl PartialEq for Raw {
    fn eq(&self, _: &Raw) -> bool {
        true
    }
}

#[derive(Clone, Debug, PartialEq)]
struct RunMeta {
    id: String,
    file: PathBuf,
    pid: Option<u32>,
    pid_started: Option<i64>,
    from: String,
    to: String,
}

fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}

fn round3(x: f64) -> f64 {
    (x * 1000.0).round() / 1000.0
}

/// A number as a run file holds it: rounded as written, never below 0, and a number that is not
/// finite (or does not stay finite rounded) as 0 where one must be, else unknown.
fn kept(x: f64, round: fn(f64) -> f64) -> f64 {
    Some(round(x)).filter(|v| v.is_finite() && *v >= 0.0).unwrap_or(0.0)
}

fn kept_opt(x: Option<f64>, round: fn(f64) -> f64) -> Option<f64> {
    x.map(round).filter(|v| v.is_finite() && *v >= 0.0)
}

/// The most a jitter may be (ms): a minute. The UDP sender's timestamps make it, and a server
/// that sends can set them to anything.
const JITTER_CAP_MS: f64 = 60_000.0;
/// The most a count from the other end may come to, per stream (Mbit/s): the window's own
/// ceiling (100 Gbit/s; a server paces to at most that per stream).
const PEER_MBPS_PER_STREAM: f64 = crate::MAX_BITRATE as f64 / 1e6;
/// The fields of a direction a claim of the other end may be rejected from.
const REJECT_FIELDS: &[&str] = &["received_bytes", "sent_bytes", "peer_retransmits", "udp.lost", "udp.out_of_order", "udp.jitter_ms"];

/// A direction's numbers with what the other end claims held to what can be: the
/// server's count of what it received cannot exceed what this computer sent, and the sender's
/// count cannot fall short of what this computer received; the other end's seconds must be close
/// to this side's own (3 s and a tenth); its rate is at most the window's ceiling per stream; lost
/// and out-of-order packets at most the packets counted; jitter at most a minute; resent segments
/// at most the bytes sent. A claim out of bounds is no measurement: null, its field named.
fn checked_dir(d: &DirResult) -> (DirResult, Vec<&'static str>) {
    let mut d = d.clone();
    let mut rejected = Vec::new();
    let own_secs = if d.up { d.sent_secs } else { d.recv_secs };
    let (peer_bytes, peer_secs) = if d.up { (d.recv_bytes, d.recv_secs) } else { (d.sent_bytes, d.sent_secs) };
    let ceiling = PEER_MBPS_PER_STREAM * f64::from(d.streams.max(1));
    let peer_bad = match (peer_bytes, peer_secs) {
        (Some(b), Some(s)) => {
            let far = own_secs.is_some_and(|o| (s - o).abs() > 3.0 + o * 0.1);
            let order = if d.up { d.sent_bytes.is_some_and(|sent| b > sent) } else { d.recv_bytes.is_some_and(|got| b < got) };
            let rate = s <= 0.0 || b as f64 * 8.0 / s / 1e6 > ceiling;
            far || order || rate || !s.is_finite()
        }
        (None, None) => false,
        _ => true,
    };
    if peer_bad {
        if d.up {
            (d.recv_bytes, d.recv_secs) = (None, None);
            rejected.push("received_bytes");
        } else {
            (d.sent_bytes, d.sent_secs) = (None, None);
            rejected.push("sent_bytes");
        }
    }
    let sent = d.sent_bytes.or(d.recv_bytes);
    if d.peer_retrans.is_some_and(|n| n < 0 || sent.is_none_or(|s| n as u64 > s)) {
        d.peer_retrans = None;
        rejected.push("peer_retransmits");
    }
    if d.udp_lost.is_some_and(|l| d.udp_total.is_none_or(|t| l > t)) {
        d.udp_lost = None;
        rejected.push("udp.lost");
    }
    if d.udp_ooo.is_some_and(|o| d.udp_total.is_none_or(|t| o > t)) {
        d.udp_ooo = None;
        rejected.push("udp.out_of_order");
    }
    if d.jitter_ms.is_some_and(|j| !j.is_finite() || !(0.0..=JITTER_CAP_MS).contains(&j)) {
        d.jitter_ms = None;
        rejected.push("udp.jitter_ms");
    }
    (d, rejected)
}

/// Who counted a direction's headline (`DirResult::headline`): the receiver's count, else the
/// sender's; "server" when that is the other end (a server's numbers are its own claim).
fn counted_by(d: &DirResult) -> Option<&'static str> {
    d.headline().map(|(_, receiver)| if receiver == d.up { "server" } else { "this_pc" })
}

/// A stream's numbers held as a direction's are: lost at most the packets counted, jitter at
/// most a minute.
fn checked_stream(s: &mut StreamRow) {
    if s.lost.is_some_and(|l| s.total.is_none_or(|t| l > t)) {
        s.lost = None;
    }
    if s.jitter_ms.is_some_and(|j| !j.is_finite() || !(0.0..=JITTER_CAP_MS).contains(&j)) {
        s.jitter_ms = None;
    }
}

impl Report {
    /// Every number as the run file holds it (`kept`), and every claim of the other end held to
    /// what can be (`checked_dir`, `checked_stream`), so what a run says and what `status` reads
    /// back from its file are the same values.
    fn tidy(&mut self) {
        self.elapsed = kept(self.elapsed, round2).min(f64::from(crate::MAX_SECONDS) + 60.0);
        if let Some(o) = self.outcome.as_mut() {
            o.at = kept_opt(o.at, round2);
        }
        self.rejected.resize(self.dirs.len(), Vec::new());
        for (d, rejected) in self.dirs.iter_mut().zip(self.rejected.iter_mut()) {
            d.sent_secs = kept_opt(d.sent_secs, round3);
            d.recv_secs = kept_opt(d.recv_secs, round3);
            d.jitter_ms = kept_opt(d.jitter_ms, round3);
            let (checked, now) = checked_dir(d);
            *d = checked;
            for f in now {
                if !rejected.contains(&f) {
                    rejected.push(f);
                }
            }
        }
        if let Some(l) = self.latency.as_mut() {
            l.idle_ms = kept_opt(l.idle_ms, round3);
            l.loaded_ms = kept_opt(l.loaded_ms, round3);
            l.loaded_p95_ms = kept_opt(l.loaded_p95_ms, round3);
        }
        for s in &mut self.streams {
            checked_stream(s);
            s.mbps = kept(s.mbps, round3);
            s.jitter_ms = kept_opt(s.jitter_ms, round3);
        }
        for p in &mut self.series {
            p.t = kept(p.t, round2);
            p.send = kept_opt(p.send, round3);
            p.recv = kept_opt(p.recv, round3);
        }
    }
}

/// A latency summary as it may be shown: the gateway's address masked without --private when it
/// is personal data (`mask6`: a router's EUI-64 link-local address names its hardware, a global
/// one this network). The other end's own address is the host tested: the point, always shown.
fn masked(s: Summary, private: bool) -> Summary {
    match &s.target {
        Some(latency::Target::Gateway(g)) => match g.parse::<IpAddr>() {
            Ok(ip) => Summary { target: Some(latency::Target::Gateway(shown_ip(ip, private))), ..s },
            Err(_) if masked_ok(g) && !private => s,
            Err(_) => Summary { target: Some(latency::Target::Gateway(String::new())), ..s },
        },
        // The other end's address as an address (no zone: the reader takes nothing else).
        Some(latency::Target::Peer(a)) if a.parse::<IpAddr>().is_err() => {
            let bare = a.split('%').next().unwrap_or_default();
            let target = bare.parse::<IpAddr>().ok().map(|ip| latency::Target::Peer(ip.to_string()));
            Summary { target, ..s }
        }
        _ => s,
    }
}

impl Report {
    /// A test that has not begun (a background run before its first look, or one that failed
    /// before the engine could start).
    fn idle(a: &TestArgs, c: &Chosen, from: String, planned_to: String, state: Option<RunState>, run: Option<RunMeta>) -> Report {
        Report {
            state,
            run,
            to: from.clone(),
            from,
            planned_to,
            host: host_text(a, c),
            address: Some(c.addr.ip()),
            zone: (c.scope() != 0).then_some(c.scope()),
            port: c.addr.port(),
            network: c.class.network(),
            outside_why: c.class.outside_why(),
            settings: a.settings(),
            latency_asked: a.latency,
            metered: c.metered,
            phase: "resolving",
            elapsed: 0.0,
            outcome: None,
            dirs: Vec::new(),
            rejected: Vec::new(),
            latency: None,
            link: String::new(),
            streams: Vec::new(),
            series: Vec::new(),
            hints: Vec::new(),
            private: a.private,
            host_in_summary: true,
            kept: None,
            latency_raw: Raw(None),
        }
    }

    /// The window's record of this test, again, from the typed fields: what `run::one_line` and
    /// `run::text_block` read.
    fn record(&self) -> RunRecord {
        let addr = match (self.address, self.zone) {
            (Some(ip), z) => crate::sock::show_addr(&match ip {
                IpAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(v6, self.port, 0, z.unwrap_or(0))),
                v4 => SocketAddr::new(v4, self.port),
            }),
            (None, _) => String::new(),
        };
        RunRecord {
            id: String::new(),
            time: iso_unix_ms(&self.from).map_or(0, |ms| (ms / 1000).max(0) as u64),
            label: String::new(),
            host: self.host.clone(),
            addr,
            settings: self.settings.clone(),
            outcome: self.outcome.clone().unwrap_or_default(),
            dirs: self.dirs.clone(),
            latency: self.latency.clone(),
            link: self.link.clone(),
            series: self.series.clone(),
            streams: self.streams.clone(),
            hints: self.hints.clone(),
            peer_version: String::new(),
            served: false,
        }
    }

    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        // The window's one line right after the summary: an agent reading the head has its answer
        // before the series and streams.
        let rec = self.outcome.is_some().then(|| self.record());
        v.push(("one_line", J::from(rec.as_ref().map(run::one_line))));
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "planned_to" => self.planned_to.as_str() }));
        v.push(("target", obj! { "host" => self.host.as_str(), "address" => self.address.map(|a| a.to_string()), "zone" => self.zone, "port" => u32::from(self.port), "network" => self.network, "outside_why" => self.outside_why }));
        v.push(("settings", settings_json(&self.settings, self.latency_asked)));
        v.push(("metered", J::from(self.metered)));
        v.push(("phase", J::from(self.phase)));
        v.push(("elapsed_s", J::from(round2(self.elapsed))));
        v.push(("outcome", J::from(self.outcome.as_ref().map(outcome_json))));
        v.push(("directions", J::Arr(self.dirs.iter().enumerate().map(|(i, d)| dir_json(d, self.settings.is_udp(), self.rejected.get(i).map_or(&[][..], Vec::as_slice))).collect())));
        v.push(("latency", J::from(self.latency.as_ref().map(latency_json))));
        v.push(("link", J::from(Some(self.link.as_str()).filter(|l| !l.is_empty()))));
        let udp = self.settings.is_udp();
        let streams = self
            .streams
            .iter()
            .map(|s| {
                obj! {
                    "id" => s.id,
                    "way" => if s.up { "up" } else { "down" },
                    "bytes" => s.bytes,
                    "mbps" => round3(s.mbps),
                    "retransmitted_bytes" => s.retrans_bytes,
                    "rtt_ms" => s.rtt_us.map(|u| round3(f64::from(u) / 1000.0)),
                    "cwnd_bytes" => s.cwnd,
                    "jitter_ms" => s.jitter_ms.map(round3),
                    "lost" => s.lost,
                    "packets" => if udp { s.total } else { None },
                }
            })
            .collect();
        v.push(("streams", J::Arr(streams)));
        v.push(("series", J::Arr(self.series.iter().map(|p| obj! { "t" => round2(p.t), "up_mbps" => p.send.map(round3), "down_mbps" => p.recv.map(round3) }).collect())));
        v.push(("hints", J::Arr(self.hints.iter().map(|h| J::from(h.as_str())).collect())));
        v.push(("iperf_text", J::from(rec.as_ref().map(run::text_block))));
        v.push(("kept", J::from(self.kept.as_deref().map(|id| obj! { "id" => id }))));
        v.push(("withheld", core::withheld(self.private, WITHHELD_V6)));
        J::result(self.summary(), v)
    }

    /// Where a headline rests on the server's own count, or a claim of the other end was rejected:
    /// said in the summary (" The server counted the up rate.").
    fn server_counted(&self) -> String {
        let ways: Vec<&str> = self.dirs.iter().filter(|d| counted_by(d) == Some("server")).map(DirResult::word).collect();
        let mut s = match ways[..] {
            [] => String::new(),
            [w] => format!(" The server counted the {w} rate."),
            _ => " The server counted both rates.".to_string(),
        };
        if self.rejected.iter().any(|r| !r.is_empty()) {
            s.push_str(" Some numbers the server sent could not be true and were left out (peer_claim_rejected).");
        }
        s
    }

    /// One or two plain sentences, from the numbers alone: the caller's own host (cleaned, cut),
    /// the address, the rates in words; never text from the network.
    fn summary(&self) -> String {
        let addr = self.address.map_or_else(|| "the host".to_string(), |a| a.to_string());
        let who = if self.host_in_summary && self.address.is_none_or(|a| a.to_string() != self.host) { format!("{} ({addr})", core::clean_name(&self.host, SUMMARY_HOST)) } else { addr };
        let lead = match self.state {
            Some(RunState::Failed) => "The run failed: ",
            Some(RunState::Stopped) => "The run was stopped: ",
            _ => "",
        };
        let at = |o: &TestOutcome| o.at.map(|a| format!(" after {} s", a.floor() as u64)).unwrap_or_default();
        let measured = || {
            let mut r = self.record();
            r.outcome = TestOutcome::complete();
            format!(" Measured until then: {}.{}", run::one_line(&r), self.server_counted())
        };
        let Some(o) = &self.outcome else {
            return match self.state {
                Some(RunState::Waiting | RunState::Running) if matches!(self.phase, "running" | "finishing") => {
                    let last = self.series.last().map(|p| [(p.send, "up"), (p.recv, "down")].iter().filter_map(|(v, w)| v.map(|m| format!("{} {w}", run::rate_text(m)))).collect::<Vec<_>>().join(", ")).filter(|s| !s.is_empty());
                    let now = last.map(|l| format!(", {l} in the last second")).unwrap_or_default();
                    format!("The test against {who} is running: {} of {} s{now}.", self.elapsed.floor() as u64, self.settings.seconds)
                }
                Some(RunState::Waiting | RunState::Running) => format!("The test against {who} is starting ({}).", self.phase),
                _ => format!("{lead}The test against {who} did not finish."),
            };
        };
        match o.kind.as_str() {
            "complete" => format!("{lead}{who}: {}.{}", run::one_line(&self.record()), self.server_counted()),
            "stopped" if self.dirs.is_empty() => format!("{lead}The test against {who} was stopped before any data moved."),
            "stopped" => format!("{lead}The test against {who} was stopped{}.{}", at(o), measured()),
            _ => {
                let m = if self.dirs.is_empty() { String::new() } else { measured() };
                format!("{lead}The test against {who} failed{}: {}.{m}", at(o), why_words(why_of(&o.reason), self.port))
            }
        }
    }
}

fn settings_json(s: &Settings, latency: bool) -> J {
    obj! {
        "proto" => if s.is_udp() { "udp" } else { "tcp" },
        "direction" => s.direction.as_str(),
        "streams" => s.streams,
        "seconds" => s.seconds,
        "rate_bps" => s.is_udp().then_some(s.bitrate),
        "latency" => latency,
    }
}

fn outcome_json(o: &TestOutcome) -> J {
    let failed = o.kind == "failed";
    obj! {
        "kind" => o.kind.as_str(),
        "at_s" => o.at.map(round2),
        "why" => failed.then(|| why_of(&o.reason)),
        "reason" => Some(o.reason.as_str()).filter(|r| !r.is_empty()),
    }
}

fn dir_json(d: &DirResult, udp: bool, rejected: &[&'static str]) -> J {
    obj! {
        "way" => d.word(),
        "counted_by" => counted_by(d),
        "peer_claim_rejected" => J::Arr(rejected.iter().map(|f| J::from(*f)).collect()),
        "streams" => d.streams,
        "received_mbps" => d.recv_mbps().map(round3),
        "sent_mbps" => d.sent_mbps().map(round3),
        "received_bytes" => d.recv_bytes,
        "received_s" => d.recv_secs.map(round3),
        "sent_bytes" => d.sent_bytes,
        "sent_s" => d.sent_secs.map(round3),
        "retransmitted_bytes" => d.retrans_bytes,
        "retransmitted_pct" => d.retrans_share().map(|p| round2(p.min(100.0))),
        "peer_retransmits" => d.peer_retrans,
        "udp" => udp.then(|| obj! { "lost" => d.udp_lost, "total" => d.udp_total, "loss_pct" => d.loss_percent().map(|p| round2(p.min(100.0))), "out_of_order" => d.udp_ooo, "jitter_ms" => d.jitter_ms.map(round3) }),
    }
}

fn latency_json(l: &Summary) -> J {
    let (target, address) = match &l.target {
        Some(latency::Target::Peer(a)) => (Some("peer"), Some(a.as_str())),
        Some(latency::Target::Gateway(a)) => (Some("gateway"), Some(a.as_str())),
        None => (None, None),
    };
    obj! {
        "target" => target,
        "address" => address.filter(|a| !a.is_empty()),
        "idle_ms" => l.idle_ms.map(round3),
        "loaded_ms" => l.loaded_ms.map(round3),
        "loaded_p95_ms" => l.loaded_p95_ms.map(round3),
        "added_ms" => l.added_ms().map(round3),
        "grade" => l.grade(),
        "idle_sent" => l.idle_sent,
        "idle_lost" => l.idle_lost,
        "loaded_sent" => l.loaded_sent,
        "loaded_lost" => l.loaded_lost,
    }
}

// ---------- testing ----------

/// A background run: its id, its run file (`file` to open, `shown` for documents) and the
/// machinery's config.
struct Live {
    id: String,
    file: PathBuf,
    shown: PathBuf,
    cfg: cli_runs::Config,
    /// `run` or `serve`: the command its documents are of.
    command: &'static str,
}

/// The engine's state as a report: live while it goes, its record once it is done.
#[allow(clippy::too_many_arguments)]
fn report_of(a: &TestArgs, c: &Chosen, client: &Client, from_ms: i64, to_ms: Option<i64>, state: Option<RunState>, live: Option<&Live>, svc: &Services) -> Report {
    let planned = from_ms.saturating_add(i64::from(a.seconds) * 1000);
    let run = state.and(live).map(|l| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(from_ms), to: svc.iso(planned) });
    let mut r = Report::idle(a, c, svc.iso(from_ms), svc.iso(planned), state, run);
    r.to = svc.iso(to_ms.unwrap_or_else(|| (svc.now_ms)()));
    let l = client.live.lock().unwrap_or_else(|e| e.into_inner()).clone();
    r.phase = phase_word(l.phase);
    r.link = cut(&l.link, LINK_CAP);
    match &l.record {
        Some(rec) => fill_from_record(&mut r, rec),
        None => {
            r.elapsed = l.elapsed;
            r.series = l.series.iter().take(SERIES_MAX).copied().collect();
            r.streams = l.streams.iter().take(STREAMS_MAX).cloned().collect();
            r.latency = l.target.clone().map(|t| masked(Summary::build(Some(t), &l.idle, &l.loaded), a.private));
        }
    }
    r.tidy();
    r
}

/// A finished test's record into the report: its outcome (the reason cleaned and cut), what each
/// way measured, the latency, the link, the series and streams, the hints.
fn fill_from_record(r: &mut Report, rec: &RunRecord) {
    let mut o = rec.outcome.clone();
    o.reason = cut(&o.reason, REASON_CAP);
    r.elapsed = rec.series.last().map_or(0.0, |p| p.t);
    r.outcome = Some(o);
    r.dirs = rec.dirs.clone();
    r.latency = rec.latency.clone().map(|s| masked(s, r.private));
    r.latency_raw = Raw(rec.latency.clone());
    if !rec.link.is_empty() {
        r.link = cut(&rec.link, LINK_CAP);
    }
    r.series = rec.series.iter().take(SERIES_MAX).copied().collect();
    r.streams = rec.streams.iter().take(STREAMS_MAX).cloned().collect();
    r.hints = rec.hints.iter().map(|h| cut(h, HINT_CAP)).filter(|h| !h.is_empty()).take(HINTS_MAX).collect();
    r.tidy();
}

/// A run's document saved to its file, and kept as what a panic marks failed from now on.
fn save_result(l: &Live, result: J, error: Option<&Failure>) {
    let doc = document_of(l.command, &result, error);
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((result, l.command));
    let _ = cli_runs::save(&l.file, doc.as_bytes());
}

/// The test: the engine started on exactly the chosen address, looked at every quarter second (a
/// background run looks for a stop request and saves its file meanwhile), told to stop when its
/// time and the engine's own deadlines are long past, and given up some seconds after that. The
/// report and the state it ended in.
fn test_run(a: &TestArgs, c: &Chosen, svc: &Services, live: Option<&Live>) -> (Report, RunState) {
    let from = (svc.now_ms)();
    let client = (svc.start_test)(request_for(a, c));
    #[cfg(feature = "dev-hooks")]
    if live.is_some() && dev("detached") {
        panic!("a panic on purpose (VIBEPERF_DEV_PANIC)");
    }
    let deadline = from.saturating_add(i64::from(a.seconds) * 1000 + GRACE_MS);
    let (mut asked_stop, mut told, mut saved_at) = (false, None::<i64>, None::<i64>);
    loop {
        if client.finished() {
            break;
        }
        let now = (svc.now_ms)();
        if let Some(l) = live {
            if !asked_stop && cli_runs::pending(&l.cfg, &l.id, "stop") {
                asked_stop = true;
                client.stop();
            }
            if saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                save_result(l, report_of(a, c, &client, from, None, Some(RunState::Running), live, svc).json(), None);
                saved_at = Some(now);
            }
        }
        if told.is_none() && now >= deadline {
            client.stop();
            told = Some(now);
        }
        if told.is_some_and(|t| now >= t + GIVE_UP_MS) {
            // The engine never ended (it cannot be made to): what it measured, as failed.
            let mut r = report_of(a, c, &client, from, Some(now), live.map(|_| RunState::Done), live, svc);
            r.outcome = Some(TestOutcome::failed(NO_END, Some(r.elapsed)));
            r.phase = "done";
            return (r, RunState::Done);
        }
        (svc.pause)(POLL_MS);
    }
    let now = (svc.now_ms)();
    let state = if asked_stop { RunState::Stopped } else { RunState::Done };
    let r = report_of(a, c, &client, from, Some(now), live.map(|_| state), live, svc);
    drop(client.join());
    (r, state)
}

/// The one slot a foreground test takes for its time (`cli_runs::foreground_slot`: the cap counts
/// it, so no background run starts beside it, and no second test), the runs folder held as itself
/// meanwhile (a link at it or at the data folder refused). The module's refusal in Perf's words.
fn foreground_slot(svc: &Services) -> Result<cli_runs::Foreground, Failure> {
    make_data_root(svc)?;
    cli_runs::foreground_slot(&svc.runs_config()).map_err(|r| {
        let said = match (r.code, r.state.as_deref()) {
            ("busy", Some("cap")) => Some("A test is going on already; one goes at a time."),
            (_, Some("slot_broken")) => Some("A slot file of the runs folder is not one of ours."),
            (_, Some("link")) => Some("The runs folder leads elsewhere through a link, which a test does not follow."),
            (_, Some("not_a_folder")) => Some("The runs folder is not a folder."),
            ("io", None) => Some("The runs folder could not be made or opened."),
            _ => None,
        };
        let mut f = from_refusal(r);
        if let Some(s) = said {
            f.message = s.to_string();
        }
        f
    })
}
/// `run`: the slot first (a second test is refused before anything is looked up or sent), then the
/// host looked up and judged, then the test.
fn run_now(call: &Call, svc: &Services) -> Outcome<J> {
    let p = call.parsed();
    let ready = work_out(p, "run").and_then(|a| {
        let slot = foreground_slot(svc)?;
        let c = target_of(&a, None, svc)?;
        Ok((a, c, slot))
    });
    let (a, c, _slot) = match ready {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let (mut report, _) = test_run(&a, &c, svc, None);
    let error = keep_asked(p, &mut report, svc);
    Outcome { result: Some(report.json()), error }
}

/// `--keep` once the test has ended: into the window's history (`keep`), the report says where;
/// a test that could not be kept is `partial` with the history's refusal (its state). Nothing
/// without --keep, or for a report with no outcome; a test the engine never ended has one (failed,
/// `NO_END`, from `test_run`), so it is kept as failed.
fn keep_asked(p: &core::Parsed, report: &mut Report, svc: &Services) -> Option<Failure> {
    if !p.flag("--keep") || report.outcome.is_none() {
        return None;
    }
    let label = p.str("--label").ok().flatten();
    match keep(report, label, svc) {
        Ok(id) => {
            report.kept = Some(id);
            None
        }
        Err(f) => Some(Failure { state: f.state, detail: f.detail, ..Failure::new("partial", "The test is done, but it could not be kept in the window's history.") }),
    }
}

// ---------- the window's history: --keep and label, under the window's lock ----------

/// A history id as the window writes them (16 hex digits) and `label` takes them: letters and
/// digits, at most `ID_CAP`.
fn id_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= ID_CAP && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// One change of the window's history (`local_data\history.json`), as the window's history store
/// makes it (read the newest file, change it, write it whole) but through the family's journal
/// lock (`store_lock::update_locked`): the window's store takes the same lock for each of its
/// writes (`Store::locked`), so neither drops the other's change. A damaged or oversized history is
/// never written (the window keeps it aside itself); held for 5 s it is busy; nothing is written
/// in either case.
fn change_history<R>(svc: &Services, change: impl FnOnce(&mut crate::history::History) -> Result<R, Failure>) -> Result<R, Failure> {
    use crate::store_lock::Refused;
    make_data_root(svc)?;
    let path = svc.paths.local_data.join("history.json");
    crate::store_lock::update_locked::<crate::history::History, R, Failure>(&path, crate::store_lock::COMPANION_WAIT, HISTORY_CAP, change).map_err(|e| match e {
        Refused::Declined(f) => f,
        Refused::Busy => Failure::new("busy", "The window's history was being written for 5 s (by the window or another companion command), so nothing was written.").with_state("history_busy"),
        Refused::Damaged => Failure::refused("The window's history does not read as VibePerf's history (or is over 32 MiB), so nothing was written; the window keeps a damaged history aside itself.", "damaged"),
        other => Failure::refused("The window's history or its folder could not be written as a plain file of VibePerf's own on this PC, so nothing was written.", word(other.word()).unwrap_or("io")),
    })
}

/// `--keep`: a finished test into the window's history as the window adds each of its own
/// (`history::add`: the newest first, once by id, the last 200), its record made again from this
/// run's own checked numbers (`Report::record`, the gateway's address whole as the engine measured
/// it), a fresh id (the engine's own `new_id`), the label cleaned as the window cleans it.
fn keep(r: &Report, label: Option<&str>, svc: &Services) -> Result<String, Failure> {
    let mut rec = r.record();
    rec.id = crate::client::new_id();
    rec.label = label.map(crate::history::clean_label).unwrap_or_default();
    if r.latency_raw.0.is_some() {
        rec.latency = r.latency_raw.0.clone();
    }
    let id = rec.id.clone();
    change_history(svc, move |h| {
        crate::history::add(h, rec);
        Ok(())
    })?;
    Ok(id)
}

/// `label <id> <text> | --remove`: the window's `label_commit` (`history::set_label`, cleaned by
/// `history::clean_label`) on the saved test of that id, under the window's lock.
fn label_cmd(p: &core::Parsed, svc: &Services) -> Result<J, Failure> {
    let id = p.arg_str(0).map_err(Failure::from)?.unwrap_or_default().to_string();
    if !id_ok(&id) {
        return Err(late_usage("label", "label takes a saved test's id, as history lists it: letters and digits, at most 32."));
    }
    let text = match (p.arg_str(1).map_err(Failure::from)?, p.flag("--remove")) {
        (Some(t), false) => t.to_string(),
        (None, true) => String::new(),
        (Some(_), true) => return Err(late_usage("label", "label takes a text or --remove, not both.")),
        (None, false) => return Err(late_usage("label", "label needs the text to give the test, or --remove to take its label away.")),
    };
    if text.chars().count() > 1024 {
        return Err(late_usage("label", "label's text takes at most 1 024 characters (80 are kept)."));
    }
    let private = p.flag("--private");
    let (before, after) = change_history(svc, |h| {
        let Some(before) = h.runs.iter().find(|r| r.id == id && !r.served).map(|r| r.label.clone()) else {
            return Err(Failure::new("not_found", "No saved test has that id; nothing was written.").with_state("no_such_test").with_value(OsStr::new(&id)));
        };
        crate::history::set_label(h, &id, &text);
        let after = h.runs.iter().find(|r| r.id == id).map(|r| r.label.clone()).unwrap_or_default();
        Ok((before, after))
    })?;
    let shown = |l: &str| (!l.is_empty()).then(|| cut(l, crate::history::MAX_LABEL));
    let labelled = obj! { "id" => id.as_str(), "label" => shown(&after), "before" => if private { shown(&before) } else { None } };
    let summary = if after.is_empty() { "The saved test has no label now." } else { "The saved test is labelled now." };
    Ok(J::result(summary, vec![("labelled", labelled), ("withheld", core::withheld(private, &["labels"]))]))
}

// ---------- serve: the window's Start server, with an end ----------

#[derive(Clone, Copy, Debug)]
struct ServeArgs {
    port: u16,
    for_ms: u64,
    loopback: bool,
}

fn serve_args(p: &core::Parsed) -> ServeArgs {
    ServeArgs { port: p.number("--port").map_or(crate::proto::DEFAULT_PORT, |n| n as u16), for_ms: p.duration("--for").map_or(SERVE_DEFAULT_MS, |d| d.as_millis() as u64), loopback: p.flag("--loopback") }
}

/// Where a serve listens and why Windows Firewall needs to ask nothing, judged before anything
/// listens (no command raises a Windows dialog): 127.0.0.1 with --loopback; else the
/// window's own address (`controller::SERVER_BIND`) when the window's own check for THIS exe
/// (`controller::system_fw_check`) says the firewall is off on the active networks, or an allow
/// rule for VibePerf-cli.exe already covers TCP and UDP on the port and no block rule names it:
/// the cases the window's `firewall_answer` serves without asking. Anything else is refused
/// (`firewall`) with the reason in `detail`; block-all is refused too (no machine could reach the
/// server, and whether Windows would ask is not known without trying).
fn serve_place(a: &ServeArgs, svc: &Services) -> Result<(IpAddr, &'static str), Failure> {
    if a.loopback {
        return Ok((IpAddr::V4(Ipv4Addr::LOCALHOST), "loopback"));
    }
    let c = (svc.fw_check)(&svc.exe, a.port);
    let why = match &c.status {
        Ok(st) if !st.enabled => return Ok((crate::controller::SERVER_BIND, "off")),
        Ok(st) if st.block_all => "block_all",
        Ok(_) if !c.blocks.is_empty() => "block_rules",
        Ok(_) if c.allowed => return Ok((crate::controller::SERVER_BIND, "allowed")),
        Ok(_) => "no_rule",
        Err(_) => "unknown",
    };
    Err(Failure::refused("Windows Firewall would have to ask about VibePerf-cli.exe before another machine could reach it, so nothing listens.", "firewall").with_value(OsStr::new(&a.port.to_string())).with_detail(why))
}

/// A test the server served, as the window's server log keeps it.
#[derive(Clone, Debug, PartialEq)]
struct ServedRow {
    at: String,
    peer: String,
    proto: &'static str,
    direction: &'static str,
    streams: u32,
    seconds: u32,
    kind: &'static str,
}

impl ServedRow {
    fn of(r: &RunRecord, svc: &Services) -> ServedRow {
        ServedRow {
            at: svc.iso(i64::try_from(r.time).unwrap_or(0).saturating_mul(1000)),
            peer: r.host.parse::<IpAddr>().map(|ip| ip.to_string()).unwrap_or_default(),
            proto: if r.settings.is_udp() { "udp" } else { "tcp" },
            direction: DIRECTION_VALUES.iter().copied().find(|d| *d == r.settings.direction).unwrap_or("normal"),
            // The server's own limits (an iperf3 client may ask for more than the window
            // offers), so the row says what the window's server log says.
            streams: r.settings.streams.clamp(1, crate::proto::MAX_STREAMS),
            seconds: r.settings.seconds.min(crate::proto::MAX_TIME),
            kind: KIND_VALUES.iter().copied().find(|k| *k == r.outcome.kind).unwrap_or("failed"),
        }
    }

    fn json(&self) -> J {
        obj! { "at" => self.at.as_str(), "peer" => self.peer.as_str(), "proto" => self.proto, "direction" => self.direction, "streams" => self.streams, "seconds" => self.seconds, "kind" => self.kind }
    }

    fn from_value(v: &V) -> Option<ServedRow> {
        let peer = v.get("peer")?.as_str()?;
        if peer.len() > PEER_CAP || peer.parse::<IpAddr>().ok()?.to_string() != peer {
            return None;
        }
        Some(ServedRow {
            at: time_of(v.get("at")?)?,
            peer: peer.to_string(),
            proto: word_of(v, "proto", PROTO_VALUES)?,
            direction: word_of(v, "direction", DIRECTION_VALUES)?,
            streams: u32_of(v, "streams").filter(|s| (1..=crate::proto::MAX_STREAMS).contains(s))?,
            seconds: u32_of(v, "seconds").filter(|s| *s <= crate::proto::MAX_TIME)?,
            kind: word_of(v, "kind", KIND_VALUES)?,
        })
    }
}

/// What a serve says, built live or rebuilt from its run file (every field checked; the summary
/// made again from the numbers).
#[derive(Clone, Debug, PartialEq)]
struct ServeReport {
    state: Option<RunState>,
    run: Option<RunMeta>,
    bind: IpAddr,
    port: u16,
    firewall: &'static str,
    from: String,
    to: String,
    planned_to: String,
    listening: bool,
    served: Vec<ServedRow>,
    served_total: u64,
    serving_now: bool,
    /// A settled run: its process ended before it finished.
    unfinished: bool,
}

/// "45 s", "10 min", "1 h 30 min": a span in a summary.
fn span_words(ms: i64) -> String {
    let s = ms.max(0) / 1000;
    match s {
        0..=119 => format!("{s} s"),
        120..=5_999 => format!("{} min", s / 60),
        _ => format!("{} h {} min", s / 3600, s / 60 % 60),
    }
}

impl ServeReport {
    fn idle(a: &ServeArgs, bind: IpAddr, firewall: &'static str, from: String, planned_to: String, state: Option<RunState>, run: Option<RunMeta>) -> ServeReport {
        ServeReport { state, run, bind, port: a.port, firewall, to: from.clone(), from, planned_to, listening: false, served: Vec::new(), served_total: 0, serving_now: false, unfinished: false }
    }

    fn json(&self) -> J {
        let mut v: Vec<(&str, J)> = Vec::new();
        if let Some(s) = self.state {
            v.push(("state", J::from(s.word())));
        }
        if let Some(m) = &self.run {
            let (file, lossy) = core::lossy_os(m.file.as_os_str());
            let mut run = obj! { "id" => m.id.as_str(), "file" => file, "pid" => m.pid, "pid_started" => m.pid_started, "from" => m.from.as_str(), "to" => m.to.as_str() };
            if lossy {
                run.set("lossy", true);
            }
            v.push(("run", run));
        }
        v.push(("server", obj! { "bind" => self.bind.to_string(), "port" => u32::from(self.port), "firewall" => self.firewall }));
        v.push(("window", obj! { "from" => self.from.as_str(), "to" => self.to.as_str(), "planned_to" => self.planned_to.as_str() }));
        v.push(("listening", J::from(self.listening)));
        v.push(("served", J::Arr(self.served.iter().map(ServedRow::json).collect())));
        v.push(("served_total", J::from(self.served_total)));
        v.push(("serving_now", J::from(self.serving_now)));
        J::result(self.summary(), v)
    }

    /// Plain sentences of the port, times and counts only (a served peer's address never: a run
    /// file is anyone's to write). A stopped, failed or unfinished run says so first.
    fn summary(&self) -> String {
        let port = self.port;
        let place = if self.bind.is_loopback() { "127.0.0.1 only" } else { "every address" };
        let n = self.served_total;
        let tests = format!("{n} test{} served", if n == 1 { "" } else { "s" });
        let span = span_words(iso_unix_ms(&self.to).unwrap_or(0) - iso_unix_ms(&self.from).unwrap_or(0));
        let until = self.planned_to.get(11..16).unwrap_or("");
        match self.state {
            Some(RunState::Waiting) => format!("The server on port {port} has not begun yet."),
            Some(RunState::Running) => format!("Serving on port {port} ({place}) until {until}: {tests} so far."),
            Some(RunState::Stopped) => format!("The server on port {port} was stopped after {span}: {tests}."),
            Some(RunState::Failed) if self.unfinished => format!("The server on port {port} ended unfinished after {span} (its process ended): {tests}."),
            Some(RunState::Failed) => format!("The server on port {port} failed after {span}: {tests}."),
            _ => format!("Served on port {port} ({place}) for {span}: {tests}."),
        }
    }

    /// The engine's server as it stands: the port held, a test going, its log (oldest first, at
    /// most the log's 100), and the tests seen in all (`seen`: the ids, across looks).
    fn fill(&mut self, live: &Mutex<crate::server::ServerLive>, seen: &mut std::collections::HashSet<String>, svc: &Services) {
        let l = live.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.listening = l.listening && !l.stopped;
        self.serving_now = l.current.is_some();
        for r in &l.log {
            seen.insert(r.id.clone());
        }
        self.served = l.log.iter().rev().take(crate::server::LOG_MAX).rev().map(|r| ServedRow::of(r, svc)).collect();
        self.served_total = (seen.len() as u64).max(self.served.len() as u64);
    }

    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<ServeReport> {
        if doc.get("app")?.as_str()? != "vibeperf" || doc.get("command")?.as_str()? != "serve" {
            return None;
        }
        let r = doc.get("result")?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: opt_u32(m, "pid")?,
            pid_started: opt(m, "pid_started", V::as_i64)?,
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        let s = r.get("server")?;
        let bind = match s.get("bind")?.as_str()? {
            "::" => crate::controller::SERVER_BIND,
            "127.0.0.1" => IpAddr::V4(Ipv4Addr::LOCALHOST),
            _ => return None,
        };
        let firewall = word_of(s, "firewall", FIREWALL_VALUES)?;
        if (firewall == "loopback") != bind.is_loopback() {
            return None;
        }
        let w = r.get("window")?;
        let served = arr(r, "served", crate::server::LOG_MAX)?.iter().map(ServedRow::from_value).collect::<Option<Vec<_>>>()?;
        Some(ServeReport {
            state: Some(cfg.state(r.get("state")?.as_str()?)?),
            run: Some(run),
            bind,
            port: u16::try_from(u(s, "port")?).ok().filter(|p| *p > 0)?,
            firewall,
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            planned_to: time_of(w.get("planned_to")?)?,
            listening: b(r, "listening")?,
            served_total: u(r, "served_total")?.max(served.len() as u64),
            served,
            serving_now: b(r, "serving_now")?,
            unfinished: doc.get("error").and_then(|e| e.get("state")).and_then(V::as_str) == Some("ended_unfinished"),
        })
    }
}

/// The serve itself: the window's server started on `bind` and the port, the port taken (or the
/// engine's refusal: `port_taken`, `listen_failed`), then looked at every quarter second until
/// `--for` is up (a background run looks for a stop request and saves its file meanwhile), then
/// shut down (a test going gets the server's terminate, as at the window's Stop). The report, the
/// state it ended in, and the failure when it could not listen (`listened` false then).
fn serve_run(a: &ServeArgs, bind: IpAddr, firewall: &'static str, svc: &Services, live: Option<&Live>) -> (ServeReport, RunState, Option<Failure>, bool) {
    let from = (svc.now_ms)();
    let planned = from.saturating_add(a.for_ms as i64);
    let meta = |l: &Live| RunMeta { id: l.id.clone(), file: l.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(from), to: svc.iso(planned) };
    let mut rep = ServeReport::idle(a, bind, firewall, svc.iso(from), svc.iso(planned), live.map(|_| RunState::Running), live.map(meta));
    let server = (svc.start_server)(crate::server::Opts { bind, port: a.port, record: None });
    // The engine's listener takes the port on its own thread: waited for on the wall clock.
    let began = std::time::Instant::now();
    let first = loop {
        let l = server.live.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if l.listening || l.stopped || began.elapsed() > Duration::from_millis(LISTEN_WAIT_MS as u64) {
            break l;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    if !first.listening {
        server.shutdown();
        let words = first.error.unwrap_or_default();
        let f = if words.starts_with("Port ") && words.contains("in use") {
            Failure::refused("The port is in use by another program, so nothing listens.", "port_taken").with_value(OsStr::new(&a.port.to_string()))
        } else {
            Failure::new("io", "The server could not listen.").with_state("listen_failed").with_detail(cut(&words, REASON_CAP))
        };
        rep.to = svc.iso((svc.now_ms)());
        rep.state = live.map(|_| RunState::Failed);
        return (rep, RunState::Failed, Some(f), false);
    }
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let (mut asked_stop, mut saved_at, mut died) = (false, None::<i64>, None::<String>);
    loop {
        let now = (svc.now_ms)();
        rep.fill(&server.live, &mut seen, svc);
        rep.to = svc.iso(now.min(planned));
        if let Some(l) = live {
            if cli_runs::pending(&l.cfg, &l.id, "stop") {
                asked_stop = true;
                break;
            }
            if saved_at.is_none_or(|t| now >= t + SAVE_MS as i64) {
                save_result(l, rep.json(), None);
                saved_at = Some(now);
            }
        }
        if now >= planned {
            break;
        }
        if server.finished() {
            died = Some(server.live.lock().unwrap_or_else(|e| e.into_inner()).error.clone().unwrap_or_default());
            break;
        }
        (svc.pause)(POLL_MS.min((planned - now).max(1) as u64));
    }
    let live_now = server.live.clone();
    server.shutdown();
    rep.fill(&live_now, &mut seen, svc);
    rep.to = svc.iso((svc.now_ms)().min(planned));
    let (state, error) = match died {
        Some(words) => (RunState::Failed, Some(Failure::new("io", "The server stopped listening before its time was up.").with_state("listen_failed").with_detail(cut(&words, REASON_CAP)))),
        None if asked_stop => (RunState::Stopped, None),
        None => (RunState::Done, None),
    };
    rep.state = live.map(|_| state);
    (rep, state, error, true)
}

/// `serve` in the foreground: the one slot (no test or other serve beside it), the firewall
/// judged, then the serve for its `--for`.
fn serve_now(call: &Call, svc: &Services) -> Outcome<J> {
    let a = serve_args(call.parsed());
    let ready = foreground_slot(svc).and_then(|slot| serve_place(&a, svc).map(|p| (slot, p)));
    let (_slot, (bind, firewall)) = match ready {
        Ok(x) => x,
        Err(f) => return Outcome::fail(f),
    };
    let (rep, _, error, listened) = serve_run(&a, bind, firewall, svc, None);
    if !listened {
        return Outcome { result: None, error };
    }
    Outcome { result: Some(rep.json()), error }
}

/// `start serve [serve's arguments]`: the serve detached. `start` judges the firewall itself (a
/// refusal is answered at once); the copy judges it again before it listens.
fn start_serve(call: &Call, svc: &Services) -> Result<J, Failure> {
    let parsed = call.parsed();
    let a = serve_args(parsed);
    let (bind, firewall) = serve_place(&a, svc)?;
    let cfg = svc.runs_config();
    make_data_root(svc)?;
    let host = RunHost { svc };
    let now = (svc.now_ms)();
    let (from, to) = (svc.iso(now), svc.iso(now.saturating_add(a.for_ms as i64)));
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        document_of("serve", &ServeReport::idle(&a, bind, firewall, from.clone(), to.clone(), Some(RunState::Waiting), Some(meta)).json(), None).into_bytes()
    };
    let copy = core::command_line(parsed, &call.world.cwd);
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    let summary = format!("A background server on port {} ({}) serves until {}.", a.port, if bind.is_loopback() { "127.0.0.1 only" } else { "every address" }, to.get(11..16).unwrap_or(""));
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background serve: `_detached <id> <file> serve <serve's line>`. The firewall judged again,
/// then it takes over only the file `start` prepared (its lock and the one slot), then serves.
fn detached_serve(call: &Call, svc: &Services) -> Outcome<J> {
    let parsed = call.parsed();
    let (id, file) = (parsed.via_args[0].to_string_lossy().into_owned(), PathBuf::from(&parsed.via_args[1]));
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = shown_place(&file, svc);
    let a = serve_args(parsed);
    let (bind, firewall) = match serve_place(&a, svc) {
        Ok(x) => x,
        Err(f) => {
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    let child = cli_runs::Child { id: id.clone(), file: file.clone(), command: "serve".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &child, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let live = Live { id: id.clone(), file, shown, cfg: cfg.clone(), command: "serve" };
    let now = (svc.now_ms)();
    let meta = RunMeta { id: id.clone(), file: live.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(now), to: svc.iso(now.saturating_add(a.for_ms as i64)) };
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((ServeReport::idle(&a, bind, firewall, svc.iso(now), meta.to.clone(), Some(RunState::Running), Some(meta)).json(), "serve"));
    #[cfg(feature = "dev-hooks")]
    if dev("detached") {
        panic!("a panic on purpose (VIBEPERF_DEV_PANIC)");
    }
    let (rep, state, error, _) = serve_run(&a, bind, firewall, svc, Some(&live));
    save_result(&live, rep.json(), error.as_ref());
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome { result: Some(rep.json()), error };
    drop(taken);
    outcome
}

/// A run file's result, whichever command it holds.
#[derive(Clone, Debug, PartialEq)]
enum AnyReport {
    Run(Box<Report>),
    Serve(Box<ServeReport>),
}

impl AnyReport {
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<AnyReport> {
        match doc.get("command")?.as_str()? {
            "run" => Report::from_value(doc, cfg).map(|r| AnyReport::Run(Box::new(r))),
            "serve" => ServeReport::from_value(doc, cfg).map(|r| AnyReport::Serve(Box::new(r))),
            _ => None,
        }
    }

    fn command(&self) -> &'static str {
        match self {
            AnyReport::Run(_) => "run",
            AnyReport::Serve(_) => "serve",
        }
    }

    fn run_mut(&mut self) -> Option<&mut RunMeta> {
        match self {
            AnyReport::Run(r) => r.run.as_mut(),
            AnyReport::Serve(r) => r.run.as_mut(),
        }
    }

    fn id(&self) -> Option<&str> {
        match self {
            AnyReport::Run(r) => r.run.as_ref().map(|m| m.id.as_str()),
            AnyReport::Serve(r) => r.run.as_ref().map(|m| m.id.as_str()),
        }
    }

    fn set_state(&mut self, s: RunState) {
        match self {
            AnyReport::Run(r) => r.state = Some(s),
            AnyReport::Serve(r) => {
                r.state = Some(s);
                r.unfinished = s == RunState::Failed;
            }
        }
    }

    fn json(&self) -> J {
        match self {
            AnyReport::Run(r) => r.json(),
            AnyReport::Serve(r) => r.json(),
        }
    }
}

// ---------- start, the background run, status, stop, runs ----------

/// The local time now as `YYYYMMDD-HHMMSS` (a run id's start).
fn stamp(svc: &Services) -> String {
    let ms = (svc.now_ms)();
    let local = ms.div_euclid(1000) + i64::from((svc.offset)(ms.div_euclid(1000)).unwrap_or(0)) * 60;
    let (y, mo, d) = core::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{mo:02}{d:02}-{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60)
}

/// `start run [run's arguments]`: the test detached. `start` looks the host up and judges it
/// itself (a refusal is answered at once); the background copy's line is `_detached <id> <file>`
/// and the run's own line as core writes it for a copy (`cli_core::command_line_with`), with the
/// address it chose added (`--address`, `--zone`), so the copy tests exactly what `start` judged.
fn start_run(call: &Call, svc: &Services) -> Result<J, Failure> {
    let parsed = call.parsed();
    let a = work_out(parsed, "start")?;
    let c = target_of(&a, None, svc)?;
    let cfg = svc.runs_config();
    make_data_root(svc)?;
    let host = RunHost { svc };
    let now = (svc.now_ms)();
    let (from, to) = (svc.iso(now), svc.iso(now.saturating_add(i64::from(a.seconds) * 1000)));
    let out = call.file("--out");
    let shown_out = out.map(|o| o.path.shown());
    let first = |id: &str, file: &Path| {
        let meta = RunMeta { id: id.to_string(), file: shown_out.clone().unwrap_or_else(|| file.to_path_buf()), pid: None, pid_started: None, from: from.clone(), to: to.clone() };
        run_document(&Report::idle(&a, &c, from.clone(), to.clone(), Some(RunState::Waiting), Some(meta)).json(), None).into_bytes()
    };
    let (ip_text, zone_text) = (c.addr.ip().to_string(), c.scope().to_string());
    let copy = core::command_line_with(parsed, &call.world.cwd, &[], &[("--address", Some(OsStr::new(&ip_text))), ("--zone", Some(OsStr::new(&zone_text)))]);
    let args = |_: &str, _: &Path| copy.clone();
    let place = out.map(|o| (o.path.as_path(), call.overwrite));
    let s = cli_runs::start(&cfg, &host, cli_runs::Detach { place, stamp: stamp(svc), first: &first, args: &args })?;
    let file = shown_out.unwrap_or_else(|| s.file.clone());
    let (file_text, lossy) = core::lossy_os(file.as_os_str());
    let mut run = obj! { "id" => s.id.as_str(), "file" => file_text, "pid" => s.pid, "pid_started" => s.pid_started, "from" => from.as_str(), "to" => to.as_str() };
    if lossy {
        run.set("lossy", true);
    }
    let host = host_text(&a, &c);
    let who = if host == c.addr.ip().to_string() { host } else { format!("{} ({})", core::clean_name(&host, SUMMARY_HOST), c.addr.ip()) };
    let summary = format!("A background test against {who} runs for {} s.", a.seconds);
    Ok(J::result(summary, vec![("run", run)]))
}

/// The background copy: `_detached <id> <file> run <run's line> --address <ip> --zone <n>`. Its
/// document goes to its run file; stdout is nobody's. Its own checks first (the line is sound, the
/// address judged again as `start` judged it), then it takes over only the file `start` prepared,
/// holding the run's lock and the one slot (`cli_runs::take_over`), then tests.
fn detached(call: &Call, svc: &Services) -> Outcome<J> {
    let parsed = call.parsed();
    let (id, file) = (parsed.via_args[0].to_string_lossy().into_owned(), PathBuf::from(&parsed.via_args[1]));
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let shown = shown_place(&file, svc);
    // `prepare` has judged it: an address that is not special.
    let ip = parsed.str("--address").ok().flatten().and_then(|s| s.parse::<IpAddr>().ok());
    let zone = parsed.number("--zone").map_or(0, |z| z as u32);
    let ready = work_out(parsed, CHILD).and_then(|a| {
        let ip = ip.ok_or_else(|| late_usage(CHILD, "The background run was started with arguments it cannot read."))?;
        let given = match ip {
            IpAddr::V6(v6) => SocketAddr::V6(std::net::SocketAddrV6::new(v6, a.port, 0, zone)),
            v4 => SocketAddr::new(v4, a.port),
        };
        let c = target_of(&a, Some(given), svc)?;
        Ok((a, c))
    });
    let (a, c) = match ready {
        Ok(x) => x,
        Err(f) => {
            // A refusal goes back to `start` as its answer, before the copy announces itself.
            let mut r = cli_runs::Refusal::new(f.code, "The background run did not begin.");
            if let Some(s) = f.state {
                r = r.state(s);
            }
            cli_runs::refuse_start(&cfg, &id, &r);
            return Outcome::fail(f);
        }
    };
    let child = cli_runs::Child { id: id.clone(), file: file.clone(), command: "run".into(), rest: Vec::new() };
    let taken = match cli_runs::take_over(&cfg, &host, &child, false) {
        Ok(t) => t,
        Err(f) => return Outcome::fail(f),
    };
    let live = Live { id: id.clone(), file, shown, cfg: cfg.clone(), command: "run" };
    // Before its first save, the result a panic would mark: a whole one, with nothing measured yet.
    let now = (svc.now_ms)();
    let planned = now.saturating_add(i64::from(a.seconds) * 1000);
    let meta = RunMeta { id: id.clone(), file: live.shown.clone(), pid: Some(std::process::id()), pid_started: cli_runs::own_start(), from: svc.iso(now), to: svc.iso(planned) };
    *LIVE_RUN.lock().unwrap_or_else(|e| e.into_inner()) = Some((Report::idle(&a, &c, svc.iso(now), svc.iso(planned), Some(RunState::Waiting), Some(meta)).json(), "run"));
    let (mut report, state) = test_run(&a, &c, svc, Some(&live));
    let error = keep_asked(parsed, &mut report, svc);
    save_result(&live, report.json(), error.as_ref());
    cli_runs::finish(&cfg, &id, state);
    let outcome = Outcome { result: Some(report.json()), error };
    drop(taken);
    outcome
}

// ---------- rebuilding a run file (status, runs) ----------

type V = serde_json::Value;

/// An RFC 3339 time as VibePerf writes it (`2026-11-24T14:00:00+01:00`) as ms since 1970; None
/// for anything else.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() != 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let ob = &b[19..];
    if !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (num(20..22)?, num(23..25)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000)
}

/// A time from a run file: one this app writes (`Services::iso`), or "" (what it writes for a
/// moment Windows cannot convert).
fn time_of(v: &V) -> Option<String> {
    let s = v.as_str()?;
    (s.is_empty() || iso_unix_ms(s).is_some()).then(|| s.to_string())
}

fn u(v: &V, k: &str) -> Option<u64> {
    v.get(k)?.as_u64()
}

fn u32_of(v: &V, k: &str) -> Option<u32> {
    u32::try_from(v.get(k)?.as_u64()?).ok()
}

fn b(v: &V, k: &str) -> Option<bool> {
    v.get(k)?.as_bool()
}

/// A value or null, as `Option`; None (outer) for a key missing or a value of another kind.
fn opt<T>(v: &V, k: &str, f: impl Fn(&V) -> Option<T>) -> Option<Option<T>> {
    match v.get(k)? {
        V::Null => Some(None),
        x => f(x).map(Some),
    }
}

fn opt_u64(v: &V, k: &str) -> Option<Option<u64>> {
    opt(v, k, V::as_u64)
}

fn opt_u32(v: &V, k: &str) -> Option<Option<u32>> {
    opt(v, k, |x| u32::try_from(x.as_u64()?).ok())
}

/// A finite number at least 0 (rates, seconds, milliseconds: the engine's own are never negative).
fn num_ok(x: &V) -> Option<f64> {
    x.as_f64().filter(|f| f.is_finite() && *f >= 0.0)
}

fn opt_num(v: &V, k: &str) -> Option<Option<f64>> {
    opt(v, k, num_ok)
}

fn opt_word(v: &V, k: &str, words: &[&'static str]) -> Option<Option<&'static str>> {
    opt(v, k, |x| words.iter().copied().find(|w| Some(*w) == x.as_str()))
}

/// One of these words, as the static word.
fn word_of(v: &V, k: &str, words: &[&'static str]) -> Option<&'static str> {
    let s = v.get(k)?.as_str()?;
    words.iter().copied().find(|w| *w == s)
}

fn arr<'a>(v: &'a V, k: &str, max: usize) -> Option<&'a [V]> {
    v.get(k)?.as_array().filter(|a| a.len() <= max).map(Vec::as_slice)
}

/// A text read back: what `cut` writes at this cap (or null, empty).
fn text_of(v: &V, k: &str, cap: usize) -> Option<String> {
    match v.get(k)? {
        V::Null => Some(String::new()),
        x => x.as_str().filter(|s| !s.is_empty() && cut_ok(s, cap)).map(str::to_string),
    }
}

/// What a host read back may be: what `host_text` writes from what `host_arg` lets through (a
/// zone only as an interface index).
fn host_ok(s: &str) -> bool {
    s.chars().count() <= HOST_CAP
        && !s.chars().any(|c| c.is_whitespace() || netinfo::invisible(c))
        && netinfo::parse_target(s).is_ok_and(|t| t.text() == s && t.port.is_none() && !t.host.starts_with('-') && t.zone.as_deref().is_none_or(|z| z.parse::<u32>().is_ok_and(|n| n.to_string() == z)))
}

fn settings_of(v: &V) -> Option<(Settings, bool)> {
    let proto = word_of(v, "proto", PROTO_VALUES)?;
    let udp = proto == "udp";
    let rate = opt_u64(v, "rate_bps")?;
    if udp != rate.is_some() || rate.is_some_and(|r| !(crate::MIN_BITRATE..=crate::MAX_BITRATE).contains(&r)) {
        return None;
    }
    let s = Settings {
        proto: if udp { "UDP" } else { "TCP" }.into(),
        direction: word_of(v, "direction", DIRECTION_VALUES)?.into(),
        streams: u32_of(v, "streams").filter(|s| (1..=crate::MAX_STREAMS).contains(s))?,
        seconds: u32_of(v, "seconds").filter(|s| (1..=crate::MAX_SECONDS).contains(s))?,
        bitrate: rate.unwrap_or(0),
        port: 0,
        window: 0,
    };
    Some((s, b(v, "latency")?))
}

fn outcome_of(v: &V) -> Option<TestOutcome> {
    let kind = word_of(v, "kind", KIND_VALUES)?;
    let reason = text_of(v, "reason", REASON_CAP)?;
    // The reason is a failed test's alone (a stop has none); `why` is made again from it.
    if kind != "failed" && !reason.is_empty() {
        return None;
    }
    Some(TestOutcome { kind: kind.into(), at: opt_num(v, "at_s")?, reason })
}

/// A direction read back, with the claims its writer rejected: every number within what
/// `checked_dir` lets through (nothing more to reject), each rejected field null.
fn dir_of(v: &V, udp: bool) -> Option<(DirResult, Vec<&'static str>)> {
    let rejected = arr(v, "peer_claim_rejected", REJECT_FIELDS.len())?.iter().map(|f| REJECT_FIELDS.iter().copied().find(|w| Some(*w) == f.as_str())).collect::<Option<Vec<_>>>()?;
    let d = dir_fields(v, udp)?;
    let null = |f: &str| match f {
        "received_bytes" => d.recv_bytes.is_none() && d.recv_secs.is_none(),
        "sent_bytes" => d.sent_bytes.is_none() && d.sent_secs.is_none(),
        "peer_retransmits" => d.peer_retrans.is_none(),
        "udp.lost" => d.udp_lost.is_none(),
        "udp.out_of_order" => d.udp_ooo.is_none(),
        _ => d.jitter_ms.is_none(),
    };
    (checked_dir(&d).1.is_empty() && rejected.iter().all(|f| null(f))).then_some((d, rejected))
}

fn dir_fields(v: &V, udp: bool) -> Option<DirResult> {
    let up = word_of(v, "way", WAY_VALUES)? == "up";
    let u_ = v.get("udp")?;
    let (udp_lost, udp_total, udp_ooo, jitter_ms) = match (udp, u_) {
        (false, V::Null) => (None, None, None, None),
        (true, x) if x.is_object() => (opt_u64(x, "lost")?, opt_u64(x, "total")?, opt_u64(x, "out_of_order")?, opt_num(x, "jitter_ms")?),
        _ => return None,
    };
    Some(DirResult {
        up,
        streams: u32_of(v, "streams").filter(|s| (1..=crate::MAX_STREAMS).contains(s))?,
        sent_bytes: opt_u64(v, "sent_bytes")?,
        sent_secs: opt_num(v, "sent_s")?,
        recv_bytes: opt_u64(v, "received_bytes")?,
        recv_secs: opt_num(v, "received_s")?,
        retrans_bytes: opt_u64(v, "retransmitted_bytes")?,
        peer_retrans: opt(v, "peer_retransmits", |x| x.as_i64().filter(|n| *n >= 0))?,
        udp_lost,
        udp_total,
        udp_ooo,
        jitter_ms,
    })
}

fn latency_of(v: &V) -> Option<Summary> {
    let address = text_of(v, "address", 64)?;
    if !address.is_empty() && address.parse::<IpAddr>().is_err() && !masked_ok(&address) {
        return None;
    }
    let target = match opt_word(v, "target", TARGET_VALUES)? {
        Some("peer") if !address.is_empty() => Some(latency::Target::Peer(address)),
        Some("gateway") => Some(latency::Target::Gateway(address)),
        None if address.is_empty() => None,
        _ => return None,
    };
    let count = |k: &str| u(v, k).and_then(|n| usize::try_from(n).ok());
    Some(Summary { target, idle_ms: opt_num(v, "idle_ms")?, loaded_ms: opt_num(v, "loaded_ms")?, loaded_p95_ms: opt_num(v, "loaded_p95_ms")?, idle_sent: count("idle_sent")?, idle_lost: count("idle_lost")?, loaded_sent: count("loaded_sent")?, loaded_lost: count("loaded_lost")? })
}

fn stream_of(v: &V, udp: bool) -> Option<StreamRow> {
    let rtt = opt_num(v, "rtt_ms")?;
    let packets = opt_u64(v, "packets")?;
    if !udp && packets.is_some() {
        return None;
    }
    Some(StreamRow {
        id: v.get("id")?.as_i64()?,
        up: word_of(v, "way", WAY_VALUES)? == "up",
        bytes: u(v, "bytes")?,
        mbps: num_ok(v.get("mbps")?)?,
        retrans_bytes: opt_u64(v, "retransmitted_bytes")?,
        rtt_us: match rtt {
            None => None,
            Some(ms) => Some(u32::try_from((ms * 1000.0).round() as u64).ok()?),
        },
        cwnd: opt_u32(v, "cwnd_bytes")?,
        jitter_ms: opt_num(v, "jitter_ms")?,
        lost: opt_u64(v, "lost")?,
        total: packets,
    })
}

impl Report {
    /// A run file's result, rebuilt from its typed fields (every one checked); None when it is not
    /// a VibePerf run's document.
    fn from_value(doc: &V, cfg: &cli_runs::Config) -> Option<Report> {
        if doc.get("app")?.as_str()? != "vibeperf" || doc.get("command")?.as_str()? != "run" {
            return None;
        }
        let r = doc.get("result")?;
        let state = cfg.state(r.get("state")?.as_str()?)?;
        let m = r.get("run")?;
        let run = RunMeta {
            id: m.get("id")?.as_str().filter(|s| cli_runs::is_id(s))?.to_string(),
            file: PathBuf::from(m.get("file")?.as_str()?),
            pid: opt_u32(m, "pid")?,
            pid_started: opt(m, "pid_started", V::as_i64)?,
            from: time_of(m.get("from")?)?,
            to: time_of(m.get("to")?)?,
        };
        let w = r.get("window")?;
        let t = r.get("target")?;
        let network = word_of(t, "network", NETWORK_VALUES)?;
        let outside_why = opt_word(t, "outside_why", OUTSIDE_VALUES)?;
        if (network == "outside") != outside_why.is_some() {
            return None;
        }
        let (settings, latency_asked) = settings_of(r.get("settings")?)?;
        let udp = settings.is_udp();
        let port = u16::try_from(u(t, "port")?).ok().filter(|p| *p > 0)?;
        let address = opt(t, "address", |x| x.as_str()?.parse::<IpAddr>().ok().filter(|a| special(*a).is_none()))?;
        let zone = opt_u32(t, "zone")?;
        if zone.is_some() && !address.is_some_and(|a| a.is_ipv6()) {
            return None;
        }
        // A zone in the host is the address's own index.
        let host = t.get("host")?.as_str().filter(|h| host_ok(h))?.to_string();
        if let Some((_, z)) = host.split_once('%')
            && z.parse::<u32>().ok() != Some(zone.unwrap_or(0))
        {
            return None;
        }
        let outcome = opt(r, "outcome", outcome_of)?;
        let (dirs, rejected): (Vec<DirResult>, Vec<Vec<&'static str>>) = arr(r, "directions", 2)?.iter().map(|d| dir_of(d, udp)).collect::<Option<Vec<_>>>()?.into_iter().unzip();
        if dirs.len() == 2 && dirs[0].up == dirs[1].up {
            return None;
        }
        let withheld = arr(r, "withheld", 2)?;
        let private = match withheld {
            [] => true,
            [x, y] if x.as_str() == Some(WITHHELD_V6[0]) && y.as_str() == Some(WITHHELD_V6[1]) => false,
            _ => return None,
        };
        let latency = opt(r, "latency", latency_of)?;
        // A gateway's private IPv6 address is in a file whole only with --private, masked
        // otherwise; a masked one only without.
        let gateway = latency.as_ref().and_then(|l| if let Some(latency::Target::Gateway(g)) = &l.target { Some(g.as_str()) } else { None });
        if gateway.is_some_and(|g| if private { masked_ok(g) } else { g.parse::<IpAddr>().is_ok_and(|ip| matches!(canonical(ip), IpAddr::V6(a) if private6(&a))) }) {
            return None;
        }
        let series = arr(r, "series", SERIES_MAX)?
            .iter()
            .map(|p| Some(Point { t: num_ok(p.get("t")?)?, send: opt_num(p, "up_mbps")?, recv: opt_num(p, "down_mbps")? }))
            .collect::<Option<Vec<_>>>()?;
        // Every stream within what `checked_stream` lets through (lost, jitter), as written.
        let streams = arr(r, "streams", STREAMS_MAX)?.iter().map(|s| stream_of(s, udp)).collect::<Option<Vec<_>>>()?;
        if streams.iter().any(|s| {
            let mut c = s.clone();
            checked_stream(&mut c);
            c != *s
        }) {
            return None;
        }
        let hints = arr(r, "hints", HINTS_MAX)?.iter().map(|h| h.as_str().filter(|s| !s.is_empty() && cut_ok(s, HINT_CAP)).map(str::to_string)).collect::<Option<Vec<_>>>()?;
        let elapsed = num_ok(r.get("elapsed_s")?).filter(|e| *e <= f64::from(crate::MAX_SECONDS) + 60.0)?;
        Some(Report {
            state: Some(state),
            run: Some(run),
            from: time_of(w.get("from")?)?,
            to: time_of(w.get("to")?)?,
            planned_to: time_of(w.get("planned_to")?)?,
            host,
            address,
            zone,
            port,
            network,
            outside_why,
            settings: Settings { port, ..settings },
            latency_asked,
            metered: opt(r, "metered", V::as_bool)?,
            phase: word_of(r, "phase", PHASE_VALUES)?,
            elapsed,
            outcome,
            dirs,
            rejected,
            latency,
            link: text_of(r, "link", LINK_CAP)?,
            streams,
            series,
            hints,
            private,
            host_in_summary: true,
            kept: match r.get("kept") {
                None | Some(V::Null) => None,
                Some(k) => Some(k.get("id")?.as_str().filter(|s| id_ok(s))?.to_string()),
            },
            latency_raw: Raw(None),
        })
    }
}

/// A run file's own error, rebuilt: its code one of the contract's, its message replaced by ours,
/// its state a word VibePerf declares; None (outer) when it has one that is not.
fn rebuilt_error(doc: &V) -> Option<Option<J>> {
    let Some(e) = doc.get("error") else { return Some(None) };
    let code = ["partial", "io", "internal", "refused", "busy", "not_found"].into_iter().find(|c| e.get("code").and_then(V::as_str) == Some(*c))?;
    let state = match e.get("state") {
        None => None,
        Some(s) => Some(word(s.as_str()?)?),
    };
    let message = match code {
        "internal" => "The test failed.",
        _ => "The test did not finish as asked.",
    };
    let mut j = obj! { "code" => code, "message" => message };
    if let Some(s) = state {
        j.set("state", s);
    }
    Some(Some(j))
}

fn not_run_file(p: &Path) -> Failure {
    Failure::refused("That is not a VibePerf run file.", "not_run_file").with_path(p)
}

/// A run whose copy is gone (killed, or ended by a crash the panic hook could not mark), settled
/// (`cli_runs::settle`: only once no copy holds the run's lock): its file rewritten from its
/// own typed fields with state failed and error io `ended_unfinished`. None when it could not be.
fn settle_dead(cfg: &cli_runs::Config, host: &RunHost, id: &str) -> Option<cli_runs::Settle> {
    let rewrite = |rf: &cli_runs::RunFile| -> cli_runs::Settled {
        let mut r = AnyReport::from_value(&rf.doc, cfg).filter(|r| r.id() == Some(id))?;
        r.set_state(RunState::Failed);
        let f = Failure::new("io", "The run's process ended before it finished.").with_state("ended_unfinished");
        Some((RunState::Failed, document_of(r.command(), &r.json(), Some(&f)).into_bytes()))
    };
    cli_runs::settle(cfg, host, id, &rewrite).ok()
}

fn status(arg: &OsStr, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let host = RunHost { svc };
    let mut st = cli_runs::status(&cfg, &host, arg)?;
    // A going run whose copy is gone, by its id: settled first (failed), and said so.
    let mut settled = false;
    if st.stale()
        && st.run.pid.is_some()
        && let cli_runs::Source::Id(id) = &st.source
        && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)))
    {
        settled = true;
        st = cli_runs::status(&cfg, &host, arg)?;
    }
    let file = if st.source == cli_runs::Source::File { st.file.clone() } else { shown_place(&st.file, svc) };
    let mut report = AnyReport::from_value(&st.run.doc, &cfg).ok_or_else(|| not_run_file(&file))?;
    if let Some(m) = report.run_mut() {
        m.file = file.clone();
    }
    // A file named by its path, or one outside the runs folder (start --out), is anyone's to write:
    // its host is not quoted in the summary (the address is).
    if let AnyReport::Run(r) = &mut report {
        r.host_in_summary = st.source != cli_runs::Source::File && guard::inside_by_text(&file, &[svc.runs()]);
    }
    let error = rebuilt_error(&st.run.doc).ok_or_else(|| not_run_file(&file))?;
    let mut result = report.json();
    // Ended, but its last save did not land: the machinery reads it as ended in the state its
    // final record names, and the summary says where the numbers come from.
    if st.run.ended.is_some() {
        let said = result.get("summary").and_then(J::as_str).unwrap_or_default().to_string();
        result.set("summary", last_save_lost(&said));
    }
    if let Some(e) = error {
        result.set("error", e);
    }
    if st.stale() {
        result.set("stale", true);
    }
    if st.run.going {
        result.set("quiet_ms", st.run.quiet_ms());
    }
    if st.source == cli_runs::Source::File {
        result.set("source", "file");
    }
    if settled {
        result.set("settled", true);
    }
    Ok(result)
}

fn stop(id: &str, svc: &Services) -> Outcome<J> {
    let (cfg, host) = (svc.runs_config(), RunHost { svc });
    match cli_runs::stop(&cfg, &host, id) {
        // Its copy is gone without finishing: settled (failed), and that is the state it ended in.
        Err(f) if f.state == Some("gone") => match settle_dead(&cfg, &host, id) {
            Some(cli_runs::Settle::Rewritten(s) | cli_runs::Settle::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word())), ("settled", J::from(true))])),
            _ => Outcome::fail(f),
        },
        Err(f) => Outcome::fail(f),
        Ok(cli_runs::Asked::Answer(state)) => {
            let state = svc.runs_config().state(&state).map(RunState::word);
            Outcome::ok(J::result(stop_said(state), vec![("id", J::from(id)), ("state", J::from(state))]))
        }
        Ok(cli_runs::Asked::Ended(s)) => Outcome::ok(J::result(stop_said(Some(s.word())), vec![("id", J::from(id)), ("state", J::from(s.word()))])),
        Ok(cli_runs::Asked::NoAnswer { state, quiet_ms }) => Outcome {
            result: Some(J::result("The run was asked to stop and has not finished yet.", vec![("id", J::from(id)), ("state", J::from(state.map(RunState::word))), ("quiet_ms", J::from(quiet_ms))])),
            error: Some(Failure::new("busy", "The run was asked to stop and has not finished within 10 seconds.").with_state("not_finished")),
        },
    }
}

/// A run's summary when its last save did not land (`cli_runs::RunFile::ended`): what it says,
/// then where its numbers come from.
fn last_save_lost(summary: &str) -> String {
    format!("{summary} Its last save did not land, so the numbers are from the save before it.")
}

/// `stop`'s summary: the state the run ended in, in words.
fn stop_said(state: Option<&str>) -> String {
    match state {
        Some(w) => format!("The run has ended: {w}."),
        None => "The run has ended.".to_string(),
    }
}

/// The runs, newest first. A runs folder refused (a link at it or at the data folder, a share, ...)
/// is that refusal, never "no runs"; one that is simply not there is no runs.
fn runs(limit: usize, svc: &Services) -> Result<J, Failure> {
    let cfg = svc.runs_config();
    let mut going = 0;
    let host = RunHost { svc };
    let listing = cli_runs::list_checked(&cfg, &host, limit, |id, file, run, held| {
        // A going run whose copy is gone is settled as it is listed (`settle_dead`: failed).
        let rewritten = run.stale(held) && run.pid.is_some() && matches!(settle_dead(&cfg, &host, id), Some(cli_runs::Settle::Rewritten(_)));
        let run = if rewritten { cli_runs::read_run(&cfg, &host, file).ok()? } else { run };
        let stale = run.stale(cli_runs::held(&cfg, id));
        let r = AnyReport::from_value(&run.doc, &cfg).filter(|r| r.id() == Some(id))?;
        going += usize::from(run.going && !stale);
        let shown = shown_place(file, svc);
        // Ended, but its last save did not land: the summary says where the numbers come from.
        let said = |s: String| if run.ended.is_some() { last_save_lost(&s) } else { s };
        Some(match r {
            AnyReport::Run(mut r) => {
                r.host_in_summary = guard::inside_by_text(&shown, &[svc.runs()]);
                let summary = said(r.summary());
                obj! { "id" => id, "file" => core::lossy_os(shown.as_os_str()).0, "command" => "run", "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "host" => r.host.as_str(), "address" => r.address.map(|a| a.to_string()), "summary" => summary }
            }
            AnyReport::Serve(r) => {
                obj! { "id" => id, "file" => core::lossy_os(shown.as_os_str()).0, "command" => "serve", "state" => r.state.map(RunState::word), "stale" => stale, "from" => r.from.as_str(), "to" => r.to.as_str(), "host" => J::Null, "address" => J::Null, "summary" => said(r.summary()) }
            }
        })
    })?;
    Ok(runs_result(listing, going))
}

/// `runs`' result from the listing. A listing that was `cut` (the runs folder held more entries
/// than one listing reads) saw only some of the runs: its total is at least that many, and the
/// runs it did not read may be newer, so the summary claims neither "no runs" nor "the newest".
fn runs_result(listing: cli_runs::Listing<J>, going: usize) -> J {
    let skipped = match listing.skipped {
        0 => String::new(),
        1 => ", 1 file skipped (not a VibePerf run file)".to_string(),
        k => format!(", {k} files skipped (not VibePerf run files)"),
    };
    // Files skipped are no runs: counted on their own.
    let total = listing.total.saturating_sub(listing.skipped);
    let s = if total == 1 { "" } else { "s" };
    let summary = match (total, listing.rows.len(), listing.skipped, listing.cut) {
        (0, _, 0, false) => "There are no runs.".to_string(),
        (0, _, 0, true) => "The runs folder holds more entries than one listing reads, and none of those read is a run.".to_string(),
        (_, 0, _, _) => format!("No runs listed{skipped}."),
        (t, n, _, false) => format!("{t} run{s}; the newest {n} listed, {going} of them going on{skipped}."),
        (t, n, _, true) => format!("At least {t} run{s}; the runs folder holds more entries than one listing reads, so the {n} listed may not be the newest, {going} of them going on{skipped}."),
    };
    J::result(summary, vec![("runs", J::Arr(listing.rows)), ("runs_total", J::from(total)), ("cut", J::from(listing.cut)), ("more", J::from(listing.more)), ("skipped", J::from(listing.skipped))])
}

// ---------- info ----------

/// `info`: this computer's adapters that are up, which of their subnets count as its own network,
/// their links, the window's Reach me at, and the machine-wide connection cost. Windows' own
/// tables; nothing is sent.
fn info(private: bool, svc: &Services) -> Result<J, Failure> {
    let adapters = (svc.adapters)().map_err(|e| Failure::new("io", "Windows did not list the network adapters.").with_detail(e))?;
    let metered = metered_of((svc.cost)(None));
    // A subnet is a network, no host's address: a global prefix (it names this network) only with
    // --private; addresses (gateways, Reach me at) masked without it (`shown_ip`).
    let prefix_shown = |ip: IpAddr| private || !matches!(canonical(ip), IpAddr::V6(a) if private6(&a));
    let mut own_networks: Vec<String> = Vec::new();
    let mut rows = Vec::new();
    for a in adapters.iter().filter(|a| a.up && a.kind != AdapterKind::Loopback) {
        let not_own = a.not_own();
        let subnets: Vec<String> = a.addrs.iter().filter(|x| !x.temporary && outside_range(canonical(x.ip)) != Some("link_local") && prefix_shown(x.ip) && ((x.ip.is_ipv4() && (1..32).contains(&x.prefix)) || (x.ip.is_ipv6() && (1..128).contains(&x.prefix)))).map(|x| subnet_text(x.ip, x.prefix)).fold(Vec::new(), |mut v, s| {
            if !v.contains(&s) {
                v.push(s);
            }
            v
        });
        if not_own.is_none() {
            own_networks.extend(subnets.iter().filter(|s| !own_networks.contains(s)).cloned().collect::<Vec<_>>());
        }
        let gateways: Vec<J> = a.gateways.iter().map(|g| J::from(shown_ip(*g, private))).collect();
        rows.push(obj! {
            "name" => cut(&a.name, NAME_CAP),
            "description" => cut(&a.description, NAME_CAP),
            "kind" => a.kind.word(),
            "virtual" => !a.hardware,
            "own" => not_own.is_none(),
            "not_own_why" => not_own,
            "link" => a.link_text(),
            "tx_bps" => (a.tx_bps != u64::MAX).then_some(a.tx_bps),
            "rx_bps" => (a.rx_bps != u64::MAX).then_some(a.rx_bps),
            "subnets" => J::Arr(subnets.iter().map(|s| J::from(s.as_str())).collect()),
            "gateways" => J::Arr(gateways),
        });
    }
    let locals = (svc.locals)().unwrap_or_default();
    let reach: Vec<J> = locals.iter().map(|l| obj! { "address" => shown_ip(l.ip, private), "adapter" => cut(&l.adapter, NAME_CAP), "family" => if l.ip.is_ipv6() { "6" } else { "4" } }).collect();
    let networks = match own_networks.len() {
        0 => "no network of its own (run needs --outside for every host but this computer)".to_string(),
        1 => format!("1 network of its own ({})", own_networks[0]),
        n => format!("{n} networks of its own ({})", own_networks.join(", ")),
    };
    let cost = match metered {
        Some(true) => "the connection is metered",
        Some(false) => "the connection is not metered",
        None => "Windows could not say whether the connection is metered",
    };
    let summary = format!("{} adapter{} up, {networks}; {cost}.", rows.len(), if rows.len() == 1 { "" } else { "s" });
    Ok(J::result(
        summary,
        vec![
            ("metered", J::from(metered)),
            ("adapters", J::Arr(rows)),
            ("own_networks", J::Arr(own_networks.into_iter().map(J::from).collect())),
            ("reach_me_at", J::Arr(reach)),
            ("withheld", core::withheld(private, WITHHELD_V6)),
        ],
    ))
}

// ---------- history ----------

/// The window's history (`local_data\history.json`), read-only and capped: the file through the
/// path rule and the guard's capped reader, parsed here (the window's store is never used: it
/// keeps a garbled file aside and writes), each entry on its own (one that does not read as a test
/// is `usable: false`), every text cleaned and cut as a run's, labels and global IPv6 gateways
/// withheld without --private.
fn history(p: &core::Parsed, svc: &Services) -> Result<J, Failure> {
    let private = p.flag("--private");
    let filter = match p.str("--host").map_err(Failure::from)? {
        Some(h) if h.chars().count() > FILTER_CAP || h.chars().any(netinfo::invisible) => return Err(late_usage("history", "--host takes at most 253 characters, none of them invisible.")),
        Some(h) => Some(h.to_lowercase()),
        None => None,
    };
    let path = svc.paths.local_data.join("history.json");
    let c = check(path.as_os_str(), "history file", svc)?;
    let shown = c.shown();
    let bytes = match read_as(&c, HISTORY_CAP, true) {
        Ok(b) => Some(b),
        Err(f) if f.code == "not_found" => None,
        Err(f) => return Err(f),
    };
    let mut entries: Vec<V> = Vec::new();
    if let Some(b) = bytes {
        let doc: V = serde_json::from_slice(&b).map_err(|_| Failure::refused("The window's history file does not read as VibePerf's history.", "bad_history").with_path(&shown))?;
        entries = match doc.get("runs") {
            Some(V::Array(a)) => a.clone(),
            None if doc.is_object() => Vec::new(),
            _ => return Err(Failure::refused("The window's history file does not read as VibePerf's history.", "bad_history").with_path(&shown)),
        };
    }
    let total_entries = entries.len();
    let rows: Vec<J> = entries
        .into_iter()
        .enumerate()
        .filter_map(|(i, e)| {
            // An entry is a test only with a host or an address and an outcome the window writes
            // (serde's defaults make `{}` read as an empty one).
            let rec = serde_json::from_value::<RunRecord>(e).ok().filter(|r| !r.served && r.settings.streams >= 1 && (!cut(&r.host, FILTER_CAP).is_empty() || !cut(&r.addr, 80).is_empty()) && KIND_VALUES.contains(&r.outcome.kind.as_str()));
            let Some(rec) = rec else {
                return filter.is_none().then(|| obj! { "usable" => false, "index" => i });
            };
            let host = cut(&rec.host, FILTER_CAP);
            let addr = cut(&rec.addr, 80);
            if let Some(f) = &filter
                && !host.to_lowercase().contains(f.as_str())
                && !addr.to_lowercase().contains(f.as_str())
            {
                return None;
            }
            Some(history_row(i, &rec, host, addr, private, svc))
        })
        .collect();
    let mut result = J::result(String::new(), vec![("file", J::from(core::lossy_os(shown.as_os_str()).0))]);
    core::put_list(&mut result, p, "tests", rows);
    let (listed, matching) = (match result.get("tests") { Some(J::Arr(v)) => v.len(), _ => 0 }, match result.get("tests_total") { Some(J::Uint(n)) => *n as usize, _ => 0 });
    let summary = match (total_entries, filter.is_some(), matching) {
        (0, _, _) => "The window's history is empty.".to_string(),
        (t, false, _) => format!("The window's history holds {t} test{}; the newest {listed} listed.", if t == 1 { "" } else { "s" }),
        (t, true, 0) => format!("None of the window's {t} test{} matches --host.", if t == 1 { "" } else { "s" }),
        (t, true, m) => format!("{m} of the window's {t} test{} match --host; the newest {listed} listed.", if t == 1 { "" } else { "s" }),
    };
    result.set("summary", summary);
    result.set("entries", total_entries);
    result.set("withheld", core::withheld(private, &["labels", WITHHELD_V6[0], WITHHELD_V6[1]]));
    Ok(result)
}

/// One saved test, as `history` lists it: its numbers as run gives them, its texts cleaned and cut.
fn history_row(i: usize, rec: &RunRecord, host: String, addr: String, private: bool, svc: &Services) -> J {
    let mut r = rec.clone();
    r.host = host;
    r.addr = addr;
    r.label = if private { cut(&history_label(&rec.label), crate::history::MAX_LABEL) } else { String::new() };
    r.link = cut(&rec.link, LINK_CAP);
    r.outcome.reason = cut(&rec.outcome.reason, REASON_CAP);
    r.hints = rec.hints.iter().map(|h| cut(h, HINT_CAP)).filter(|h| !h.is_empty()).take(HINTS_MAX).collect();
    r.latency = rec.latency.clone().map(|s| masked(s, private));
    r.peer_version = String::new();
    r.dirs.truncate(2);
    let (dirs, rejected): (Vec<DirResult>, Vec<Vec<&'static str>>) = r.dirs.iter().map(checked_dir).unzip();
    r.dirs = dirs;
    let udp = r.settings.is_udp();
    let settings = Settings { proto: if udp { "UDP" } else { "TCP" }.into(), direction: if DIRECTION_VALUES.contains(&r.settings.direction.as_str()) { r.settings.direction.clone() } else { "normal".into() }, ..r.settings.clone() };
    r.settings = settings;
    obj! {
        "usable" => true,
        "index" => i,
        "id" => cut(&rec.id, 32),
        "time" => svc.iso(i64::try_from(rec.time).unwrap_or(0).saturating_mul(1000)),
        "label" => private.then(|| r.label.clone()),
        "host" => r.host.as_str(),
        "address" => r.addr.as_str(),
        "settings" => settings_json(&r.settings, r.latency.is_some()),
        "outcome" => outcome_json(&r.outcome),
        "directions" => J::Arr(r.dirs.iter().zip(&rejected).map(|(d, x)| dir_json(d, udp, x)).collect()),
        "latency" => r.latency.as_ref().map(latency_json),
        "link" => Some(r.link.as_str()).filter(|l| !l.is_empty()),
        "hints" => J::Arr(r.hints.iter().map(|h| J::from(h.as_str())).collect()),
        "one_line" => run::one_line(&r),
    }
}

/// A label as the window keeps it (`history::clean_label`).
fn history_label(s: &str) -> String {
    crate::history::clean_label(s)
}
