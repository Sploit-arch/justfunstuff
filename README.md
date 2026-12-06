# Glycerins host

**14.04 only.** Not 14.00, not 14.02, not 13.xx. Every page reads the firmware
out of the user agent and refuses to do anything if it is not 14.04 — a stage
written for one kernel build is not valid on another.

Live: https://glycerinsjb.pages.dev

## pages

| path | what it does |
| --- | --- |
| `/` | installer. reads the user agent, refuses anything but 14.04, one `location.replace` into the AIO lane. no countdown, no upload. |
| `/chain/1404/aio/` | full 14.04 AIO. auto-runs `afterglow=run&log=1` in a plain terminal. `afterglow-g.js`, 14.04 offsets, `patchset.bin`; `hen1404.bin` is the local native 14.04 build, no 14.02 fallback. |
| `/chain/1404/aio/jb.html?afterglow=run&log=1...` | the running page. |
| `/chain/1404/glycerin/` | Glycerin 14.04 userland lane. auto-runs the AIO (`afterglow=glycerin&log=1`) in the same plain terminal. the AIO landing pad is closed; `aio14`, `kprobe` and `kfind` remain reachable by query. |
| `/chain/1404/glycerin/jb.html?afterglow=aio14&log=1` | AIO14 read-only probe. |
| `/chain/1404/glycerin/kld.html` | KLD14 read-only linker probe. auto-runs `afterglow=kldprobe&log=1`; logs the raw donor pre-call, per-subsystem `DIAG` OK/FAIL, and has `save log` plus `clear guard`. |
| `/chain/1404/?v=b10` | legacy b10 dce stage. kept at the old path, not the installer target. |
| `/chain/1404/?stop=payload` | legacy b10 payload check. |
| `/chain/1404/lapse/` | LAPSE host page, Glycerin-branded. the AIO lane is dead on 14.04; the page is kept for the record. |
| `/dump` | inventory. percentage counter, then one `.txt` of everything the browser admits to. |
| `/status` | this console, the firmware matrix, the build. |
| `/t` | bare probe: no css, no external script, plain XHR. if `/` fails on a console, this tells you whether the console can reach the host at all. |

## what leaves the browser

The active chain keeps its entire run in the terminal. When a host provides
`/api/seed` or `ag_log`, the early marks are posted there synchronously so a
dead renderer still leaves the last step; on the static site those endpoints
404 and the terminal keeps the run. `DIAG` and `KLD14` marks are posted too,
and the AIO / Glycerin / KLD14 pages have a `save log` button that dumps the
same terminal text to a `.txt`. `clear guard` (`fresh=1`) drops the
`ps4.kprobe.run` sessionStorage key and the `kprobe` cookie so a restored tab
does not hit the reload guard. The legacy b10 page still ships one `.txt` per
console.

## support files

| file | used by |
| --- | --- |
| `chains.json` | the installer's handoff. source of truth for `host/server.py` too. |
| `site.json` | `status` — build number, chain entry, payload sha. |
| `chain/1404/aio/afterglow-g.js` | the 14.04 kernel stage. afterglow — well0nez; 14.04 port — iDntUseModz / PhantomHEN; AGPL-3.0-or-later. |
| `chain/1404/aio/patchset.bin` | the 14.04 patch blob used by the AIO chain. |
| `chain/1404/aio/hen1404.bin` | SploitHEN 14.04 payload (542,528 B), ps4-hen installer built from `ps4-hen-main/build-win.sh`; starts `E9`. |
| `chain/1404/aio/hen1404.json` | build manifest: firmware, source hashes, image hash. |
| `chain/1404/aio/probe.bin` | 24-byte raw E9 probe used by `payload=probe`; no syscalls, no HEN. |
| `chain/1404/aio/probe.json` | probe manifest: size, sha256, result magic. |
| `chain/1404/aio/hen1402_184.bin` | 14.02 payload (764,096 B), only used for an actual 14.02 user agent. |
| `chain/1404/glycerin/goldhen.bin` | Glycerin lane payload. `glycerin.bin` is the 641 B AIO landing pad. |
| `payload.json` / `payload.bin` | legacy b10 payload metadata and container. |
| `firmware.json` | per-firmware webkit addresses and kernel table availability. |

## state of 14.04

The installer enters the full AIO at `/chain/1404/aio/`. That is the
14.04-testing afterglow-g chain: 14.04 kernel offsets, the patchset, and the
`hen` payload slot. The reference reports WebKit UAF PASS, kernel read PASS and
patch preflight 15/15, with the dipsw spray still in progress. The page logs the
run; it does not claim a jailbreak. `hen1404.bin` is now a SploitHEN build —
ps4-hen 2.2.0 installer, `f40135…`, 542,528 B, starts `E9`. The 14.04 preflight
requires that exact size and refuses the run if the file is missing or different.
The previous GoldHEN image (`0aaccf…`, 293,532 B) is kept at `backup/hen1404.goldhen.bin`. There is no 14.02 fallback on 14.04; `hen1402_184.bin` is
only selected for an actual 14.02 user agent.

The AIO lane emits `DIAG` lines for userland R/W, kernel base, syscall stubs,
dipsw, HEN payload, kernel patch and HEN thread. The AIO page has `save log`;
use it if the renderer dies before the terminal can be read.

The AIO page has a `probe` link, and
`jb.html?afterglow=run&log=1&payload=probe` skips the HEN preflight and loads
`probe.bin` through the same raw-payload path after the kernel stage. The
24-byte probe is raw E9, not ELF; the loader only starts raw E9 blobs. It writes
`0x50534234` at `[arg]` and `0x600D` at `[arg+4]`, then returns without a
syscall. `DIAG PROBE: PASS` means the WebKit mapping and pthread entry actually
executed; no HEN is loaded in that run.

The `/dev/dipsw` preflight reports `multi-open=4/4`, but the shooter prefers
`pipe()` 42, falls back to `pipe2()` 542, and only then to one `/dev/dipsw` fd.
It duplicates the read end for the watched/doomed guards and logs the exact
error from each fallback. A single dipsw open cannot hit the three-open APM
limit; `seed`/`spare` are 45/8 dup fds. The current AIO failure is the base leak
(`[1] leak: queue=null sprays=0`), not the hen payload.

The `/chain/1404/glycerin/` lane is the 14.04 userland lane: proven WebKit R/W
(`mem.js` read/write1/2/4/8), 15/15 gadgets, an AIO landing pad and the AIO14
probe. The AIO landing is still closed on 14.04 — `afterglow=glycerin` opens
`/dev/dce`, races 24 close/delete/spray rounds and logs every attempt. The
landing pad can panic; the AIO14 probe (`afterglow=aio14`) is read-only.

`/chain/1404/glycerin/kld.html` runs the KLD14 read-only linker probe
(`afterglow=kldprobe`). The default `safe` path now actually uses the RWX synth
stub (`48 c7 c0 <nr>; 49 89 ca; 0f 05; c3`) for kldnext 307 / kldstat 308 /
kldsym 337, after proving getpid 20 through the same stub. The old build called
`mprotect(m.lo, m.hi, 0x1000, 7)` instead of `mprotect(m, 0x1000, 7)` and then
never invoked the synth on `raw=0`; both are fixed in build 21. `raw` (`raw=1`)
uses the old donor tail for comparison. `save log` dumps the terminal, `clear
guard` resets a restored tab.

The b10 dce stage remains at `/chain/1404/` as legacy. It opened `/dev/dce`,
`kqueue()` and swept filter ids `-47..-11`; it stopped at `FILTERS-LIVE` or a
clean failure and never patched the kernel. The installer no longer points at
it.

## credits

- afterglow — well0nez
- kernel offset research — yxbxO
- 14.04 port / PhantomHEN — iDntUseModz
- Glycerin host — Aoid

afterglow is AGPL-3.0-or-later.

## building

```
python tools/build_pages.py     # inlines theme + shim into every page under web/
```

Idempotent, and it walks every `.html` including the chain stages, so a new page
cannot ship unbuilt by being added in a directory nobody listed.

## deploying

Static host, no build step, no functions. Cloudflare Pages: repo
`glycerintuff/Glycerinsjb`, branch `main`, framework preset None, build command
empty, output directory `/`.
