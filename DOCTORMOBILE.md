# Mirage — Doctor Mobile's DPI-evasion core (fork of byedpi)

This is **Doctor Mobile's owned fork** of [hufrea/byedpi](https://github.com/hufrea/byedpi)
(MIT). byedpi is a local SOCKS proxy that defeats SNI-based DPI censorship in
**userspace, with no root**, by desynchronising the DPI from the real server
(split / disorder / fake-packet + TTL / TLS-record fragmentation). We ship it as
one of the app's anti-censorship engines (`libbyedpi.so`), and build it
ourselves for every platform so we can inject the same core anywhere: the
Android app, a Windows/desktop edition, and OpenWRT routers.

## Why we forked it
We own our whole stack (sing-box, mihomo, mdns, Xray, V2bX, panel). This is the
DPI-evasion piece — owned, built by our CI, reproducible.

## Measured winning preset for Iran (2026-08-05, real Irancell, rooted device)
On residential Irancell, **plain TLS-record fragmentation alone is NOT enough**
(the DPI reassembles / is stricter than datacenter paths). The combination that
loaded real Instagram + YouTube (http 200) end-to-end, past DNS-poisoning +
SNI-DPI + blocked DoH, was:

```
--fake 1+s --ttl 6 --tlsrec 1+s
```

Also strong: `--oob 1+s --disorder 1+s`, and byedpi's native **auto** mode
(`-A torst,ssl_err ...`) which detects a reset and rotates desync params,
caching the working one per destination IP — a self-tuning default.

### The preset in use: `--dm` (2026-09-25)

The apps run a chain measured from inside Iran on 2026-09-25, in front of 17 of
our own nodes, two passes: 17 and 17 reached, median 0.28 s. The first `--dm`
chain (fake, oob, tlsrec, split, with no plain start and `-u` only on the last
group) reached 16 and 15, median 11.5 to 12 s. `--dm` now stands for the chain
of the apps:

```
-A torst,ssl_err -K t --split 1+s --disorder 3+s -u 3600
-A torst,ssl_err -K t --tlsrec 1+s -u 3600
-A torst,ssl_err -K t --oob 1+s --disorder 1+s -u 3600
-A torst,ssl_err -K t --fake 1+s --ttl 6 --tlsrec 1+s -u 3600
-T 3:0:0:1
```

The apps pass it in full (`ByeDpiArguments.kt`, `byedpi_arguments.dart`), so
they work with any build. Change all three together.

## Unreleased: fixes on top of 17.3-dm4 (2026-12-22)

Each was reproduced on a loopback with the 17.3-dm4 source first, and has a
test in `tests/test_dm.py`. None of this has been on a phone, a Windows
machine or a carrier in Iran yet.

**Stops and stalls**
- The program ended (`assert` in `mod_etype`) when the server reset a
  connection while the client was still sending its first request.
- One failed `accept()` other than "too many files" ended the program, and all
  connections with it.
- A client that paused its download, whose server then reset the connection,
  kept a CPU core at 100% until it read on.
- On Windows the clock was one constant, so no timer fired while any other
  connection had traffic: the `fake` group hung during a download. On 32-bit
  phones and routers the clock broke after 24 days of uptime.
- The listen queue held 10 connections. The rest of a burst waited a second.

**Data**
- An upload longer than the send buffer, before the server's first answer,
  lost what did not fit (upstream has this too).

**Learning** - the cache is per address and port, for an hour
- A reset at the end of a connection that had worked moved the address one
  group further. Six such connections went through groups 0 1 2 3 4 0. Now only
  the rounds a group touches can count against it.
- The `-K t` groups took over for nodes that are not TLS (Shadowsocks,
  WebSocket on port 80). They had no group left then, and every connection was
  dropped until the entry expired.
- A refused connect erased what was learned for the address.
- A server that closes without any answer to a ClientHello counts for `ssl_err`
  again. Upstream f97c6a4 dropped that; the client closing first, the case it
  was about, still does not count.

**Mirage**
- Shapes with 1 or 2 bytes in the first record, both used by the adaptive
  mode, passed every group unchanged.
- 7 to 9 of 100 hellos were read before their last record was there, and the
  group did nothing for them. The records are now kept until the hello is
  complete, for 100 ms at most. A cut inside a record is still passed on at
  once.
- The session id check of `ssl_err` read the wrong bytes of a cut hello: about
  one good answer in 64 was called bad.

**Apps**
- `BYEDPI_PROTECT_PATH`, which the Android app sets, is read now: every
  connection to a server is offered to the app's socket (`@name` is an abstract
  one). If the app does not answer, the connection is made all the same.
- On Windows `TCP_MAXRT` goes back to the value the system had, not to 0.

Run the tests with `make && python3 tests/test_dm.py` (Linux, Python 3.9+, no
packages, 8 s). `CIADPI=<path>` tests another build.

## Mirage-shaped ClientHellos (17.3-dm3)
Our sing-box and mihomo can cut the ClientHello into TLS records themselves
("Mirage": a 10-byte first record ending before the SNI, then the rest, each in
its own write - measured to pass Hamrah-e Aval, which drops the single-write
form). byedpi sits after them when both are on, and it used to break that:

- `parse_tls` only finds the SNI inside one record, so on a split hello every
  `+s` position resolved to nothing and the desync groups sent the records
  unchanged, **in one write** - no desync, and the shape MCI drops.
- A plain group forwarded whatever one read returned, so both records left in
  one write whenever they were read together (timing-dependent).

Now (desync.c `chello_records` / `merge_chello`): a group that changes the
hello merges the records back into one first, so its SNI positions and
`--tlsrec` work; a plain group forwards the records one write each. Captured on
loopback with the real mihomo core and this build: first try `10 + 1516`
(Mirage kept), retry `118 + 2 + 1401` (merged, split at the SNI); before, both
were a single 1526-byte segment. Real TLS 1.3 handshakes completed through
split, tlsrec, split+disorder and plain, with Mirage in both write modes. A
hello that is not split into records is handled exactly as before.

Trade-off: through byedpi a split hello always leaves one record per write, so
the cores' `DM_MIRAGE_COALESCE=1` (single-write form) has no effect here - byedpi
cannot tell one client write from two that it read together.

## Upstream main 97bdf6b merged (17.3-dm4, 2026-12)
upstream hufrea/byedpi has no release after v0.17.3, so this takes upstream main
(97bdf6b): per-group bind address, `--rst`, CONNECT target from the request
line, EMFILE handling, the 64-group bit-mask fix and the Windows build fix.

- **`-T` was split upstream.** `-T` is now only `TCP_USER_TIMEOUT` (`<s[:b]>`)
  and the TLS answer timeout moved to `-W <s:c:b>`. Doctor Mobile apps and
  saved profiles pass the old `-T <s:p:c:b>` form (`-T 3:0:0:1`), which the new
  parser rejects. A third field can only be the old form, so ours maps it:
  `s` -> TCP timeout, `p` -> `-W` timeout, `c` -> `-W` count, `b` -> both byte
  limits (exactly what the old code did). `-T s` and `-T s:b` follow upstream.
- **`ssl_err` no longer fires on a FIN** (upstream f97c6a4). A server or DPI
  that closes the connection without a TLS alert no longer advances an `-A
  ssl_err` group; `torst` still catches resets. Changed back for the server's
  side after dm4, see "Unreleased" above.
- Android needs API 24+ (`getifaddrs`), which CI and the app already use.

## Build
Pure C, `make`.
- Linux / Android / router: `make CC=<target-gcc-or-ndk-clang>`
- Windows: `make windows CC=x86_64-w64-mingw32-gcc`
- Android per-ABI: `make CC="<ndk>/clang --target=aarch64-linux-android24"` then
  rename `ciadpi` → `libbyedpi.so`.

## CI
- `.github/workflows/android-dm.yml` → `libbyedpi-<abi>.so` (arm64-v8a, armeabi-v7a, x86_64)
- `.github/workflows/desktop-wrt-dm.yml` → `mirage-<os>-<arch>[.exe]` (linux amd64/arm64/armv7/mipsle/mips, windows amd64)

Both trigger on a `v*-dm*` tag and publish to that tag's Release.

Upstream: https://github.com/hufrea/byedpi — license MIT (see `LICENSE`).
