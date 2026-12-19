# MockMini

**A small, auditable proxy core in C and Swift.** Shadowsocks, VMess, Trojan, VLESS,
SOCKS5, HTTP CONNECT, AnyTLS, Snell, Hysteria2 and TUIC, on top of a bounded userspace
TCP/IP endpoint. Fuzzed, Apache-2.0.

**Site:** https://mockmini.com/  
**License:** Apache License 2.0 (`LICENSE`, `NOTICE`) · credit **daniel.ye (Ye Zicheng)**  
**Releases:** see [`CHANGELOG.md`](CHANGELOG.md) — current version **0.2.0**

- **Small enough to review.** The packet engine and protocol core are original C and Swift.
  No vendored proxy kernel, no third-party TCP/IP stack, no Go runtime. It is
  **not** based on mihomo, Clash, sing-box, gVisor, or WireGuard.
- **Tested hard.** A stateful, checksum-aware fuzzer (≈99% line coverage of the
  packet engine) checks byte-exact in-order delivery on every run. libFuzzer
  smoke tests and ASan/UBSan run in CI on Linux and macOS.
- **Permissive license.** Apache-2.0: ship it in open- or closed-source apps.

| | |
|---|---|
| Protocols | Shadowsocks AEAD and 2022 AES-GCM, VMess, Trojan, VLESS, SOCKS5, HTTP CONNECT, AnyTLS, Snell v3, Hysteria2, TUIC v5 |
| Transports | TCP, TLS, REALITY, WebSocket (RFC 6455), gRPC gun, QUIC |
| Packet engine | IPv4/IPv6 TCP + UDP, fragment reassembly, up to 1024 flows; portable C |
| Platforms | macOS 13+ (Network.framework, CryptoKit); packet engine builds anywhere |

```c
#include "wlp.h"

wlp_callbacks cb = { on_connect, on_data, on_close, on_packet, on_eof };
wlp_engine *engine = wlp_new(cb, ctx);

wlp_tick(engine, now_ms());                 // then at least every 100 ms
wlp_input(engine, ip_packet, length);       // raw IP packet from your tun device
// on_connect(flow, host, port, udp): dial upstream, then:
wlp_remote_open(engine, flow);
wlp_remote_data(engine, flow, bytes, n);    // upstream -> client
```

**Status:** young and actively developed. Known limits are listed honestly
[below](#known-limits-honest). Bug reports and reviews are very welcome.

| Path | Role |
|------|------|
| `Sources/Packet/` | Bounded userspace IP→proxy endpoint (`wlp`) + macOS `utun` adapter |
| `Sources/VPN/` | Proxy protocols, share-link parsing, WebSocket, gRPC and QUIC transports |
| `Sources/Client/` | macOS client: node import, local SOCKS5/HTTP proxy, optional system proxy |
| `scripts/package-macos.sh` | Builds `MockMini.app` and an ad-hoc signed installer PKG |
| `Tests/packet_test.c`, `Tests/packet_fuzz.c` | Portable C engine tests and stateful fuzzer |
| `Tests/ProtocolTests.swift` | Crypto/wire fixtures (requires Apple CryptoKit / macOS SDK) |

## Dial behavior (SS / WS)

Outbound TCP/TLS dials:

1. Resolve A/AAAA (cap 8 addresses).
2. **Prefer IPv4**, then IPv6.
3. Dial at most **4** addresses with a short per-attempt timeout (~6s).
4. Surface a clear `ProxyError.dial` when every candidate fails.
5. WebSocket paths add a dedicated **HTTP 101 upgrade deadline** (~12s) after TCP is ready,
   so a silent HTTP listener cannot burn the whole outer probe budget.

Root cause of earlier SS/WS smoke failures was often a firewalled AAAA consuming the
authenticated-probe window before Shadowsocks or WebSocket negotiation started.

## Known limits (honest)

The packet engine is a **small TCP/UDP proxy endpoint**, not a general IP stack:

| Limit | Value |
|-------|--------|
| Concurrent flows | **1024** (hash lookup by tuple and id) |
| TCP receive reassembly | 32 KiB / flow, allocated on use, freed after 1s empty |
| Unacked remote TCP data | 256 KiB / flow, allocated on use, freed after 1s empty |
| Send queues held at once | **128** (32 MiB); `wlp_remote_capacity` reports 0 for others until one frees |
| UDP hold before remote open | 32 datagrams / 64 KiB |
| Fragment reassembly | 16 datagrams, 15s expiry |
| TCP options negotiated | **MSS + window scaling** (RFC 7323 receive side: client shift honoured up to 14, we echo shift 0; no SACK, timestamps, ECN) |
| Unsupported | ICMP, PMTUD, IPv6 jumbograms, IPsec, TCP urgent |

Protocol surface today:

- **Shadowsocks AEAD** (aes-128-gcm, aes-256-gcm, chacha20-ietf-poly1305) and **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`) over TCP, TLS or WebSocket. UDP stays on a UDP socket.
- **VMess** (legacy + AEAD) over TCP, WebSocket or gRPC, with optional TLS.
- **Trojan** and **VLESS** over TCP, TLS, REALITY, WebSocket or gRPC. VLESS supports `xtls-rprx-vision`.
- **SOCKS5** and **HTTP CONNECT**, including username/password.
- **AnyTLS** and **Snell v3** over TLS or TCP. UDP for these two is not enabled yet.
- **Hysteria2** and **TUIC v5** over QUIC.

TLS certificates are always verified. There is no uTLS fingerprinting, Shadowsocks 2022 ChaCha, Snell UDP, SOCKS5 UDP ASSOCIATE, WireGuard or OpenVPN. The macOS client is a local mixed proxy on `127.0.0.1:17890`; it does not install a utun route. It can measure node latency, show session traffic, and engage a pf kill switch after an unexpected disconnect. The kill switch asks for administrator rights. Throughput is still behind mature Clash/mihomo kernels.

## macOS client and PKG

```bash
bash scripts/package-macos.sh
# dist/MockMini.app and dist/MockMini-0.2.0.pkg
```

The app is ad-hoc signed (`codesign -s -`). On Apple Silicon that avoids the
"已损坏" Gatekeeper failure. The package is not notarized, so opening it reports
an unidentified developer ("不安全"). Right-click the PKG and choose Open.

## Embedding

MockMini is the network core; your application supplies the rest:

- the tunnel device and routes (`utun` on macOS), feeding raw IP packets to `wlp_input`;
- one upstream connection per flow from `on_connect` (`ProxyConnection` in `Sources/VPN/`);
- node configuration, subscriptions and UI.

Keep secrets and subscription URLs out of this core. Treat `wlp_remote_capacity() == 0`
as "pause reads and retry after the next input or tick".

Add MockMini with Swift Package Manager:

```swift
.package(url: "https://github.com/yezicheng2011/mockmini.git", from: "0.2.0")
// products: "MockMiniPacket" (C packet engine), "MockMiniVPN" (protocols and transports)
```

Each connection is a stack of independent layers (`Sources/VPN/Layers.swift`):

| Layer | Today | Interface |
|-------|-------|-----------|
| Protocol | Shadowsocks, VMess, Trojan, VLESS | `ProxySession` |
| Framing | raw, WebSocket | `TransportPlan.Framing` |
| Security | none, system TLS | `TransportPlan.Security` |
| Dial | TCP, UDP | `TransportPlan.Dial` |

A new protocol is a new `ProxySession`; a new transport is a new plan case. The portable core
(model, plans, Shadowsocks, VMess, Trojan, VLESS, WebSocket framing) also builds on Linux with swift-crypto.

## Build / test

```bash
# Portable packet engine (Linux or macOS): unit tests + stateful fuzzer, ASan/UBSan
bash scripts/run-packet-tests.sh

# Longer fuzz run, or replay one seed
MOCKMINI_FUZZ_STEPS=5000000 bash scripts/run-packet-tests.sh
MOCKMINI_FUZZ_SEED=42 ./.build/packet-fuzz
```

The fuzzer (`Tests/packet_fuzz.c`) builds checksum-valid traffic so it reaches the TCP state
machine, reassembly, fragment cache and flow limit (≈99% line coverage of `wlp.c`), and checks
byte-exact in-order delivery plus well-formed output on every callback. CI runs it on Linux
(gcc/clang), as a libFuzzer smoke, and on macOS together with the Swift protocol tests.

Swift protocol tests: the full suite needs macOS 13+ SDKs; the portable subset runs anywhere
with `swift build --product mockmini-protocol-tests && .build/debug/mockmini-protocol-tests`.
Without SwiftPM on macOS:

```bash
xcrun swiftc -swift-version 5 -parse-as-library \
  Sources/VPN/*.swift Tests/ProtocolTests.swift Tests/ProtocolMain.swift -o .build/protocol-tests
.build/protocol-tests
```

Real-server interop (macOS): Xray serves every supported protocol on loopback and MockMini's
client pushes verified TCP streams and UDP datagrams through each one.

```bash
XRAY=/path/to/xray MOCKMINI_TRUST_CA=1 bash scripts/run-interop.sh   # trusts a throwaway test CA (sudo)
```

Do not add mihomo, Xray or other third-party proxy-core binaries to this tree; interop fetches a
pinned, checksum-verified Xray release at test time only.

## Provenance

See `PROVENANCE.md`.
