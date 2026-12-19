# Provenance

The Swift and C sources in this repository are an original implementation of a
bounded userspace packet endpoint plus Shadowsocks AEAD and 2022, VMess (legacy and AEAD),
Trojan, VLESS, SOCKS5, HTTP CONNECT, AnyTLS, Snell v3, Hysteria2, TUIC v5,
RFC6455 WebSocket, gRPC gun and a macOS client. They were written for WLSAPlus macOS and
extracted here for reuse. No third-party VPN kernel, TCP/IP stack, or proxy-core
source or binary (including mihomo, clash, sing-box, gVisor, or WireGuard) is
included or vendored.

Allowed runtime dependencies are platform-provided: Network.framework,
Security/CryptoKit, and Darwin utun on Apple platforms (CommonCrypto is no longer used:
SHA-224 and the AES-128 block cipher are original code in `Sources/VPN`). The C
packet engine (`Sources/Packet/wlp.c`) is portable and has no third-party code.

Protocol references (not incorporated source):

- https://shadowsocks.org/doc/aead.html
- https://shadowsocks.org/doc/sip022.html
- https://www.v2fly.org/developer/protocols/vmess.html
- https://trojan-gfw.github.io/trojan/protocol
- https://xtls.github.io/development/protocols/vless.html
- https://www.rfc-editor.org/rfc/rfc1928
- https://www.rfc-editor.org/rfc/rfc9110
- https://www.rfc-editor.org/rfc/rfc6455
- https://www.rfc-editor.org/rfc/rfc9113
- https://www.rfc-editor.org/rfc/rfc9293
- https://github.com/anytls/anytls-go/blob/main/docs/protocol.md
- https://github.com/apernet/hysteria/blob/master/PROTOCOL.md
- https://github.com/tuic-protocol/tuic/blob/master/SPEC.md

This note is not a legal audit or patent search.
