# zssl

[![test](https://github.com/zoxy-io/zssl/actions/workflows/test.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/test.yml)
[![fmt](https://github.com/zoxy-io/zssl/actions/workflows/fmt.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/fmt.yml)
[![coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2Fzoxy-io%2Fzssl%2Fbadges%2Fcoverage.json)](https://github.com/zoxy-io/zssl/actions/workflows/coverage.yml)

A sans-I/O TLS 1.3 library in Zig, over libcrypto primitives.

zssl implements the protocol — records, the key schedule, both handshake
state machines, resumption, KeyUpdate — in auditable Zig, and calls
libcrypto only for the constant-time primitives (AEAD, X25519, ML-KEM,
ECDSA and RSA-PSS signing, and ECDSA verification); checking a peer's *RSA-PSS*
signature is still `std.crypto`'s. It owns no
sockets, no threads, and no memory: you feed it whole TLS records and
transmit whatever it hands back — or, for QUIC, handshake bytes by
encryption level, and it hands back traffic secrets ([QUIC](#quic)).

```zig
var event = try server.handleRecord(wire_record, &out);
while (event) |ready| : (event = try server.drain(&out)) {
    switch (ready) {
        .send => |bytes| try socket.writeAll(bytes),
        .application_data => |plaintext| try onRequest(plaintext),
        // 0-RTT bytes: replayable, so a separate arm on purpose.
        .early_data => return error.NoEarlyDataProfile,
        .connected, .closed => {},
    }
}
```

One record can carry more than one message, so `drain` hands back what
is left until it answers null — and `handleRecord` answers the same null
for a record that produced nothing at all, which is why one loop covers
both. Skipping the drain is caught rather than left to lag: the next
`handleRecord` answers `EventsPending`.

That shape is the whole interface, and it is what makes zssl usable from
an `io_uring` event loop, a thread-per-connection server, or a
deterministic simulator with a virtual clock — none of which it needs to
know about.

**Status: prototype.** It is exercised hard (see [Testing](#testing)),
interoperates with OpenSSL and `std.crypto.tls` in both directions, and
both halves run under BoringSSL's adversarial BoGo runner, which has
found real defects — a remote panic on a garbage certificate among them —
and leaves thirteen cases suppressed on its ledger, none of them an open
gap, all recorded in [docs/BOGO.md](docs/BOGO.md). The server half also
runs under tlsfuzzer, which has found seven more
([docs/TLSFUZZER.md](docs/TLSFUZZER.md)). It has had no external audit.
Don't put it in front of anything you care about yet.

## Why

Most TLS libraries hand you a socket-shaped object and own the loop. If
you are writing a proxy, that costs you the two things you needed most:

- **Nothing is hidden from the event loop.** No callbacks into a library
  that might block, no internal buffering you cannot size.
- **kTLS is a first-class hand-off, not a fight.** Traffic keys, IVs and
  record sequence numbers are exportable state
  (`exportKeyMaterial`), so moving the record layer into the kernel is a
  read rather than an excavation.

Two properties fall out of the design and are enforced by the tests:

- **Zero allocation.** Not "after startup" — at all. Every buffer is
  caller-owned or a fixed array. `std.mem.Allocator` appears nowhere in
  the library.
- **Zero randomness.** zssl never calls an RNG. Handshake randoms and
  ephemeral keys arrive through `Config`, which is what lets a seeded
  simulation replay a session byte for byte.

## Install

```sh
zig fetch --save git+https://github.com/zoxy-io/zssl
```

```zig
const zssl_dependency = b.dependency("zssl", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("zssl", zssl_dependency.module("zssl"));
```

libcrypto is built from source by Zig for your target — nothing is
resolved from the host — so cross-compilation works out of the box.

## Usage

### Terminating TLS

Load credentials once; everything after is per-connection.

```zig
const zssl = @import("zssl");

var chain_storage: [zssl.Credentials.chain_bytes_max]u8 = undefined;
var credentials = try zssl.Credentials.load(cert_pem, key_pem, &chain_storage, false);
defer credentials.deinit();
```

Each connection gets a handshake, two caller-owned buffers, and 96 bytes
of entropy you supply:

```zig
var reassembly: [16 * 1024]u8 = undefined;
var flight: [zssl.Credentials.chain_bytes_max + 1024]u8 = undefined;

var entropy: [96]u8 = undefined;
io.random(&entropy); // your `std.Io` — zssl never calls an RNG itself

var server = zssl.ServerHandshake.init(&.{
    .credentials = &credentials,
    .server_random = entropy[0..32].*,
    // 64 bytes: enough for the widest group zssl answers — X25519MLKEM768
    // takes ML-KEM's encapsulation randomness and an X25519 scalar.
    .key_share_private = entropy[32..96].*,
    .alpn_protocols = &.{"http/1.1"},
    .reassembly = &reassembly,
    .flight = &flight,
});
defer server.deinit();
```

Then drive it with whole records. `zssl.record_buffer.RecordBuffer` turns
a byte stream into those, policing the RFC 8446 §5 length caps as bytes
arrive:

```zig
var out: [zssl.ServerHandshake.out_bytes_min]u8 = undefined;

stream: while (try records.next()) |wire_record| {
    // One record can hold several messages — a NewSessionTicket packed
    // with a KeyUpdate is what Go and OpenSSL emit — so take events
    // until `drain` answers null. Each borrows `out`, so act on one
    // before asking for the next.
    var event = try server.handleRecord(wire_record, &out);
    // Null ends the loop: either the record produced nothing — a
    // fragment, or a CCS — or the drain has handed back everything it
    // carried.
    while (event) |ready| : (event = try server.drain(&out)) {
        switch (ready) {
            // Handshake bytes to put on the wire.
            .send => |bytes| try socket.writeAll(bytes),
            // The session is up; app data may now flow both ways.
            .connected => {},
            // Decrypted application bytes, valid until the next call.
            .application_data => |plaintext| try onRequest(plaintext),
            // The same bytes, arrived as 0-RTT. A separate arm because
            // they are replayable and not forward secret: answer them
            // only if your protocol has a 0-RTT profile that says you
            // may, and refuse them here if it does not.
            .early_data => return error.NoEarlyDataProfile,
            // The peer sent close_notify. The label is not decoration —
            // an unlabelled break would leave only the drain loop.
            .closed => break :stream,
        }
    }
}

const reply = try server.sendApplicationData("HTTP/1.1 200 OK\r\n\r\n", &out);
try socket.writeAll(reply);
```

On any error the machine is `failed` and must not be fed again — close
the connection. That is the whole contract.

### Originating TLS

The client half has the same shape; `start` produces the ClientHello, and
the `connected` event carries the flight to send:

```zig
// The default shares are X25519MLKEM768 and x25519, so a server that
// does not speak the hybrid answers without a HelloRetryRequest. Each
// entry is the widest group's size (96 bytes: the hybrid's ML-KEM seed
// and X25519 scalar), and a group takes the prefix it needs.
var key_share_private: [zssl.ClientHandshake.key_shares_max][zssl.backend.group_client_private_bytes_max]u8 = undefined;
io.random(std.mem.asBytes(&key_share_private));

var reassembly: [16 * 1024]u8 = undefined;
var client = zssl.ClientHandshake.init(&.{
    .client_random = entropy[0..32].*,
    .key_share_private = key_share_private,
    .server_name = "origin.internal",
    .alpn_protocols = &.{ "h2", "http/1.1" },
    .certificate_policy = .leaf_signature,
    .chain_verifier = .{ .context = &trust, .verify = &yourChainCheck },
    .reassembly = &reassembly,
});
defer client.deinit();

try socket.writeAll(client.start(&out));

stream: while (try records.next()) |wire_record| {
    var event = try client.handleRecord(wire_record, &out);
    while (event) |ready| : (event = try client.drain(&out)) {
        switch (ready) {
            .send, .connected => |bytes| try socket.writeAll(bytes),
            .application_data => |plaintext| try onResponse(plaintext),
            .ticket => |ticket| try store(ticket),
            .closed => break :stream,
        }
    }
}
```

`alpn_protocols` is offered in preference order; `client.alpnSelected()`
reports what the server took, or null if it took nothing — an answer
rather than an error, because a server that ignores an `h2` offer is
something a client should report, not die on.

The server's `alpn_protocols` is a preference order too, and RFC 7301
§3.2 makes it the one that counts: the first of the server's names the
client also offered wins, whatever order the client listed them in, and
`server.alpnSelected()` says which. An offer with no overlap is
`error.NoApplicationProtocol`; zssl returns it and leaves the alert to
you (`sendAlert(.no_application_protocol, ...)`), as it does every
alert.

Certificate handling is split in two, on purpose.

**Possession** is zssl's: `.leaf_signature` verifies the server's
CertificateVerify against the key its leaf presents — ECDSA P-256/P-384
or RSA-PSS, since an originating client does not choose what its
upstreams present. `.insecure_no_verification` skips it entirely and
says so in its name.

**Identity** is yours: `chain_verifier` is shown the peer's chain, leaf
first, while the bytes are still live, and returning false aborts the
handshake before the leaf's signature is even checked. **Chain building
and RFC 9525 name matching are yours to do**, deliberately, because a
proxy's trust decisions belong to the proxy — `std.crypto.Certificate`
has the pieces. Configure no verifier and zssl proves possession alone,
which authenticates the key and says nothing about who holds it.

### Resumption and kTLS

After `connected`, a server can issue tickets and either side can rotate
keys or hand the connection to the kernel:

```zig
// Derive the PSK first, seal your own ticket around it, then send.
var psk_buffer: [zssl.cipher_suite.hash_bytes_max]u8 = undefined;
const psk = server.resumptionPsk(&nonce, &psk_buffer);
const sealed = try server.sendNewSessionTicket(&.{
    .lifetime_s = 3600,
    .age_add = age_add,
    .ticket_nonce = &nonce,
    .ticket = your_sealed_ticket,
}, &out);

// RFC 8446 §4.6.3 rekey, and the kTLS hand-off.
const update = try server.sendKeyUpdate(true, &out);
const keys = server.exportKeyMaterial(.transmit);
```

Ticket sealing, lifetime and age policy stay with you: zssl takes an
opaque identity through `Config.psk_lookup` and answers with the PSK,
then verifies the binder itself. A recognised identity with a bad binder
aborts the handshake rather than falling back — a replayed ticket is
refused, not downgraded.

### QUIC

RFC 9001 keeps TLS 1.3's messages and key schedule and drops the record
layer: handshake bytes cross as CRYPTO data at an encryption level, and
what comes back is a traffic secret per level. Set `Config.quic` and the
same machines speak that, through `handleCrypto` and `drainCrypto`:

```zig
var flight: [zssl.ServerHandshake.quic_flight_bytes_min]u8 = undefined;
var server = zssl.ServerHandshake.init(&.{
    .credentials = &credentials,
    .server_random = entropy[0..32].*,
    .key_share_private = entropy[32..96].*,
    .alpn_protocols = &.{"h3"}, // §8.1: mandatory over QUIC
    .reassembly = &reassembly,
    .flight = &flight,
    // §8.2: your transport's encoding, carried opaque.
    .quic = .{ .transport_parameters = transport_parameters },
});
defer server.deinit();

var out: [zssl.ServerHandshake.quic_out_bytes_min]u8 = undefined;
const bytes = connection.cryptoOut(level);
var event = try server.handleCrypto(level, bytes, &out);
connection.cryptoConsumed(level, bytes.len);
while (event) |ready| : (event = try server.drainCrypto(&out)) {
    switch (ready) {
        .crypto => |crypto| try connection.cryptoIn(crypto.level, crypto.bytes),
        .secret => |secret| try connection.installSecret(secret.level, secret.direction, secret.bytes, secret.suite),
        .transport_parameters => |body| try connection.transportParametersIn(body),
        .connected => connection.confirmHandshake(),
    }
}
```

Every event borrows until the next call. Secrets arrive in §4.1.4's
order — the Handshake pair with the ServerHello, 1-RTT send with the
flight, 1-RTT receive only once the client's Finished verifies — and an
error is a connection to close with `zssl.quic.errorCode(err)`: §4.8's
CRYPTO_ERROR, 0x0100 plus the alert, or PROTOCOL_VIOLATION for the rules
RFC 9001 states as one. The client half is the same loop after
`client.startCrypto()`, and adds a `.ticket` arm. Tickets go out with
`sendNewSessionTicket` as bare messages for the application level;
0-RTT, TLS KeyUpdate and compatibility mode are not part of this mode.

Choosing a certificate by SNI works as it does over TCP, before the
machine exists: `zssl.quic.firstMessage(connection.cryptoOut(.initial))`
answers the ClientHello once it is whole, `zssl.client_hello.parse`
reads its `server_name`, and the server is built with the `Credentials`
that name selects and fed the same bytes.

Packet protection is here too, because libcrypto is: `zssl.quic.PacketKey`
seals and opens a packet in place under §5.3's AEAD, and
`zssl.quic.HeaderKey` produces §5.4's mask from a sample. Each is
created once per key and allocates nothing per packet. `rekey` points
either at another key of the same suite in place, also without
allocating, and `HeaderKey.encryptBlock` and `writeKeystream` give the
raw block and keystream the mask is taken from — for a caller whose
interface passes the raw key on every call, as h3's packet-protection
backend does: it keeps one key per suite for the process and rekeys it.

## Scope

TLS 1.3 (RFC 8446) and nothing older, both handshake halves, the three
standard suites, X25519MLKEM768/x25519/secp256r1/secp384r1 (the hybrid
offered by the client by default, taken by a server that names it),
ECDSA P-256/P-384 and
RSA-PSS, SNI, ALPN, HelloRetryRequest in both directions, PSK
resumption, 0-RTT, mutual authentication in both directions, RFC 5705
exporters, KeyUpdate, and kTLS key export.

QUIC (RFC 9001): both handshake halves at the message level, and packet
and header protection.

Not built: nothing. Never:
TLS 1.2 and earlier, renegotiation, compression, RSA and DSA key
exchange, post-handshake client auth, and DTLS. X.509 chain
building and RFC 9525 name matching are yours, through
`chain_verifier`, as above.

[docs/DESIGN.md](docs/DESIGN.md) §1 is the full list and the argument
for every line of it — including why RSA is supported when ECDSA is the
key to deploy, and why 0-RTT went from out to in.

## Testing

Seven kinds of evidence, in rough order of how much they are worth. Each is
its own CI workflow, so they run in parallel and fail separately.

| Oracle | Status | Details |
| --- | --- | --- |
| [**BoGo**](docs/BOGO.md) | [![bogo](https://github.com/zoxy-io/zssl/actions/workflows/bogo.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/bogo.yml)<br>[![bogo passing](https://img.shields.io/badge/bogo-491%20passing-brightgreen)](docs/BOGO.md)<br>[![bogo declined](https://img.shields.io/badge/bogo-6397%20declined-lightgrey)](docs/BOGO.md#the-three-numbers) | Hostile-peer corpus; checks *which* alert we send |
| [**tlsfuzzer**](docs/TLSFUZZER.md) | [![tlsfuzzer](https://github.com/zoxy-io/zssl/actions/workflows/tlsfuzzer.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/tlsfuzzer.yml)<br>[![tlsfuzzer](https://img.shields.io/badge/tlsfuzzer-22%2F62%20scripts-yellow)](docs/TLSFUZZER.md) | A third implementation, driving our *server* |
| [**TLS-Anvil**](docs/TLSANVIL.md) | [![tlsanvil](https://github.com/zoxy-io/zssl/actions/workflows/tlsanvil.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/tlsanvil.yml)<br>[![tlsanvil passing](https://img.shields.io/badge/tls--anvil-115%20passing-brightgreen)](docs/TLSANVIL.md)<br>[![tlsanvil declined](https://img.shields.io/badge/tls--anvil-321%20declined-lightgrey)](docs/TLSANVIL.md#it-scopes-itself) | A corpus derived from the RFCs, not an implementation |
| [**RFC 8448**](src/rfc8448_test.zig) | [![rfc8448](https://github.com/zoxy-io/zssl/actions/workflows/rfc8448.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/rfc8448.yml) | The RFC's traced bytes, reproduced exactly |
| [**OpenSSL**](interop/main.zig) | [![interop](https://github.com/zoxy-io/zssl/actions/workflows/interop.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/interop.yml) | Six legs against a real `openssl` binary |
| [**`std.crypto.tls`**](src/std_interop_test.zig) | [![std.crypto.tls](https://github.com/zoxy-io/zssl/actions/workflows/std-interop.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/std-interop.yml) | A second stack, in memory, both directions |
| [**Fuzzing**](src/fuzz_test.zig) | [![fuzz](https://github.com/zoxy-io/zssl/actions/workflows/fuzz.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/fuzz.yml)<br>[![fuzz-search](https://github.com/zoxy-io/zssl/actions/workflows/fuzz-search.yml/badge.svg)](https://github.com/zoxy-io/zssl/actions/workflows/fuzz-search.yml) | Twelve targets: a value or an error, never a panic. Seeds per PR, coverage-guided search nightly |

Plus directed tests for what only breaks under adversity — fragmented
ClientHellos, tampered Finished messages, corrupted binders, inverted
flights, sequence exhaustion.

The gaps, stated plainly. All three adversarial gates decline far more
than they run: BoGo never ran 6397 of its cases, tlsfuzzer runs 22
scripts of 62, and 321 of TLS-Anvil's 437 tests opt out against a
TLS 1.3-only server. That is why each carries a second, counted badge
rather than a bare pass mark, and why each holds its passing count
against a floor, so a regression or a quiet suppression stops the build.
Thirteen cases sit suppressed on BoGo's ledger and none of them is an
open gap, tlsfuzzer's 40 declines are all triaged and none stands on one
either, and TLS-Anvil suppresses exactly one test, on a rule we
deliberately read more strictly than it does; the three documents name
every one, with a reason.

## Development

Most of the gates below shell out to something Zig does not bring:
`interop` to a real `openssl` binary, `bogo` to a Go toolchain,
`tlsfuzzer` to a python3, both of those to `git` for their pinned
checkouts, `tlsanvil` to a Docker daemon, and `coverage` to kcov. Each
degrades to a readable SKIP when its tool is missing — and a SKIP is not
a failure, so an incomplete toolchain turns gates off quietly.
[devenv](https://devenv.sh) supplies every one of them that is a binary:
install it alongside [direnv](https://direnv.net), run `direnv allow`,
and the pinned shell loads on `cd`. Without direnv, `devenv shell` does
the same by hand. The Docker daemon TLS-Anvil needs is yours to run.

```sh
zig build test                          # the suite
zig build test -Doptimize=ReleaseSafe   # the mode releases ship
zig build interop                       # against a real openssl binary
zig build bogo                          # against BoringSSL's BoGo runner
zig build tlsfuzzer                     # against tlsfuzzer's scripts
zig build tlsanvil                      # against TLS-Anvil's RFC-derived corpus
zig build tlsfuzzer-server -- --port 4433   # that server alone, to hand-drive
zig build test-fuzz                     # the fuzz targets, once over their seeds
zig build test-fuzz --fuzz              # the coverage-guided search; runs until interrupted
zig build coverage                      # line coverage, needs kcov (Linux)
zig fmt --check src interop bench bogo tlsanvil tlsfuzzer scripts build.zig build.zig.zon
```

RFC 8448 vectors are generated, never transcribed:
`scripts/extract_rfc8448.py` parses the RFC text into
`src/rfc8448_vectors.zig`, and `scripts/extract_rfc9001.py` does the
same for RFC 9001's Appendix A into `src/rfc9001_vectors.zig`.
Regenerate rather than hand-editing.

[docs/TIGER_STYLE.md](docs/TIGER_STYLE.md) is the style contract the tree
is held to.

## License

zssl is [MIT](LICENSE) © 2026 Vsevolod Strukchinsky.

Two things travel with it under other terms:

- **OpenSSL** (Apache-2.0) is compiled into any binary that links zssl,
  so that binary has to carry Apache-2.0's notice and attribution. This
  is an obligation on whoever ships the binary, not on zssl's source.
- **`src/rfc8448_vectors.zig`** and **`src/rfc9001_vectors.zig`** are
  generated from the texts of RFC 8448 and RFC 9001, which are IETF
  Trust material. The generators are in `scripts/`, so the provenance of
  every byte is reproducible rather than asserted.
