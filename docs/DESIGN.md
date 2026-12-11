# zssl design

A sans-I/O TLS 1.3 protocol layer in Zig over libcrypto primitives.
Written to replace the audited `zoxy-io/ztls` fork as zoxy's TLS engine,
on zoxy's terms from the first line: TIGER_STYLE throughout, kTLS as a
design input rather than a bolt-on, and a scope cut to what a terminating
proxy needs instead of what a general TLS library carries.

§1 says what exists; §6 says what proved it. The sections in between are
the four decisions everything else follows from.

## §1 Scope

### Built

- **TLS 1.3 only** (RFC 8446) — no 1.2, no downgrade dance beyond
  reading the compatibility fields 1.3 froze. Both halves:
  `ServerHandshake` terminates, `ClientHandshake` originates. Both
  tolerate D.4's compatibility ChangeCipherSpec, bounded, and the server
  reassembles a fragmented ClientHello.
- **The three RFC 8446 suites**, over X25519MLKEM768 (RFC 10024),
  x25519, secp256r1 and secp384r1. The server takes whichever group the
  client offered a share for, in its own preference order (§4.2.8 leaves
  the choice to the server), and asks for the first one it holds in a
  HelloRetryRequest when the client offered none — with §4.4.1's
  transcript surgery. Its default preference leaves the hybrid out; see
  below. The client advertises all four, shares the hybrid and x25519 by
  default (`Config.key_shares`, the embedder's to change), takes a
  ServerHello for either, and answers a retry with the second secret in
  `Config.retry_key_share_private`. §4.1.4's illegal shapes are refused
  and told apart: a retry that changes nothing — naming either group
  already shared — or names a group never advertised, is
  `IllegalRetry`; a second retry is `UnexpectedMessage`; a cookie-only
  retry is legal and re-sends the same shares.
- **ECDSA P-256/P-384 and RSA-PSS**, signing and verification.
  rsa_pkcs1_* stays out on both sides, because §4.4.3 forbids it in
  CertificateVerify. ECDSA signs through libcrypto, with an opt-in
  RFC 6979 deterministic-nonce mode; a peer's RSA-PSS is checked through
  `std.crypto`, for the reason §2 records. What the client will accept is
  `Config.verify_schemes`, and §4.4.3 makes that list a promise rather
  than a hint: a CertificateVerify under a scheme absent from it is an
  `illegal_parameter` abort with nothing verified, told apart from a
  signature that simply failed. `ClientHandshake.peer.scheme`
  reports what the server actually used, mirroring the server's own
  `signature_scheme`. The server's signing set narrows through
  `Config.signing_schemes`, whose order wins over the key's — and which
  takes wire code points rather than an enum, so pinning a scheme the key
  cannot produce is answered with `HandshakeFailure` rather than being
  unrepresentable.
- **PSK resumption.** `psk_lookup` is the embedder seam: an opaque
  identity goes in, the PSK *and its kind* come out, and ticket sealing,
  lifetime and age policy stay the embedder's. Both kinds are accepted
  server-side — resumption and external PSKs differ by §4.2.11.2's
  binder label ("res binder" against "ext binder") — while the client
  offers resumption PSKs only, because an external one would need the
  negotiated suite from somewhere other than the PSK's length.
  A recognized identity with a bad binder aborts; an unknown one falls
  back to a full handshake, never a downgrade. `resumptionPsk` derives
  before `sendNewSessionTicket` seals (the stateless-server ordering),
  and issuance happens strictly after `connected` (the delayed-ACK
  lesson). Scope cut: psk_ke without (EC)DHE is never accepted.
- **0-RTT**, offered by the client and accepted or declined by the
  server, with §8's anti-replay checked here rather than promised by the
  embedder. Accepted bytes arrive as `Event.early_data`, never as
  `application_data`: Appendix E.5 is a warning the embedder has to act
  on, and an exhaustive switch is how it gets asked. See below.
- **SNI and ALPN** reads, with RFC 7301 selection checks client-side
  and server-preference selection server-side. A ticket's 0-RTT terms
  carry the protocol its session negotiated, and early data is refused
  on a resumption that negotiates a different one (RFC 8446 §4.2.10).
- **Client certificates**, both directions (§4.3.2). A server asks
  through `Config.client_auth` and judges the answer by §4.4.2.1's
  `require`; a client answers through `Config.client_credentials`, and
  answers *even to decline*, because §4.4.2's empty certificate_list is
  the only way to say no. `certificate_request_context` is always empty:
  §4.3.2 reserves it for post-handshake authentication, which stays out.
  The possession/identity split is the same one the other direction
  draws — the leaf's key must have signed §4.4.3's transcript, and who
  holds it is `chain_verifier`'s to say.
- **RFC 5705 exporters** (§7.5), on both machines: `exporter(label,
  context, out)`, available to a server from its own Finished — §2's
  0.5-RTT window included — and to a client from `connected`. Not to be
  confused with `exportKeyMaterial`, which is §4's kTLS hand-off and
  unrelated; the RFCs' names are as close as ours.
- **KeyUpdate** (§4.6.3), living once in `session_keys.zig` and shared
  by both machines: rotation resets the sequence space, and a rotation
  ceiling turns a request loop into an error rather than a spin.
- **kTLS key export** (§4).
- **QUIC** (RFC 9001), both halves: `Config.quic` turns the same
  `ServerHandshake` or `ClientHandshake` into RFC 9001 §4's
  message-level machine. Handshake bytes go in and come out per
  encryption level (`handleCrypto`, `drainCrypto`, and the client's
  `startCrypto`), traffic secrets come out in §4.1.4's order, and the
  record layer — framing, protection, ChangeCipherSpec — is simply not
  used. §8's rules hold: `quic_transport_parameters` is mandatory and
  opaque, ALPN is mandatory, a legacy_session_id is a PROTOCOL_VIOLATION,
  a KeyUpdate is unexpected_message, no 0-RTT is accepted and no ticket
  promises any. `quic.errorCode` turns any refusal into §4.8's
  CRYPTO_ERROR. Packet protection (§5) is `quic.PacketKey` and
  `quic.HeaderKey`, libcrypto's like every other AEAD; see "Why QUIC".

### Not built

Nothing. The list is empty for the first time; what is out is out on
purpose and lives under **Never** below.

### Never

TLS 1.2 and earlier, renegotiation, compression, RSA and DSA key
exchange, SSLv3-era anything, post-handshake client auth, and **DTLS** —
there is no datagram record layer and none planned. A caller that needs
these wants a different library. QUIC was on this list for the same
reason, and left it once it was clear QUIC wants no record layer at all;
see "Why QUIC".

**X.509 chain validation** is out too, but delegated rather than
missing: `ClientHandshake.Config.chain_verifier` shows the embedder the
peer's chain, leaf first, while the bytes are live, and its refusal
aborts the handshake. The split is possession here, identity there. It
became load-bearing exactly when predicted — when an embedder (zrk)
originated TLS to upstreams it does not control, and RFC 9525 bound that
embedder rather than this library.

### Why RSA, when ECDSA is the key to deploy

An RSA sign is ~1–2 ms where ECDSA is ~100–400 µs. That gap is why zssl
needs no worker pool and it is still the deployment advice — but it is
advice about which key an embedder *configures*, not a reason the
library should be unable to present a key the embedder already owns.
BoGo settled it: every server case it runs is handed an RSA leaf unless
the case says otherwise, so an ECDSA-only signer left the entire server
half adversarially untested. RSA keys are bounded at load to 2048..4096
bits and sign PSS with a digest-length salt under whichever of
sha256/384/512 the client offered. Deterministic nonces and RSA are
mutually exclusive and refused together at load: PSS draws a fresh salt
per signature, so the seeded-replay property cannot survive an RSA key
and is not quietly dropped.

### Why three groups, when x25519 was enough

x25519 was the only group for a long time and that was the right
default. What changed the answer is testability: the corpora that test a
*server* mostly assume secp256r1 — 45 of tlsfuzzer's 57 TLS 1.3 scripts
name it and never mention x25519 — so an x25519-only server was not
merely narrow, it was close to untestable by anything but our own
client. The same argument widened the client, where BoGo drove two dozen
retry cases no single-group client could reach.

### Why a post-quantum hybrid, and why the server waits

A session key agreed today can be recorded today and broken whenever a
quantum computer large enough exists; ML-KEM is the answer the IETF
settled on, and X25519MLKEM768 the shape the deployed web uses — Chrome,
Firefox and OpenSSL 3.5 all offer it first. The embedder that made it
worth doing is zrk, a load generator: it should measure a server the way
browsers meet it, and a browser's first ClientHello carries a 1216-byte
hybrid share.

The client offers it by default, beside an x25519 share, and the second
share is not decoration. A server without the hybrid would otherwise
retry us into x25519, and a HelloRetryRequest is a round trip that a
client *measuring* the server charges to the server. Two shares cost a
second keypair and 1.2 KiB per hello; a retry costs an RTT.

The hybrid is a KEM, not a Diffie–Hellman, and that reshaped the
backend more than the protocol: the server's share is a ciphertext made
from the client's encapsulation key, so a server cannot build its share
before reading the client's, and the two sides' private material and
shares differ in size. `backend.Group` asks every size of a side by
name, and the server answers every group through one KEM-shaped
`encapsulate` — the classical groups are a KEM whose ciphertext is the
server's own public value.

The server's *default* list leaves the hybrid out, for now, and only
because of the ledgers: BoGo, tlsfuzzer and TLS-Anvil all drive the
server with clients that may offer it, and moving what every corpus
negotiates is its own slice. An embedder that names it in
`ServerHandshake.Config.groups` gets it, and the oracles below do.

### Why QUIC, having been out

"No datagram record layer" was the reason, and for DTLS it still is.
RFC 9001 is a different shape: §4 keeps TLS 1.3's messages and key
schedule and discards the record layer outright, handing CRYPTO stream
bytes across per encryption level and taking traffic secrets back. What
it needs from a TLS library is therefore *less* than TCP does, provided
the message core is not welded to records — and in zssl it was not,
quite: reassembly, every parser and encoder, the transcript, the
schedule and the state machine were already record-agnostic. The QUIC
mode is the same two machines with their record framing, protectors and
ChangeCipherSpec bypassed, so the negotiation, HelloRetryRequest, PSK,
client-auth and ticket rules are the TCP ones, tested once.

The embedder that made it worth doing is zoxy's HTTP/3 (zoxy-io/zoxy
#449), over h3, a sans-I/O QUIC transport whose seam is exactly §4's:
CRYPTO bytes in and out by level, secrets installed by level, transport
parameters as opaque octets. That seam is why zssl owns no QUIC packet
logic. What it does own is packet *protection* (§5): AEAD and header
protection are the constant-time primitives §2 hands to libcrypto, and
zssl is the one place an embedder's binary may bind it. h3's backend
passes the raw key on every call and keeps nothing between calls, so the
keys can also be pointed at another key in place (`rekey`), and the
header key gives its whole AES block and ChaCha20 keystream: an embedder
keeps one context per suite and direction for the process and rekeys it
per packet, which never reaches the libcrypto heap after startup.

Three refusals are QUIC's own rather than TLS's. 0-RTT is never accepted
over QUIC — §8.3 removes EndOfEarlyData, and accepting would mean a
second §8 story for a transport whose replay window is the transport's —
so a ticket never carries `max_early_data_size`. A TLS KeyUpdate is
refused (§6), because QUIC rotates its own keys from the secrets. And
middlebox compatibility mode is out (§8.4): no ChangeCipherSpec is sent,
and a ClientHello carrying a legacy_session_id is a PROTOCOL_VIOLATION —
the one refusal `quic.errorCode` answers with a transport error code
rather than §4.8's CRYPTO_ERROR.

### Why 0-RTT is in, having been out twice

§8 lets a server accept early data only with single-use tickets (§8.1)
or a strike register over recorded ClientHellos (§8.2), and either way
with a freshness check (§8.3). The old refusal said zssl could implement
none of the three, because §8.2 and §8.3 want a clock this library did
not have. That treated an absence as an invariant. CLAUDE.md's list is
no allocators, no randomness, and record caps at header parse; time was
simply a thing nobody had needed yet.

It is supplied now through `Config.now_ms`, on the same terms as
`server_random` — read from the embedder once per connection, never
measured, so a replayed simulation feeds the same number and gets the
same run. §4.6.1's ticket lifetime is the first thing it buys, and that
one stands on its own: a server MUST NOT use a ticket beyond its
lifetime, and until now zssl could only hope the lookup had checked.

The objection worth keeping was never "we lack a clock" but *acceptance
as a trust seam* — the embedder promising it did §8, zssl unable to
tell, and `return true` being at once the easiest implementation and the
insecure one. With a clock and a caller-owned strike register, §8.2 and
§8.3 stop being promises and become something this library checks, with
the embedder supplying storage exactly as it supplies `reassembly` and
`flight`. §8.1 stays the embedder's, and is the one we do not need.

So §8.2's strike register and §8.3's freshness check are
`src/anti_replay.zig`, in caller-owned storage; §4.2.10's accept path
and §4.5's EndOfEarlyData are `ServerHandshake`; §2's 0.5-RTT came with
it, because a server that reads early data wants to answer before the
client's Finished. The absence of a clock is still load-bearing in one
direction: `now_ms` is optional, and without it everything §8 needs time
for is off, so a server that never thought about time cannot accept
replayable data by accident. The shim opts in the way any embedder must,
which is what let BoGo drive the accept path; docs/BOGO.md finding 18 is
what that cost and what it caught.

Rejecting 0-RTT was always the separable half and came first: a server
that declines early data still has to skip past what the client already
sent, because §5 gives it no way to say no in time (docs/BOGO.md
finding 14).

Appendix E.5 wants the application to tell early data from ordinary
data, and it can: accepted 0-RTT arrives as `Event.early_data`, never as
`application_data`. A separate variant rather than a flag on the
existing one, because a bool is a thing an embedder forgets to read and
an exhaustive switch is not. One that has no 0-RTT profile writes that
arm as an error — the honest answer, and one line.

## §2 The trust split

The protocol state machine — where TLS CVEs live — is Zig in this tree.
Constant-time primitives — AEAD, X25519, ECDSA, ML-KEM — are
libcrypto's, the most-watched assembly on earth. The X25519MLKEM768
hybrid is composed here from libcrypto's ML-KEM-768 and X25519 rather
than taken whole from its `X25519MLKEM768` provider, because that
provider accepts no deterministic inputs — it draws its own ML-KEM seed,
encapsulation randomness and X25519 ephemeral — and §1's no-randomness
rule has no exception for key exchange. ML-KEM-768 itself honours both:
key generation takes FIPS 203's seed (`"seed"`) and encapsulation its
`m` (`"ikme"`), and both are checked for before use, so a provider that
ignored them is a refusal rather than a quiet RNG draw. HKDF, HMAC, and the transcript hash are
Zig, `std.crypto`'s HMAC among them: hashing public-length data is not
where the sharp edges are, and this is the same line ztls drew and zoxy
audited. So is verifying a peer's **RSA-PSS** — a public-length message
against a public key is not where the constant-time argument bites either.
ECDSA verification sat on the same side of the line until `bench/` priced
the difference and moved it; RSA-PSS has not been priced, and moving it
on the strength of another primitive's number would be guessing.

The SHA-2 compression under HKDF, HMAC and the transcript moved the same
way, for speed and not for trust (`backend.Sha256`/`Sha384`). std picks
its SHA-NI or ARMv8 SHA2 code at *compile* time from the target's CPU
features. A release built for a baseline CPU cannot name them: zoxy
ships `x86_64_v3` and generic aarch64, and Intel parts before Ice Lake
have no SHA-NI. So every handshake hashed in scalar code, on every
machine. libcrypto picks from cpuid at run time. `bench/` priced it on an
`x86_64_v3` build: `handshake_full` 202 → 171 µs and `handshake_resume`
140 → 105 µs, which is exactly what a `-Dcpu=native` build already got,
and the native build itself did not move. The low-level `SHA256_*` calls
are used rather than `EVP_Digest*`, because their state copies by value,
which is how the transcript snapshots itself, and costs no allocation.
RSA-PSS verification still hashes through std; it is unpriced, as above.

**One backend, on purpose.** OpenSSL is the only libcrypto family member
with `CRYPTO_set_mem_functions`, and that hook is what makes a
zero-allocation budget over a C library a checkable property instead of
a hope (`src/crypto/mem_hooks.zig`). BoringSSL and AWS-LC removed the
API, so a backend for them could never satisfy §3 — carrying their
bindings anyway is how ztls spent ~660 lines saying "unsupported". The
pin is `zoxy-io/openssl` 3.5.7 (LTS to 2030), the same commit zoxy
links, because the embedder's binary must contain exactly one libcrypto.

The C surface is two files: `src/crypto/c.zig` (the single C import —
its header list is `c.h` beside it, translated by build.zig, because Zig
0.17 has no `@cImport`) and `src/crypto/backend_openssl.zig` (every call
site). Nothing behind the boundary parses attacker bytes; callers hand
in framed slices with asserted lengths.

## §3 Memory

Zero allocation, full stop — not "after startup", because zssl has no
startup: every buffer is caller-owned and every struct is fixed-size.
The embedder owns startup, installs the `mem_hooks` triple before first
libcrypto use, and sizes the fixed heap that libcrypto's own internals
(EVP contexts, PKEY objects) land in. zoxy's measured budget is ~4.9 KiB
of libcrypto heap per session engine plus a 2 MiB base; zssl's job is to
keep the per-record path free of *any* allocation: AEAD contexts are
created once per traffic key (`AeadKey.init`) and reused per record; the
key-exchange `EVP_PKEY` objects live only inside one call. That includes
ML-KEM's, at a price: the client's decapsulation key is regenerated from
its 64-byte seed at agreement rather than held across the round trip,
because the expanded key is several KiB of the embedder's fixed heap per
waiting handshake — for a load generator, per connection. Importing it
instead would be no cheaper, and runs the provider's pairwise test,
which draws randomness.

## §4 kTLS is a design input

The reason this library exists rather than a fifth fork commit. Once the
handshake completes, the record layer should be able to move into the
kernel (`setsockopt(SOL_TLS)`), leaving userspace record protection as
the fallback path rather than the only path.

That requires exactly one thing of the library's shape: traffic keys,
static IVs, and sequence numbers must be *first-class, exportable state*
— never hidden inside an opaque session. `src/ktls.zig` defines the
kernel UAPI payloads and packs them from `KeyMaterial`; `Protector`
(`src/protect.zig`) carries `static_iv` and `sequence` as plain fields
so the hand-over is a read, not an excavation.

The switchover contract is *tickets first, then export both directions
after any KeyUpdate, then stop feeding the machine* —
`exportKeyMaterial` reflects the current generation, so a hand-over that
races a rotation exports the keys the peer is actually using. The
syscalls are the embedder's; so is reading post-handshake messages back
out of CMSG once the kernel owns the stream.

## §5 Records

Framing caps are enforced before a record reaches a buffer, per content
type: §5.1's 2^14 for plaintext records and §5.2's 2^14+256 for protected
ones at header parse (`record.parseHeader`), and §5.4's 2^14+1 for the
inner plaintext in `Protector.open` — which is where it has to live,
because `parseHeader` does not know the suite whose tag length the inner
length is derived from. The §5.4 one was described here before it
existed anywhere else; see BoGo finding 3.

What is *not* enforced there is `legacy_record_version`'s minor byte:
§5.1 calls the field deprecated and says it "MUST be ignored for all
purposes", and enforcing it refused real clients whose initial
ClientHello says 0x0301 (BoGo finding 4). The major byte is still
checked, as framing rather than version — `0xffff` is not a TLS record.
This is a direct lesson from the ztls defect queue, where the record
layer admitted oversized plaintext and the embedder compensated above
the API.

`Protector` is one direction under one traffic key: AEAD contexts,
static IV, sequence. The §5.5 sequence bound (2^24 records, the
AES-GCM-conservative figure applied to every suite) is an error, not a
wrap. zssl never writes padding; it strips peers' padding per §5.4, caps
the inner plaintext it was handed at §5.4's 2^14+1 before doing any AEAD
work, and caps what is left after stripping at §5.1's 2^14. Both halves
matter: a peer can spend the whole budget on padding.

## §6 What proved it

Every claim in §1 is held up by at least one oracle that shares no code
with this tree.

**RFC 8448 replay.** The RFC's traced bytes, reproduced exactly: §3's
full handshake down to the record keys, and §4's binder chain,
truncation arithmetic, PSK ServerHello, PSK-mixed ladder and 0-RTT
branch of the schedule. The vectors are *generated* from the RFC text by
`scripts/extract_rfc8448.py` — hand-copied hex is how vector tests rot.

**`std.crypto.tls.Client`.** A full in-memory handshake against std's
own client: no shared code, std's X.509 and ECDSA judging our
Certificate and CertificateVerify — once over x25519, and once over
X25519MLKEM768, where std's own ML-KEM decapsulates our server's
ciphertext. The backend's ML-KEM is also pinned to std's directly: the
same seed gives the same encapsulation key, the same `m` the same
ciphertext and secret, and the hybrid's halves land in RFC 10024 §4's
order.

**Real OpenSSL** — `zig build interop`, genuine libssl over real
sockets. Six legs: `openssl s_client` against our server over a P-256
leaf, over a P-384 one, through a HelloRetryRequest asserted to have
happened rather than inferred from the group it landed on, and over
X25519MLKEM768; then our default client against `openssl s_server` over
ECDSA, landing on X25519MLKEM768 by both ends' account, and over RSA
against an `s_server` without the hybrid, landing on x25519 with no
retry. Both client legs exercise the `chain_verifier` seam. Application bytes cross in every
leg, because a handshake that completes but cannot carry traffic has
proven the easier half.

**BoGo** — `zig build bogo`, BoringSSL's hostile-peer runner at a pinned
commit, asking what we *refuse* and checking *which* alert we send. It
found three bugs on its first run: a client that never advertised
`psk_key_exchange_modes`, and so could never be given a ticket by a
conforming server; a mid-handshake alert that preceded D.4's
compatibility record; and a reachable assertion on flight size. Its
ledger is `bogo/config.json`, where every entry carries a reason and
`grep 'OPEN GAP'` is the count of what is actually open. docs/BOGO.md
carries the numbers and the queue.

**tlsfuzzer** (`zig build tlsfuzzer`), a Python client over tlslite-ng
driving our server, and **TLS-Anvil** (`zig build tlsanvil`), a corpus
derived from the RFCs rather than from any implementation, against the
same harness. Both hold a passing count against a floor, so a quiet
suppression stops the build. docs/TLSFUZZER.md, docs/TLSANVIL.md.

**Fuzzing.** Twelve targets over every parser, both state machines
over both transports, and QUIC's packet open,
asserting the one property that matters for a library whose assertions
are claims about *our* state: arbitrary peer bytes produce a value or an
error, never a panic. `zig build test-fuzz` runs each once over its
seeds, and that is what CI gates on.

The coverage-guided search runs too, nightly, and getting there took
routing around two bugs in the pinned toolchain rather than one. The
first was recorded here for a long time: 0.16.0's own test runner passes
the `*builtin.StackTrace` from `@errorReturnTrace()` to
`std.debug.writeStackTrace`, which takes a `*const debug.StackTrace` —
different types, and the wrong one of two similarly-named functions.
`std.debug.writeErrorReturnTrace` is the right one.
`fuzz/test_runner.zig` was Zig's file with that one word changed, used by
the `test-fuzz` step alone so a stale copy cost the search and never
the gates. 0.17's stock runner makes the right call, so the copy is
deleted and the search runs on Zig's own. The path only exists under
`--fuzz` because `std.testing.fuzz` fixes its callback at
`anyerror!void`, which is why `zig build test` never noticed and why
nothing outside the runner could route around it.

The second was never recorded because nothing had got far enough to hit
it: the coverage instrumentation `--fuzz` steers by comes from the LLVM
backend, and Debug on x86_64 Linux defaults to the self-hosted one. The
daemon then reads an empty PC table and panics on `pcs[1..]`. Hence
`use_llvm` on that suite — the same reason the `coverage` step sets it,
which is the note that made the second bug findable at all.

**RFC 9001 Appendix A**, reproduced the way RFC 8448 is: the Initial
keys, both protected Initial packets, the Retry tag and the ChaCha20
short-header packet, lifted from the RFC text by
`scripts/extract_rfc9001.py` and derived independently by the tests.
The QUIC server is also driven by a hand-rolled peer whose every secret
comes from the key schedule directly, so the order and value of what
the machine hands its transport are checked against §7.1, not against
the machine. Then the production QUIC client meets the production QUIC
server at every fragmentation from one octet up, through a retry, a
resumption from a ticket issued at the application level, and client
authentication, each level's bytes delivered only once the receiving
side holds that level's key — and every secret one side sends under is
the one the other receives under.

**In-tree scenarios**, where both production machines run end to end:
handshake, resumption, KeyUpdate in both directions with kTLS exports
agreeing across machines at every generation, the same pair driven
*through* a retry, and 0-RTT offered, accepted, declined, and replayed
against a strike register that refuses it. Driving a retry in-tree
needed `ServerHandshake.Config.groups` — with x25519 in the list the
server takes the share our client always sends and never retries, so
until the preference could be narrowed that path rested on BoGo alone.

Deliberately absent: a differential against ztls. It moves to zoxy's
engine swap, where the two run side by side and a disagreement is
diagnosable against a live proxy.

## §7 Testing stance

Three kinds of evidence, and anything new carries all three: replay
against an implementation sharing no code, a differential against a
second implementation for the inputs no trace covers, and negative-space
tests — tampered tags, skewed sequences, truncation at every prefix,
forbidden grammar. An oracle that only ever sees well-formed input is
measuring the easy half.
