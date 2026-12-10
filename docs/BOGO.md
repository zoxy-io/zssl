# BoGo — wired

BoGo is BoringSSL's adversarial TLS test runner: a Go program that plays
a deliberately hostile peer and drives an implementation through some
thousands of cases, most of which are things a correct stack must
*refuse*. It is the highest-value item on zssl's assurance ladder,
because every other oracle in the tree tests what we accept.

It now runs: `zig build bogo`.

```
bogo: 491 passed, 0 failed, 6397 declined by the shim (89), floor 491
bogo: PASS
```

Those three numbers are the honest statement of where the ladder stops,
and the rest of this file is what they mean.

## How it is wired

- **`bogo/shim.zig`** — the binary BoGo spawns per case. It connects to
  the runner on loopback, announces its `-shim-id` as a little-endian
  u64, and drives `ClientHandshake` or `ServerHandshake` over the socket
  (`ssl/test/PORTING.md` is the contract). Two things live there rather
  than in the library, on purpose: the **error → alert table**, because
  zssl returns errors and leaves the decision to alert with the embedder,
  and the **ticket store**, because sealing and age policy are the
  embedder's by design (DESIGN.md §1).
- **`bogo/run.zig`** — the gate. Fetches the pinned BoringSSL commit into
  `zig-out/bogo/` (blobless, by SHA, so a run is reproducible), builds
  `ssl/test/runner` once with `go test -c`, runs the corpus, and holds
  the result against a floor. Exit 0 passed, 1 failed, 2 could not run —
  the same convention as `zig build interop`, so a machine with no Go
  toolchain and no network gets a SKIP it can read.
- **`bogo/config.json`** — the shim configuration BoGo takes with
  `-shim-config`: an `ErrorMap` from BoringSSL's canonical error strings
  to zssl's error names, and `DisabledTests`, the suppression ledger.

Nothing is vendored. The pin is a commit hash in `bogo/run.zig`; moving
it means re-deriving the floor in the same commit.

## The three numbers

**491 passed.** Cases the runner ran end to end and we satisfied —
including the alert we sent, which BoGo checks by name. It was 462
until X25519MLKEM768 landed and the client's key shares became the
embedder's to name (finding 27), 454
until the server learned RFC 9001's extension well enough to refuse it
over TCP (finding 26), 424
until a review found the server role still declining two flags it could
answer (finding 24), 401 until client certificates landed (finding 23), 367 until §7.5's exporter
did (finding 21), 348 until the server's
signing preference could be narrowed (finding 20),
324 until the client could report and restrict its signature algorithms
(finding 19), and 278 until
the client could answer a HelloRetryRequest: a single-group client that
refused every retry structurally kept 26 patterns declined, and
un-declining them is where the 21 came from. The last seven are the
§4.4.1 retry binder (finding 13 below) — two that carry a PSK across a
retry, one per machine, and five malformed offers on a second hello
that could not be refused while the whole message was being ignored.

The per-machine split this paragraph used to give — 146 client, 132
server — is not restated here, because the gate does not compute one and
the log's names do not carry it reliably. A number nobody can re-derive
is a number that rots; `grep -c '^PASSED' zig-out/bogo/bogo.log` is the
one that can.

The server half's history is worth keeping even so, because each step
names a defect: it was
6 until RSA signing landed, 100 until secp256r1/secp384r1 did, 110 until
§9.2's `missing_extension` did, 111 until §5.4's inner-plaintext cap did,
113 until eight suppressions turned out to be describing bugs that were
already fixed, 121 until finding 8 was taken apart, 124 until §4.2.9's
psk_key_exchange_modes was enforced, 127 until §4.2's duplicate rule
did, 128 until §4.2.11's binder rules were told apart, and 131 until one
record could yield more than one event. The client
number was 121 until §4.2's unsupported_extension landed, 134 until
finding 4's flood ceilings did, 136 until finding 5 stopped refusing
`user_canceled`, 139 until that same duplicate rule, 140 until finding 6
split the close in two, 141 until finding 7 read the ticket's
extension block, and 143 until §4.6.3's update requests were coalesced, and
144 until one record could yield more than one event; see below.

**0 failed** is the gate. A case the runner runs and we cannot satisfy
either gets fixed or gets an entry in `DisabledTests` with a one-line
reason. There are no silent skips.

**6397 declined** — 81% of the corpus. The breakdown below was taken at
6490, before finding 26 un-declined 32 cases and finding 27 another 61;
it is kept as measured rather than re-derived from a guess. The shim exited 89, PORTING.md's
"unimplemented", and the runner counted the case without running it.
That number is large enough to be the first thing anyone asks about, so
here is what it is made of — counted two ways, because one of them
misleads on its own:

| Cases | Sole blocker | Declined because |
| ---: | ---: | --- |
| 2188 | 523 | DTLS or QUIC — no datagram record layer, and none planned |
| 636 | 45 | `-new-x509-credential` — multiple credentials with selection between them |
| 392 | 23 | OCSP stapling |
| 380 | 380 | compliance policies (`-fips-202205`, the two `-cnsa`, `-wpa-202304`) |
| 311 | 20 | `-new-rpk-credential` — raw public keys |
| 199 | 85 | `-accepted-peer-cert-types` |
| 188 | 107 | `-async` — BoringSSL's own callback model |
| 170 | 0 | `-new-psk-credential` — external PSKs |
| 168 | 44 | `-expect-verify-result` — X.509 validation, the embedder's by design |
| 167 | 56 | channel ID |
| 128 | 0 | a `-curves` set we cannot honour, or one without x25519 |
| 96 | 16 | ECH |
| 86 | 25 | a pre-1.3 bound named on the wire |
| 75 | 0 | `-verify-prefs` naming a scheme we do not hold |
| 59 | 0 | `-signing-prefs` on the client role |
| 27 | 0 | an RSA leaf — ECDSA signing only, by embedder policy |
| 1220 | — | the rest of the flag surface, one flag at a time |

Roughly 3700 of those — DTLS, QUIC, ECH, compliance policies, OCSP, raw
public keys, channel ID and X.509 validation — are scope decisions
written down in DESIGN.md §1 and will never come back.

**The second column is the one to plan against.** "Cases" counts what
the shim declined *first*, and that number is an upper bound which is
usually loose, because a case declined for one reason is very often
declined for three. "Sole blocker" counts the cases where that flag is
the only unsupported one in the whole argv — so it is what honouring the
flag would actually let run. The two columns disagree by a factor of
four overall (6490 against 1729), and by far more than that in
individual rows: `-new-psk-credential` heads 170 cases and is the sole
blocker for none of them.

`-curves` is the worked example of why this matters, and it cost a slice
to learn. This paragraph used to name it as one of the largest available
wins on the strength of a 105-case row; honouring it un-declined
**eleven**, every one a TLS 1.0/1.1/1.2 conversation we have to decline
anyway. The other 94 hit a second unimplemented flag immediately behind
the first. The sole-blocker column exists so that mistake cannot be made
from this table again.

Both columns come from the same place and can be re-derived. The runner
does not surface the shim's stderr, so the reasons are not in
`bogo.log`; point `-shim-path` at a two-line wrapper that tees stderr to
a file and re-run the corpus, and every decline comes back with the argv
that produced it. Finding 25 is what that first produced, and the
"largest source of 89s" claim it demolished is the reason to prefer a
measurement here over a plausible sentence.

Read either column as cases that would *run*, not cases that would pass.
Roughly two thirds of them are algorithms or versions we do not hold, so
they expect a refusal, and BoGo grades refusals by alert name — finding
8 is what that costs when we disagree, and findings 19 and 25 are what
it costs when we do not.

The eleven `-curves` cases are worth keeping in mind for a second
reason: `-curves` was the *only* thing declining them. The runner sets
its `MaxVersion` on its own `Config` rather than passing the shim a
`-max-version` flag, so nothing on the wire tells the shim those cases
are pre-1.3 — they were being excluded by accident, and their RSA twins
had been on the ledger by name all along.

Each decline names its flag on stderr, so a case that later turns into a
failure says which flag it stumbled on rather than leaving it to
bisection.

### Both halves are covered, and one of them nearly was not

The first wiring of this gate passed 133 cases, of which **6** drove the
server. The cause was structural rather than an oversight in the shim:
BoGo gives every server case an RSA leaf unless the case says otherwise,
and zssl signed ECDSA only, so 357 server cases died inside
`Credentials.load` before a byte reached the state machine. The gate
adversarially tested the client half and almost nothing else — the
opposite of where a terminating proxy's risk sits.

RSA-PSS signing (DESIGN.md §1) closed that, and the server count went
from 6 to 100; secp256r1 and secp384r1 key exchange took it to 110, and
every TLS 1.3 case BoGo has for those curves — the valid shares, the
compressed ones, the points off the curve, the truncated and padded ones
— now passes. The residue those two curves left behind is 37 cases, and
all 37 are pre-1.3. It is worth being precise about what the fix bought:
every server-side finding below — both version-tolerance bugs, the PSK
binder counting, the ClientHello parse strictness — was invisible until
the server half could run at all. A gate that covers one half of a
library reads exactly like a gate that covers both.

## What BoGo found on its first run

Three bugs, fixed in this slice:

1. **`ClientHandshake` never sent `psk_key_exchange_modes`** unless it
   was already resuming. §4.6.1 lets a server issue a NewSessionTicket
   only to a client that has advertised a mode it can resume under, so no
   conforming server would ever give our client a ticket — client-side
   resumption worked against zssl's own server and nothing else. The
   in-tree resumption tests could not see it: both ends were ours.
2. **A mid-handshake alert went out ahead of D.4's dummy
   ChangeCipherSpec.** A peer in compatibility mode is waiting for that
   record before the client's first *protected* one, which is the
   Finished flight on a handshake that completes and the alert on one
   that does not; without it the peer reads the alert as the CCS.
   `sendAlert` now leads with it.
3. **A reachable assertion**: `buildFlightPlaintext` asserted a full
   flight was at least 500 bytes, which a legitimately small ECDSA leaf
   falsifies. The floor is now the encoded chain's own size.

Twelve more were open, and every one that was a defect is now fixed: 1,
2, 3, 4, 5, 6, 7, 9, 10 and 12. Five findings still carry ledger
entries, 22 suppressed cases between them — 9 under finding 23, 5 under
10, 5 under 19, 2 under 8, 1 under 11 — and **none of them is an OPEN
GAP**.
Finding 8 is two divergences we intend to keep and 19 is five more, 11 is
a documented non-defect, and finding 10's remaining 5 are a scope
decision filed under its number, which is why findings marked fixed still
have entries against them.
`grep 'OPEN GAP' bogo/config.json` returns nothing, which is the whole
point of reserving that phrase for defects.
All twelve keep their numbers rather than being renumbered, because the
ledger cites them by number.

Those 44 are what survived being *measured*. Every OPEN GAP entry was
lifted at once and the corpus run in full: 8 of the 52 passed outright,
all of them under finding 8, none of them a regression anywhere else.
The got-versus-want the runner printed for the other 44 is what the
descriptions below now say, rather than what anyone inferred from a case
name.

1. **FIXED — only one post-handshake message per record**, and — a
   second defect this entry was hiding — one KeyUpdate answered per
   request rather than per run of them. Four cases, of which three were
   the first and one was never it.

   **FIXED.** `handlePostHandshake` refused a non-empty assembler, so
   two NewSessionTickets in one record — or a ticket packed with a
   KeyUpdate, which both Go and OpenSSL emit — was `UnexpectedMessage`.
   Legal, common, and refused.

   The event surface grew a way to say "there is more": `drain` returns
   the next event from a record `handleRecord` already took, and null
   once none remain. At the time both roles could also answer `.none`,
   an event meaning "this advanced nothing", and the two were kept
   apart deliberately — see the mistake below. `.none` is gone now:
   `handleRecord` returns `?Event` too, `nextPostHandshake` skips the
   messages that resolve to nothing, and null still comes only from the
   assembler, so the distinction the mistake needed is preserved without
   a member for it. The loop is `while (event) |ready| : (event = try
   drain(&out))`.

   Two things fell out of building it, and both are the same mistake in
   different clothes — inferring "no more messages" from something other
   than the assembler.

   The first was mine and the review caught it. `drain` on the client
   collapsed `.none` into null, and `.none` is what a KeyUpdate carrying
   update_not_requested produces after being *consumed*. A peer packing
   `[ticket, KeyUpdate, ticket]` therefore got its second ticket
   stranded, and the next `handleRecord` blamed the embedder for it with
   `EventsPending` — a guard meant for embedder error, reachable from
   the wire. Null now comes only from `assembler.next()` having nothing,
   and both roles share one dispatch so neither can drift. That is still
   the rule after `.none` was removed: the silent message is skipped,
   never returned as the end of the run. `client_server_test` walks that
   exact packing and counts both tickets.

   The second is why that guard exists at all. `Assembler.push` appends
   *after* pending bytes, so an embedder that never drains does not lose
   the extra message: it takes it one record late, against receive keys
   the peer has already rotated past, and the symptom is
   `AuthenticationFailed` on a record that is perfectly good.
   `hasComplete` tells a waiting message from an arriving one — `empty`
   cannot — so `handleRecord` can say `EventsPending` instead.

   `Shutdown-Shim-KeyUpdate-TLS-Sync-PackHandshake` joined this finding
   when finding 6 made the shim read after its own close_notify instead
   of returning: it had been passing because nothing looked at it. Its
   `-TLS-Sync` and `-SplitHandshakeRecords` siblings kept passing
   throughout, which is what isolated the cause to packing rather than
   to the shutdown path.

   **FIXED — `KeyUpdate-Requested` was not this gap at all**, and only
   running it said so: our stderr was empty, because we never errored,
   and the *runner* refused a KeyUpdate we had sent. §4.6.3 ties the
   obligation to the next application record — "the receiver MUST send a
   KeyUpdate of its own ... prior to sending its next Application Data
   record" — rather than to each request, so one answer discharges a
   whole run of requests arriving with no application data between them.
   We answered all five, and the runner says in as many words that "the
   shim should respond only once". `session_keys.zig` tracks whether our
   answer still precedes what we send next; `sealApplicationData` is now
   the one way to send application data, so the flag cannot be left
   behind by a caller who forgot it. The early return happens before any
   rotation, because rotating our transmit side without telling the peer
   would desynchronise the keys the message exists to agree on.
2. **FIXED — the client accepted extensions it never offered.**
   `checkEncryptedExtensions` looked at ALPN and skipped everything
   else, so a server could hand our client any extension it liked and we
   took it. §4.2 makes that `unsupported_extension`, and it is the half
   of the library zoxy uses to originate.

   The fix is an allow-list rather than a deny-list: of everything zssl
   offers, only `server_name`, `supported_groups` and ALPN are legal in
   EncryptedExtensions, so `key_share` — offered in our ClientHello but
   belonging to ServerHello — is as unsolicited there as an extension we
   never sent. On the Certificate message the leaf's extension block must
   be empty, because zssl requests neither status_request nor SCT;
   intermediates stay ignored, which §4.4.2 asks for and BoGo checks
   both ways.

   Two orderings turned out to be load-bearing, and both were found by
   running the cases rather than reading them. A `server_name` ack is
   parsed before its solicitation is checked, because
   `ExtensionTrailingData-ServerName-Client` wants `decode_error` for a
   malformed ack while `UnsolicitedServerNameAck` wants
   `unsupported_extension` for a well-formed one — check solicitation
   first and the former silently becomes the latter. And an ALPN
   selection when we offered no ALPN is the *extension* being
   unsolicited, not a bad choice inside one, so it stops being
   `illegal_parameter`.

   `captureLeaf` also had to stop turning the refusal into
   `BadCertificate`: an unsolicited extension says nothing about the
   certificate, which may be perfectly good.
3. **FIXED — no §5.4 cap on the inner plaintext *before* padding is
   stripped.** `Protector.open` bounded the content it handed back —
   `content_bytes > plaintext_bytes_max` has been a `record_overflow`
   from the start — but never checked the inner plaintext it was *handed*
   against `record.inner_plaintext_bytes_max` (§5.4's 2^14+1), which is
   why that constant sat defined and unused. So
   `LargePlaintext-TLS13-Padded-16384-1` and `-8193-8192`, both 16386
   inner bytes, were accepted where §5.4 says record_overflow. One line
   in `open`, checked on the framed length before any AEAD work, and both
   cases now pass.

   Worth keeping as a lesson about findings rather than deleting. This
   read "content past 2^14 getting through once padding is stripped"
   until it was measured — which is the half that *was* checked. The case
   numbers were right and the diagnosis was not, so for four slices
   nobody could act on it, and DESIGN.md §5 described a cap the code did
   not have. A finding is a measurement or it is a guess with a case
   number attached.
4. **FIXED — no bound on empty application records or on KeyUpdates**
   within a session. Both are the same attack: a record that is legal,
   costs a decryption, and returns nothing an embedder can act on. §5.1
   permits an empty application_data record and §4.6.3 puts no limit on
   how many KeyUpdates a peer may send, so nothing in RFC 8446 caps
   either and the limit is policy. `src/flood.zig` now holds both, at
   BoringSSL's numbers because BoGo is what measures them: 32
   consecutive of either, the 33rd ends the connection with
   unexpected_message.

   *Consecutive* is the whole of it, and the two counters reset on
   different things. Any record carrying content clears the empty-record
   count, because a byte arrived at all. Only *application* bytes clear
   the KeyUpdate count, because a KeyUpdate answered by a KeyUpdate is
   still no progress — which is also why an empty application record
   does not clear it. A peer interleaving real traffic never approaches
   either ceiling, and a long-lived connection may legitimately send far
   more than 32 KeyUpdates in total.

   The pre-existing `rotations_max` (1 << 16) was not this limit and is
   not a substitute for it: it is our own generation budget, reachable
   only by rotating legitimately tens of thousands of times. It was
   called `TooManyKeyUpdates`, which is what made the two look like one
   thing, and is now `RotationsExhausted` — named for the budget, beside
   `SequenceExhausted`, and still an internal_error rather than a
   verdict about the peer. `TooManyKeyUpdates` now means what BoringSSL's
   `:TOO_MANY_KEY_UPDATES:` means.

   One case moved that was not the finding. `TooManyChangeCipherSpec-`
   `{Server,Client}-TLS13` expects `:TOO_MANY_EMPTY_FRAGMENTS:`, because
   BoringSSL counts the handshake's dummy ChangeCipherSpec records into
   the same counter. zssl does not reach that counter: `ccs_seen_max` is
   2, so the stricter §5 window rule fires first and answers
   `UnexpectedMessage`. Same alert on the wire, different error name, so
   the ErrorMap carries both — which is what that table is for, and the
   reason those two cases are not silently re-suppressed.
5. **FIXED — every non-close_notify alert was fatal**, including the
   warning-level `user_canceled` that §6.1 leaves legal and that JDK 11
   sends in the wild. TLS 1.3 meant to remove warning alerts and left
   `user_canceled` defined without saying how to handle it; ignoring it
   is what BoringSSL, NSS and OpenSSL all do, so refusing it broke real
   peers rather than hostile ones. `alert.disposition` now sorts an
   alert four ways — close, ignore, refuse, fatal — in one place,
   because both handshakes were deciding it with the same nine lines.

   Ignoring is not free, so it is bounded like the other two ceilings:
   `warning_alerts_max` is 4, BoringSSL's `kMaxWarningAlerts`, which is
   where `SendUserCanceledAlerts-TLS13` (4 alerts, must pass) and
   `-TooMany-TLS13` (5, must fail) sit either side of the line. Any
   *other* warning-level alert is `BadAlert` and §6.2's decode_error,
   which is `SendWarningAlerts-TLS13`. It is a new error rather than
   `MalformedAlert` because the alert is well-formed: we understand it
   and decline it, which is a different sentence.

   Finding 4's guard had a bug this exposed, fixed here. `observeRecord`
   treated any record carrying content as progress, and an alert carries
   two bytes — so a peer alternating four warning alerts with a fifth
   would have refilled its own budget forever and the ceiling would have
   bounded nothing. BoringSSL avoids this by returning from
   `ssl_process_alert` before its reset runs, which reads like an
   accident of control flow and is load-bearing. An alert is never
   progress; a test pins it for all three counters.
6. **FIXED — a close_notify retired the machine**, so an embedder could
   not answer it with one of its own. §6.1 closes one direction at a
   time and zssl modelled a close as ending the session, which is one
   state where the protocol has two.

   Both halves were broken by the same missing distinction. After the
   *peer's* close_notify an embedder could not reply with its own —
   `sendClose` asserted `.connected`, so answering was an abort rather
   than an error. After *our* close_notify we stopped reading, so a
   stream that simply stopped could not be told from one that closed
   cleanly, which is the difference between a shutdown and a truncation
   attack.

   `.closed` is now three states: `close_sent`, `close_received`, and
   `closed` for both. Every entry point asks `writable()` or
   `readable()` instead of comparing against `.connected`, which is
   where the old model kept leaking — the §5 ChangeCipherSpec window,
   the protected-record guard, and the application_data branch each had
   their own `== .connected` and each meant something slightly
   different by it. One of those was still wrong after the first pass,
   and the scenario test caught it: a peer is entitled to keep sending
   application data until it closes its own direction.

   One thing §6.1 forbids that the new states make reachable: a
   KeyUpdate asking for one back, arriving after our close_notify.
   Nothing goes out after that alert, so the response is dropped while
   the receive side still rotates — which is what lets us read on to
   the peer's close.

   `bogo/shim.zig` grew the other half. It used to send close_notify
   and return, so `-check-close-notify` was never consulted and those
   cases passed vacuously; it now reads on until the peer closes.
   Getting that right needed both shapes of "the peer went away": a
   clean end of stream, and a reset, which is what a peer that closes
   without draining actually produces.

   Two ErrorMap entries carry the verdicts, because BoGo names them in
   BoringSSL's vocabulary. `Unexpected SSL_shutdown result: -1 != 1` is
   our `NoCloseNotify`, and `:SSLV3_ALERT_DECOMPRESSION_FAILURE:` is our
   `PeerAlert` — which is worth noticing as a limit rather than a
   translation: zssl reported *that* the peer sent a fatal alert and
   never *which*, so an embedder needing the description did not have
   it. Finding 17 closed that, and the mapping named here is exact now.
7. **FIXED — NewSessionTicket extension bodies were not checked** for a
   minimal encoding. §4.6.1's `extensions` block was read as a length
   and skipped, which is not the same as ignoring it: zssl acts on none
   of these extensions, but an extension whose body does not parse is a
   malformed message whether or not its meaning would have changed
   anything. The block is walked now, and each extension with a grammar
   we know is held to it. An unknown one stays opaque — there is nothing
   to check it against, and BoGo's `UnknownTicketFlags` cases say so.

   `tls_flags` (draft-ietf-tls-tlsflags, extension 62) is the one with a
   grammar: `flags<1..255>`, one bit per flag, minimally encoded. The
   two refusals answer differently, which is the part worth measuring
   rather than assuming. An empty or over-long list is framing that does
   not parse — §6.2's decode_error, `TLS13-Client-EmptyTicketFlags`. A
   list that parses and then ends in a zero byte is well framed and says
   something the grammar forbids, so it is an illegal parameter rather
   than a decode failure: `TLS13-Client-NonminimalTicketFlags`, and the
   new `NonMinimalEncoding` carries it.

   §4.2's duplicate rule applies to this block like any other, so
   finding 9's pre-pass runs here too — a fourth extension block, and
   the reason that check went into `wire` rather than into a parser.
8. **Two alert choices we mean to keep**, down from 19. What was here
   was never one finding, and the label cost four slices:

   - `GarbageCertificate-Client-TLS13` was **a remote panic**, not a
     description. `std.crypto.Certificate.parse` computes where one
     element starts from where the last ended and reads there without a
     bounds check, so seven bytes of garbage from a peer aborted the
     process — in ReleaseSafe, which is what release builds ship, and
     `catch` cannot answer a safety panic. `src/der_bounds.zig` walks the
     framing first and refuses anything std could step off the end of.
   - `ALPNServer-EmptyProtocolName` was **accepted outright**. The
     server stopped at the first protocol it liked, so a list whose later
     entries were malformed passed whenever an earlier one matched. ALPN
     framing is now validated where the ClientHello is parsed, which is
     not a question the server's configuration gets to answer.
   - `NoSupportedCurves-TLS13` was **the other half of §9.2**. A hello
     offering no PSK can only be attempting (EC)DHE, so a missing
     `supported_groups` is the same abort as a missing `key_share`.
   - Four were **the wrong error, not the wrong alert**: trailing bytes
     after EncryptedExtensions, a Certificate, or a CertificateVerify are
     a framing fault, and so is a NewSessionTicket with an empty ticket.
     Those answered `bad_certificate`, `decrypt_error` and
     `unexpected_message` — verdicts about the thing being framed rather
     than about the framing. `MalformedMessage` and
     `MalformedCertificate` now carry them, and §6.2's decode_error is
     what goes on the wire.
   - Two were **ordering**: a run of noise is answered as "not a TLS
     record" before "not a content type I know", which is what
     `record.zig`'s own comment already said the major-byte check was
     for; and an unrecognised *inner* content type is now
     `UnknownContentType` rather than the catch-all for a record that
     never yielded a type at all.

   The two that remain are genuine disagreements, and we keep our
   answer. Their ledger entries read "KEEP" rather than "OPEN GAP",
   because nothing here is unfixed: both cases refuse the input exactly
   as BoGo wants, and only the alert description differs. Reserving
   "OPEN GAP" for defects is what lets `grep 'OPEN GAP'` be the count of
   what is actually open.

   - `SendBogusAlertType` sends an alert whose level byte is 0x42. We
     answer decode_error, BoringSSL illegal_parameter. Neither is
     mandated, and the first draft of this entry overstated it: TLS 1.3
     declares `AlertLevel` an open enum — `{ warning(1), fatal(2), (255) }`
     — and deprecates the field outright, so "out of range" is not the
     clean argument it looked like. What we keep is the refusal: an
     unrecognised level is a field we cannot interpret, and §6.2's
     decode_error is the closest description of that. Ignoring the byte
     entirely, which §6 arguably licenses, would be the other defensible
     answer and is not the one BoGo wants either.
   - `UnencryptedEncryptedExtensions` sends EncryptedExtensions as a
     plaintext handshake record. We answer unexpected_message, BoringSSL
     bad_record_mac because it attempts decryption. §5.2 gives protected
     records content_type application_data, so a handshake-typed record
     there is a message at the wrong moment, and we would rather not run
     peer bytes through the AEAD when the record's own type says it is
     not protected.

   The lesson stands and is now paid for: an alert the peer cannot read,
   a panic, a missing check and a misclassified error all look identical
   from outside — the runner just says the description differs. Nothing
   is filed here without the got-versus-want quoted beside it.
9. **FIXED — a duplicate extension in the peer's hello was accepted**
   rather than refused, on both sides. §4.2 is one sentence: "There MUST
   NOT be more than one extension of the same type in a given extension
   block." The one-line description hid two different bugs, and only
   running the cases separated them.

   Server side, we accepted the hello outright. The parser policed
   duplicates through a `trackedBit` bitset covering the eight
   extensions it understood, and a comment reasoned that "a duplicate we
   would ignore anyway is not this parser's fight" — which sounds right
   and is not what §4.2 says. BoGo duplicates type `0xffff` precisely
   because nobody recognises it. The rule is about the block being well
   formed, not about what its contents mean, so every type is tracked
   now and the bitset is gone.

   Client side, we answered unsupported_extension where §6.2 wants
   decode_error. The check was folded into the parse loop, and the loop
   refuses the first extension it does not recognise — so it returned on
   the first `0xffff` and never reached the second. BoGo places the pair
   first and last in the block for exactly this reason. The rule is now
   a pre-pass over the whole block before any of it is acted on, which
   is also how BoringSSL does it (`checkDuplicateExtensions`), and it
   covers all three blocks zssl reads: ClientHello, ServerHello and
   EncryptedExtensions.

   The ordering lesson is finding 2's, again: a verdict about framing
   has to be reached before a verdict about content, or the second
   silently answers for the first.
10. **FIXED — a PSK offer whose binder list does not match its identity
    list**, 3 of the 8 cases; the other 5 were never this finding and
    now say so.

    All three drew `decode_error` out of one `MalformedExtension`. The
    fix is that §4.2.11 describes three different faults, which now
    answer differently:

    - the two lists both parse and disagree on their length —
      `Resume-Server-ExtraPSKBinder` has a binder too many,
      `-ExtraIdentityNoBinder` an identity too many. Nothing is
      malformed; the hello contradicts itself, which is
      illegal_parameter and the new `BinderCountMismatch`;
    - a binder whose length is not an HMAC output's
      (`-BinderWrongLength`). It cannot be the right MAC for any
      transcript, so it does not *validate* rather than does not
      *parse*: §4.2.11.2's decrypt_error, and the new `BadBinder`;
    - no binder list at all (`-NoPSKBinder`). §4.2.11 writes
      `binders<33..2^16-1>`, so an empty section is framing that does
      not parse, and `MalformedExtension` still answers it.

    That third one is why this took three passes. The first fix checked
    the full 33-byte floor on the section, which is what the grammar
    says — and swallowed `-BinderWrongLength`, because a short binder
    makes the section short too. The floor here has to be emptiness
    alone, with each entry's own length left to the loop that reads it.
    A grammar transcribed correctly can still be checked in the wrong
    place, and `-NoPSKBinder` was passing before this slice, so getting
    it wrong was a regression rather than a miss.

    The other 5 are the `-SecondBinder` variants, and at the time they
    were not a defect: that suffix forces a HelloRetryRequest
    (`resumption_tests.go`, "Force a HelloRetryRequest by predicting an
    empty curve list"), so the corrupt binder rides the *second*
    ClientHello, and `selectPsk` ignored PSK offers on a retry hello on
    purpose — the binder there hashes the §4.4.1 surgery transcript,
    which zssl did not carry. Their entries said "they move again if the
    HRR+PSK path is ever carried", and finding 13 carried it: all five
    now reach the checks above and pass, and their ledger entries are
    gone rather than restated. Three faults told apart is worth nothing
    on a message that is never read.

    Recorded because the first reading of this was wrong in the
    instructive way: the runner says `didResume is false, but we expected
    the opposite`, which looks like an offer we neither resumed nor
    refused, and is in fact one we declined by written policy. A symptom
    is not a cause even when the symptom is precise.
11. **NOT A DEFECT — a resumed session accepted under a suite the
    ClientHello did not offer.** Read the runner's own comment before
    acting on this one, which is what took two attempts:

        In TLS 1.3, clients may advertise a cipher list which does not
        include the selected cipher. Test that we tolerate this. Servers
        may resume at another cipher if the PRF matches and are not doing
        0-RTT, but BoringSSL will always decline.

    `Resume-Server-UnofferedCipher-TLS13` offers AES-128-GCM-SHA256 for a
    ChaCha20-SHA256 ticket. The PRF matches, so resuming is permitted and
    `expectResumeRejected` encodes BoringSSL's policy rather than a
    requirement. Its sibling `TLS13-NoTicket-NoAccept` was ours but not
    the library's: `SSL_OP_NO_TICKET` means the server must not *accept*
    a ticket either, and the shim was using the flag only to skip minting
    one. Fixed there.
12. **FIXED — `psk_key_exchange_modes` was not consulted**, in both
    directions.

    Outbound, §4.2.9: servers "SHOULD NOT send NewSessionTicket with
    tickets that are not compatible with the advertised modes", and zssl
    minted one for anybody. `sendNewSessionTicket` now refuses with
    `TicketNotPermitted` — before the `errdefer` that fails the machine,
    because ticketing a client that must ignore the ticket is the
    embedder's policy mistake and not a broken connection.
    `ticketPermitted` is the question to ask instead, and both harnesses
    now ask it.

    The rule is deliberately narrow: false only when the hello advertised
    modes and left ours out of them. A hello advertising *none* has
    nothing for a ticket to be incompatible with, and the first version
    of this fix refused those too — which broke ten of tlsfuzzer's
    `connection-abort` conversations, all waiting on a ticket their hello
    never asked about. They are legitimate clients, and the RFC's wording
    is about compatibility rather than about permission.

    Inbound, §4.2.9 and §9.2: "In order to use PSKs, clients MUST also
    send a psk_key_exchange_modes extension". An offer arriving without
    one was answered with a full handshake — a malformed offer hidden
    behind a working connection — and is now missing_extension.

13. **FIXED — a PSK could not cross a HelloRetryRequest**, in either
    direction, and the second ClientHello's own rule was missing with
    it. Seven cases: two declined together because they are one scope
    cut seen from two ends, and five that finding 10 had parked against
    this one being fixed.

    §4.2.11.2 computes the binder over
    `Transcript-Hash(Truncate(ClientHello))`, and on a *second* hello
    that transcript is not the hello: §4.4.1 has replaced CH1 with a
    synthetic `message_hash` message and put the HelloRetryRequest
    behind it, so the hash covers three things and the truncation is
    only the last. Both halves hashed the truncation alone, so neither
    could carry a PSK across a retry — the client dropped its offer
    (`CurveID-Resume-Client-TLS13`) and the server ignored one
    (`Resume-Server-OmitAllPSKsOnSecondClientHello`).

    The surgery already existed on both machines, for the handshake
    transcript. What was missing was a way to read that transcript with
    a *non-message* on the end, which is what the truncated hello is —
    its length header still counts the bytes that were cut, so
    `Transcript.update` rejects it, and rightly. `Transcript.hashWith`
    is that read: the prefix is asked for rather than rebuilt, so the
    two sides cannot disagree about what CH1 hashed to.

    Fixing the server exposed the rule underneath.
    `Resume-Server-OmitAllPSKsOnSecondClientHello` is not about binders
    at all — the client simply *omits* the extension on CH2 — and it
    wants `missing_extension`. §4.1.2 is why: after a retry the client
    "MUST send the same ClientHello without modification, except as
    follows", and that list permits updating a `pre_shared_key`, never
    dropping it. The server now remembers whether CH1 carried one,
    because CH1's bytes are gone by the time CH2 arrives.

    Two orderings turned out to be load-bearing, both for the same
    reason — the binder is checked against a transcript keyed to a
    suite. On the server, §4.1.4's "the retry keeps the suite" check
    moved *ahead* of the PSK, or a CH2 that changed the suite would have
    its binder verified under one hash against a ladder built for
    another. On the client, the binder is patched before the transcript
    absorbs CH2, because the binder is part of the message it absorbs.

    The client also learned when *not* to carry the offer: §4.2.11's
    "SHOULD NOT offer any pre-shared keys associated with a hash other
    than that of the selected cipher suite". A ticket's PSK is a hash
    long by §4.6.1's derivation, so its length is its hash, and a retry
    naming a suite that hashes to another length leaves it behind.
    `psk_offered` — what the hello on the wire actually carries — is now
    what gates accepting a `selected_identity`, rather than what the
    config holds; those were the same question until a retry could
    change the hello, and telling them apart is what keeps a server from
    naming an identity we never sent.

    The five extra cases are finding 10's `-SecondBinder` variants, and
    they came for free in the way that says the scope cut was hiding
    something: a malformed binder on CH2 — one too many, one too few,
    the wrong length, none at all — used to be *ignored* along with the
    message carrying it, so three carefully distinguished faults met a
    hello nobody read. They now reach the same checks their first-hello
    twins do.

14. **FIXED — early data we declined was mistaken for ciphertext.** Four
    cases, and a blanket ledger reason that was covering three more it
    had no business covering.

    §4.2.10 lets a client send 0-RTT data immediately behind its
    ClientHello. zssl never accepts it — DESIGN.md §1 puts acceptance
    out permanently, on §8 grounds — but *declining* is not a decision
    we get to make in time:
    the client learns of it only when our flight arrives, so the records
    are already on the wire. "The server ... MUST skip past" them, and
    we were opening them instead, answering a decryption failure for a
    fault the peer did not commit.

    Skipping by content type is the obvious fix and it is wrong, which
    cost a round of debugging: an encrypted handshake record is
    `application_data` on the wire too, so a server that discards by
    type discards the client's Finished and wedges. §4.2.10 says how
    instead — "trial decryption ... to find the first non-0-RTT message"
    — and that is two rules, not one:

    - before our flight there is no receive key at all, so every
      protected record in that window is early data and nothing else
      could be. That is the HelloRetryRequest gap, where the client is
      sending data at a server that has not keyed yet;
    - after it, a record that will not open is early data and a record
      that opens ends the search. The window shuts on the first success,
      which is what makes `SkipEarlyData-Interleaved-TLS13` — early data
      wedged into the gap between two fragments of the Finished — a
      decryption failure rather than a discard.

    The ceiling is BoringSSL's `kMaxEarlyDataSkipped` and so is the
    reason for having one; what it counts is not. They add the bytes
    consumed from the stream, header included, and we add the record's
    payload, which is what §4.2.10 measures early data in. Both refuse
    BoGo's 2^14+1; only ours admits the client that sends exactly 2^14,
    and tlsfuzzer's `test-tls13-0rtt-garbage` is written around that
    client. Five bytes a record decided a whole script.

    That script is now the 22nd, at eight of its nine conversations —
    the ninth wants a downgrade to TLS 1.2 and is excluded by name.

    Counting payload alone left a hole the review found, and it is worth
    recording because the fix is the whole reason the ceiling exists.
    §5.1 lets an application_data record carry nothing, so a peer paying
    only for headers spent none of the budget and could hold the window
    open indefinitely at five bytes a turn — the exact attack the
    ceiling is quoted as preventing, reintroduced by the accounting
    chosen to satisfy a test. Every skipped record now costs a byte at
    minimum, which is why flood.zig counts empty records too.

    What the blanket reason was hiding is the part worth keeping. Three
    cases were declined as "0-RTT: deferred pending a replay analysis"
    and not one of them is blocked on that decision:
    `SkipEarlyData-SecondClientHelloEarlyData-TLS13` is a §4.1.2
    argument we now win one message earlier than BoringSSL does and is
    marked KEEP; `TLS13-DuplicateTicketEarlyDataSupport` is a duplicate
    extension we already refuse, differing only in the alert, and is
    finding 15; and `SkipEarlyData-HRR-FatalAlert-TLS13` is about how
    the shim ends a connection after a peer's alert, and is finding 16.
    A reason that
    covers a family stops being read case by case, which is exactly when
    it starts covering things it does not describe.

15. **A duplicate extension earns one alert, not two.**
    `TLS13-DuplicateTicketEarlyDataSupport` sends a NewSessionTicket
    carrying `early_data` twice and wants illegal_parameter; we answer
    decode_error, and mean to.

    We refuse the ticket — the error is `DuplicateExtension`, which is
    what the case maps `:DUPLICATE_EXTENSION:` to — so the whole
    disagreement is one alert on one case.

    §4.2 is a single sentence covering "a given extension block" and
    names no alert for breaking it. §6.2 admits both readings: it is
    decode_error if "there MUST NOT be more than one" is part of the
    block's syntax, and illegal_parameter if it is a message that
    "conform[s] to the formal protocol syntax but [is] otherwise
    incorrect". The RFC does not decide it, so an implementation does.

    Ours is decided by a constraint the RFC does not have: zssl returns
    errors and leaves alerting to the embedder. One rule, enforced by
    one pre-pass over every block we read (finding 9), is one error —
    and an error is the whole of what the library says. Answering two
    alerts would mean carrying two error names for one sentence of §4.2,
    which is API surface bought for a single case, and it would put
    "which message was it in?" into an embedder's alert table.

    BoringSSL's split is not principled either, and reading it is what
    settled this. A duplicate in a ClientHello or ServerHello fails
    inside `tls1_check_duplicate_extensions` during the parse, which
    reports `SSL_R_CLIENTHELLO_PARSE_FAILED` and sends decode_error; a
    duplicate anywhere else fails in `ssl_parse_extensions`
    (`ssl/handshake.cc`), which sets `SSL_AD_ILLEGAL_PARAMETER` under
    the comment "Duplicate ext_types are forbidden". Same violation, two
    answers, chosen by which function happened to catch it. Their own
    corpus asks for both — decode_error in
    `DuplicateExtensionClient-TLS-TLS13` and `-Server-`,
    illegal_parameter here — and we satisfy the two and not the one,
    which is a majority worth naming honestly rather than leaning on: it
    is two against one.

16. **FIXED — the shim waited for a peer that had already given up.**
    `SkipEarlyData-HRR-FatalAlert-TLS13` sends a ClientHello, then a
    fatal handshake_failure, then early data. The library read the alert
    and answered `PeerAlert`, which is right and was right all along.
    The shim then hung, and the case failed on the runner's read
    deadline rather than on anything either side did.

    `Pump.abort` drained the socket before closing whether or not it had
    written an alert. Draining is what makes the close a FIN rather than
    a reset, so that a peer can actually read the alert we just sent —
    and with no alert written there is nothing for it to protect. That
    is the whole justification, and it covers every error reaching the
    branch: a ceiling of our own like `TooManyRecords` gets there too,
    with the peer still mid-send, and an unannounced close is the right
    answer there as well.

    Where it *was* the peer that had stopped, draining did active harm.
    It had sent a fatal alert and was waiting for us to close; we were
    waiting to read; the drain blocked until the other side's deadline
    fired. Two ends waiting to read.

    Worth recording because of where the bug was: not in the library,
    which returned the error the case wanted, but in the embedder's
    error path. `tlsfuzzer/server.zig` — the same mapping written later
    and kept separate on purpose — already had it right
    (`alertFor(err) orelse return err`). The separation that stops two
    harnesses from agreeing by sharing code also let one of them keep a
    fault the other had fixed, and only a case that exercised the exact
    ordering found it.

    `:SSLV3_ALERT_HANDSHAKE_FAILURE:` also needed an `ErrorMap` entry.
    zssl's `PeerAlert` does not carry which alert arrived, so the map
    already points several of BoringSSL's alert-specific errors at it;
    this is one more of the same, not a new kind of imprecision
    (finding 6 records the limitation).

    Reviewing this turned up an asymmetry beside it, since closed. The
    shim's `linger` drained and left the FIN to the connection's own
    `defer close`, while `tlsfuzzer/server.zig`'s `drainBeforeClose`
    half-closes with `shutdown(.send)` *first* — which that harness
    needed for a real race, a peer waiting to see our FIN before sending
    its trailing bytes (docs/TLSFUZZER.md). Draining alone is only half
    an answer: it stops our close from resetting the peer, but a peer
    waiting on our FIN waits as long as we are willing to read. The TCP
    is the same for both harnesses and they had no business differing
    about it, so `linger` half-closes now too.

    No case moved — BoGo has not shaped one that needs it, which is why
    the difference survived this long. It is fixed on the argument
    rather than on a red run, and that is the honest description: the
    other harness had already paid for this lesson.

17. **FIXED — `PeerAlert` never said which alert**, and a case had been
    passing on that.

    zssl reports that the peer sent a fatal alert and, until now, never
    which one: a Zig error carries no payload, so an embedder that
    wanted to log or re-map the peer's refusal had nothing to read.
    Finding 6 recorded that as a limit five findings ago. Both machines
    now keep the description byte in `peer_alert` — the wire value, not
    an `alert.Description`, because §6 lets a peer send any byte and
    this library names only the ones it uses.

    The ErrorMap is where it showed. Three of BoringSSL's
    alert-specific errors pointed at a bare `zssl:PeerAlert`, so a case
    expecting record_overflow was satisfied by *any* fatal alert. The
    shim now prints the description beside the error name and the three
    entries name it, which is a mapping that can be wrong — the point of
    having one. A fourth, `:BAD_ALERT:`, listed `zssl:PeerAlert` among
    several names and had the same hole; the review traced it as
    unreachable — those cases are caught as `MalformedAlert` or
    `BadAlert` first — and it is removed rather than left resting on
    which entry happens to win.

    It was wrong immediately. `AlertAfterChangeCipherSpec` had been
    counted as passing, and it is a `MaxVersion: VersionTLS12` test: the
    runner rejects our 1.3-only hello with protocol_version long before
    the record_overflow the case is named for, and the coarse mapping
    accepted that. Its name does not carry a version, which is why the
    sweep that declined the rest of the 1.2 family walked past it. It is
    declined now, on the same by-design reason as its siblings.

    So the passing count goes **down** by one, 311 to 310, and the floor
    with it. That is the one direction the floor is not supposed to
    move, so it is worth being exact about why: no behaviour changed
    here, and nothing regressed. A case left the corpus we count,
    which is what declining a case always does — and this one was never
    testing us in the first place. A number that drops because a
    measurement got honest is worth more than the number it replaced.

18. **The 0-RTT accept path gets an adversarial oracle.** Fourteen more
    cases, and until this one the whole feature had only tests its own
    author wrote.

    The shim opts in the way any embedder must: a clock, §8.2's strike
    register, and tickets that advertise `max_early_data_size` — three
    positive answers, because the library refuses early data unless it
    has all three. `-enable-early-data` is what turns them on, and the
    ticket's terms come back through `psk_lookup` so §4.2.10's suite
    check and §8.3's freshness check have something to check against.

    Two things had to exist before the shim could opt in at all, and
    both were found by trying:

    - **§2's 0.5-RTT data.** BoGo's server-side cases set
      `ExpectHalfRTTData` and the runner *blocks reading* those records,
      so a shim that cannot answer before the client's Finished hangs
      every one of them. That was its own slice, and the nonce sequence
      it had to carry across the session handoff was the delicate part.
    - **`HalfRTTTickets: 0`** in the shim config. When 0-RTT is
      accepted the runner first reads that many NewSessionTickets in the
      half-RTT window — BoringSSL sends two — and ours sends none until
      after `connected`. Telling the runner so is what the setting is
      for; the alternative was inventing a ticket schedule to match
      somebody else's.

    One number came from reading their source rather than guessing.
    `TLS13-MaxEarlyData-Server` sends exactly 14337 bytes and expects the
    connection to end, which only happens if the ticket advertised
    BoringSSL's own `kMaxEarlyDataAccepted` of 14336. Their comment says
    why it sits "slightly below" `kMaxEarlyDataSkipped`'s 16384: one is
    plaintext accepted, the other ciphertext discarded, and a server
    that declines should never count less than one that accepts. Our
    skip ceiling was already the second number; the shim now advertises
    the first.

    What the fourteen actually press is worth naming, because it is not
    the happy path. `EarlyData-Server-BadFinished` is the §4.4 transcript
    split — a client Finished that MACs the wrong context, which is the
    bug that would have shipped silently. `SkipEndOfEarlyData`,
    `Server-NonEmptyEndOfEarlyData`, `TrailingMessageData-EndOfEarlyData`
    and `WrongMessageType-EndOfEarlyData` are §4.5's grammar from four
    directions. `PartialEndOfEarlyDataWithClientHello` packs a fragment
    of it against a hello. `TLS13-MaxEarlyData-Server` walks the ceiling.

None of these are exploitable as far as the runner can show; they are
laxity, and laxity is what BoGo exists to find.

19. **The peer's signature algorithm, and §4.4.3's other abort.**
    Twenty-four more cases, from the row this document had been
    calling one of the largest wins available without anyone checking
    what was behind it.

    Two flags, both client-side. `-verify-prefs` narrows what the client
    will accept in a CertificateVerify, which is now
    `ClientHandshake.Config.verify_schemes` — one list, read both by the
    hello that advertises it and by the verifier that enforces it,
    because §4.4.3 makes those the same promise.
    `-expect-peer-signature-algorithm` asks what the server actually
    signed with, which the client had been checking and throwing away; it
    is `peer.scheme` now, the mirror of the server's
    `signature_scheme` that `interop` has always asserted on.

    The library defect underneath: every unrecognised code point in a
    CertificateVerify returned `BadSignature`, whose alert is
    decrypt_error. §4.4.3 asks for illegal_parameter, and the two are not
    interchangeable — one says the peer's key is bad, the other says it
    broke a negotiation, and only the second is true when no signature
    was ever checked. `UnofferedSignatureScheme` is that case, and the
    in-tree test forges both shapes of it: a code point outside the five
    we implement, and a scheme we verify perfectly well that the embedder
    withheld. The second is the one that proves `verify_schemes` is
    enforced rather than merely advertised.

    A resumption wrinkle worth recording, because it is a seam rather
    than a bug. BoGo asserts the algorithm on *both* exchanges, and a
    resumed TLS 1.3 handshake carries no CertificateVerify — so the
    library reports null and the shim remembers. That is the right split:
    the scheme is a property of the session, and sessions are the
    embedder's, exactly as tickets are.

    Five cases stay declined and are marked KEEP, not fixed.
    `Client-VerifyDefault-` over Ed25519, P-521 and the three ML-DSA
    sizes pair an unsupported *key type* with an unsupported *signature
    scheme*, and we notice the key first: those leaves are certificates
    we cannot use under any scheme we offer, so they earn bad_certificate
    — or, for ML-DSA, decode_error, because std's certificate parser will
    not read them at all. BoGo wants illegal_parameter for all five. The
    divergence is about *where* we notice, not whether we refuse, and the
    §4.4.3 abort this finding added is what fires when the scheme really
    is the only thing wrong.

    Twenty-nine more were declined for their version. They are the same
    accident finding 18's `-curves` note describes: the runner sets
    MaxVersion on its own Config rather than passing the shim a flag, so
    nothing on the wire says a case is pre-1.3, and these had been held
    back only by the two flags this finding added.

20. **The server's signing preference.** Nineteen more cases, and the
    last of the three decline rows this document used to call wins
    without having sampled any of them.

    `-signing-prefs` is `ServerHandshake.Config.signing_schemes`: §4.4.2's
    intersection, narrowed by the embedder, whose order wins over the
    key's. It takes wire code points rather than
    `backend.SignatureScheme`, and that is the whole design. Restricting
    a server to a scheme this build cannot produce is a legal thing to
    configure — BoGo does it deliberately, expecting handshake_failure —
    so the type has to be able to hold the request in order to refuse it.
    An enum would have turned those cases into shim declines and quietly
    lost the coverage they were there to provide.

    The in-tree oracle uses the RSA fixture, because a modulus signing
    under all three PSS digests is the only leaf here with a choice to
    steer: the list names sha512 first, which is *not* the signer's own
    order, so a preference that was being ignored could not pass. The
    second half pins an ECDSA scheme on an RSA key and asserts the
    handshake fails, which is the misconfiguration the field documents.

    Twenty-one cases stay declined and every one is pre-1.3. Twenty say
    so in their names; `FilterExtraAlgorithms` does not, and is
    `MaxVersion: VersionTLS12` in `signature_algorithm_tests.go`. That is
    the exact shape finding 17 was caught by — a case whose name carries
    no version, passing or failing for a reason that has nothing to do
    with what it is named for. Its ledger entry says so, so the next
    sweep does not have to rediscover it.
21. **RFC 5705 exporters, and a reachable assertion on our own
    configuration.** Thirty-four more cases, 367 to 401. Five are the
    exporter corpus this document had sized at six; the other
    twenty-nine came free, because the flag had been the *first* thing
    declining a pile of pre-1.3 cipher-suite cases that now decline for
    their version instead.

    §7.5's construction lives in `key_schedule.exporter`, and both
    machines expose it as `exporter(label, context, out)`. The name sits
    uncomfortably close to `exportKeyMaterial`, which hands the record
    layer's traffic keys to the kernel and is unrelated; the RFCs' names
    are equally close, and both doc comments say so.

    Two limits in `hkdf.zig` had to move, and both were there on purpose.
    `label_bytes_max` is 18 because RFC 8446's own labels top out at "e
    exp master" — but §7.5's labels are the *application's*, and
    "EXPORTER-Channel-Binding" alone is 24. And `expandLabel` was written
    as the single-block special case, asserting that no RFC 8446
    derivation asks for more than one hash length. That was true until an
    exporter asked for 1024 bytes. `expandLabelLong` is RFC 5869 §2.3's
    full ladder, kept separate so every key-schedule derivation does not
    carry its four-times-larger info buffer.

    The oracle for the ladder is `std.crypto.kdf.hkdf` — a second
    RFC 5869 implementation sharing no code with ours — at seven output
    lengths chosen to land in different places in the loop. No traced
    vector in this tree asks Expand-Label for more than a hash length, so
    RFC 8448 could not answer this one.

    **A reachable assertion, from the embedder's own configuration.**
    `exporter` asserted `label.len >= 1`, and BoGo passes an *empty*
    label in two of its cases: the shim panicked on its own argv. §7.1
    writes the field as `opaque label<7..255>` and "tls13 " is six of
    those, so an empty application label encodes something the grammar
    does not admit — but HkdfLabel is hashed and never transmitted, so
    nothing parses it against that grammar, and the runner's own exporter
    feeds the label straight through. Refusing would have left us
    deriving different bytes from everyone else, which is the one thing
    an exporter must not do. The assertion is gone and an in-tree test
    pins the empty label on both machines.

    One case of the six stays declined:
    `NoEarlyKeyingMaterial-Client-InEarlyData` asks a client to *refuse*
    an export while it is still sending 0-RTT. Our shim exports after the
    handshake returns, so it never makes that call; the library would
    answer `HandshakeNotComplete` if it did, which is the behaviour the
    case wants.

    A test of ours was wrong in a way worth recording, because the
    sabotage pass is what caught it. It compared a 1024-byte export
    against 32-byte ones to prove the context was bound — but §7.1 puts
    the requested length *inside* HkdfLabel, so those differ no matter
    what else is equal. It passed with the context dropped entirely.
    Every comparison now derives its baseline at the same length.

22. **Client certificates, and a remote panic on the way in.**
    §4.3.2 in both directions: a server asks through
    `Config.client_auth`, a client answers through
    `client_credentials`, and §4.4.2.1's `require` decides what a refusal
    costs.

    The corpus found a reachable assertion before it found anything else.
    A client that never configured mTLS has no `client_auth_flight` —
    the buffer defaults to empty — and that is exactly the client a
    server can hand an unsolicited CertificateRequest to. Building
    §4.4.2's empty refusal into that buffer asserted and died:
    `CertificateRequestInResumption` panicked the shim. Declining needs
    no chain-sized buffer at all, and now uses a nine-byte local; the
    bound in `certificateChain` is exact rather than `total + 64`, so
    the next caller that gets it wrong is told which number was short.

    One divergence kept. A CertificateRequest without
    `signature_algorithms` earns `missing_extension` here, where
    BoringSSL calls it a decode error. §6.2 defines that alert for
    "receiving a handshake message not containing an extension that is
    mandatory to send for the offered TLS version", and §4.3.2 makes
    this extension exactly that — so ours is the more specific answer.
    The case does not check which alert we send, only the error name, so
    `zssl:MissingExtension` joins `:DECODE_ERROR:` in the map rather than
    the ledger: we refuse identically and name it better.

23. **Client certificates, and four defects on the way in.** §4.3.2 in
    both directions, 401 to 424. The corpus earned its keep before it
    counted anything: wiring the shim found four bugs the in-tree tests
    had not, and two of them were remote crashes.

    **A panic on an unsolicited request.** A client that never configured
    mTLS has no flight buffer — it defaults to empty — and that is
    exactly the client a server can hand a CertificateRequest to.
    Building §4.4.2's empty refusal into that buffer asserted and died.
    Declining needs nine bytes, not a chain buffer.

    **A panic on a large ticket.** `helloPreSharedKey` bounded the PSK
    identity by `ticket_bytes_max`, which is the size *we* issue.
    §4.2.11 writes `opaque identity<1..2^16-1>` and the size is the
    issuing server's choice: BoGo's runner mints 829 bytes once a client
    certificate is in the session, and offering one back panicked our
    client. Any conforming server could have crashed us by issuing a
    large ticket, and nothing about client auth was required to do it —
    that path simply made the tickets bigger. The hello buffer is 4096
    now and the bound is named for what it is.

    **An unexpected success.** §4.4.2: "The client MUST send a
    Certificate message if and only if the server has requested client
    authentication." Sending *no* Certificate and sending an *empty* one
    are different events, and treating them alike accepted a client that
    skipped the message under `require = false`. That is the worst shape
    a client-auth bug can take, and `SkipClientCertificate` found it.

    **Two flight-order faults, one per side.** A non-empty Certificate
    with no CertificateVerify behind it is a mandatory message missing —
    `unexpected_message` — not a certificate we disliked. Both machines
    said `bad_certificate`.

    Two shim limits moved with them, and both had been silent. The
    ticket store dropped anything over 256 bytes *without saying so*,
    which is why the failure presented as "didResume is false" with no
    error to trace; it is a hard error now, because a shim limit
    reported as library behaviour is worse than a crash. And
    `records_per_phase_max` was sized for a flight with two fewer
    messages in it, so a mutual handshake split one byte to a record ran
    out of budget.

    Nine cases stay declined and marked SCOPE: they want X.509
    `keyUsage` enforced, and DESIGN.md §1 delegates certificate policy to
    the embedder's `chain_verifier`. We prove possession of the key a
    leaf presents and take no view on what the leaf says it is for.

    Thirty-six more are pre-1.3, and thirteen of those carry no version
    in their name at all — `ClientAuth-Enforced`,
    `TrailingMessageData-CertificateVerify-TLS` and the rest, where the
    trailing `-TLS` is the *protocol* and not the version. Each was
    checked against its generator rather than assumed, which is finding
    17's lesson applied a third time.

24. **A decline that outlived its reason, found by review rather than by
    the corpus.** Twenty-one more cases, 424 to 445, and not one line of
    library code changed to get them.

    `runServer` declined `-verify-prefs` and
    `-expect-peer-signature-algorithm` on the grounds that both concern a
    client's CertificateVerify, "which needs a CertificateRequest we
    never send". That was true when it was written and false thirty-nine
    lines later in the same function, where `client_auth` sends exactly
    that — added in the same session, by the same hand, without the
    decline being revisited.

    This is finding 18's `-curves` lesson repeating with the roles
    swapped, and it is worth being precise about why it is dangerous. A
    decline does not fail. The case exits 89, lands in the declined
    bucket, and never reaches `bogo/config.json` — so the ledger, which
    is the thing that is supposed to make every exclusion visible and
    argued, never sees it. Twenty-one cases of mutual-authentication
    coverage were absorbed silently, and the passing count went on
    looking healthy.

    The fix is entirely in the shim: thread `configuredVerifySchemes`
    into `client_auth.verify_schemes`, and pass `server.peer.scheme` to
    `checkNegotiated` instead of the `null` that had been standing in for
    it. That `null` was the same shape as the `-expect-curve-id` bug
    finding 18 fixed — a parameter always plausible and never wired to
    reality.

    Resumption needed the same treatment the client half already had:
    §4.3.2 forbids the request under a PSK, so a resumed handshake
    verifies nothing and the library reports null, while BoGo asks on
    both exchanges. The shim remembers the session's scheme, because the
    scheme is a property of the session and sessions are the embedder's.

    Five cases stay declined, marked KEEP, and they are the exact mirror
    of finding 19's five: `Server-VerifyDefault-` over Ed25519, P-521 and
    the three ML-DSA sizes pair an unsupported key type with an
    unsupported scheme, and we notice the key first. Twenty-nine more are
    pre-1.3.

25. **A stale assertion, which is worse than a stale decline.** Nine more
    cases, 445 to 454, and again not one line of library code — but the
    reason to write this one down is not the nine.

    Findings 18 and 24 were declines that outlived their reasons. This
    audit went looking for more of them deliberately, by wrapping the
    shim in a script that tees stderr and re-running the whole corpus, so
    that every one of the 6541 declines could be read back with the flag
    that caused it. Two of the three things it found were declines. The
    third was not, and it is the dangerous one.

    `-expect-no-hrr` was accepted and then thrown away, under the comment
    "the client refuses every HelloRetryRequest, so no HRR holds by
    construction; there is nothing to arm". The line that supplies
    `retry_key_share_private` — forty lines into `runClient`, added when
    the client learned to answer a retry — is what stopped that being
    true. The comment was never revisited.

    A stale decline narrows the corpus in a place the ledger can
    eventually see. A stale *assertion* reports a pass. Nothing was
    actually being mis-reported, because all 33 cases carrying the flag
    declined for other reasons first — but that is luck, not design, and
    it would have evaporated the moment one of those other declines was
    fixed. Armed now against `ClientHandshake.retried`, along with its
    positive twin `-expect-hrr`, which is where three of the nine come
    from. On the server role the retry is a state passed through rather
    than kept, so there is nothing to read at the end and the case is
    declined rather than assumed.

    The other six come from `-verify-fail`, which was declined as an
    unknown flag while `chain_verifier` — the hook it needs, exercised by
    the README's own example — sat unused in the same config literal the
    shim fills in. Wiring a verifier that says no is four lines per role.

    Forty-two cases went from declined to *failing* on the way, which is
    the honest cost of un-declining something: thirty-six are pre-1.3 and
    now run far enough to end at `protocol_version`, and six are TLS 1.3
    cases we refuse exactly as asked while sending §6.2's
    `bad_certificate` where BoringSSL sends the generic
    `handshake_failure`. All forty-two are in the ledger with reasons;
    the six are KEEP.

    One more thing this audit produced is a number worth distrusting. The
    comment on the RSA-leaf decline claimed it was "the single largest
    source of 89s". It is 27 of 6490, outside the top thirty — `-dtls`
    leads at 1617. It was plausible when written and nobody could have
    checked it, because the runner swallows the shim's stderr and the
    reasons were not recoverable until this audit made them so.

26. **RFC 9001's extension, refused where it does not belong.** Eight
    more cases, 454 to 462. zssl grew a QUIC mode, which makes it "an
    implementation that supports" `quic_transport_parameters` — and RFC
    9001 §8.2 says such an implementation "MUST" answer the extension
    with a fatal unsupported_extension "if the extension is received
    when the transport is not QUIC". Until it knew the extension, zssl
    skipped code point 57 as it skips every unknown one, which was right
    then and is a violation now.

    BoGo has the case: `QUICTransportParams-NonQUICServer-*` sends 57,
    the drafts' 0xffa5, both or neither to a TCP server and wants the
    alert exactly when 57 is present. It was declined only because the
    shim did not know `-quic-use-legacy-codepoint`, which names the code
    point a *QUIC* endpoint should read and means nothing on a TCP one;
    it is a no-op now. The four that send 57 pass because the server
    refuses it, and the four that do not pass because it does not. The
    24 pre-1.3 twins run far enough to end at `protocol_version` and are
    in the ledger with the standard reason.

27. **X25519MLKEM768, and a decline the hybrid took with it.** Twenty-nine
    more cases, 462 to 491. Two things moved at once. The obvious one:
    the shim now knows 0x11EC, so `-curves 4588` stops being an unknown
    group, and the hybrid's own cases run on both roles — the curve test
    itself, a share truncated, padded, or carrying a low-order X25519
    half, `SetX25519HighBit`, and on the server
    `MLKEMEncapKeyNotReduced`, which is FIPS 203 §7.2's modulus check
    reaching us through libcrypto's import and coming back as
    illegal_parameter, exactly as RFC 10024 §4.2 asks. The client's
    key-share cases (`NotJustMLKEMKeyShare`, `MLKEMKeyShareIncludedSecond`
    and `-Third`, `JustConfiguringMLKEMWorks`) check *which* shares a
    hello carries against BoringSSL's rule — the first post-quantum group
    and the first classical one, in `-curves` order — and the shim
    derives `Config.key_shares` by that rule. `PostQuantumEnabledByDefaultInClients`
    left the ledger, whose reason ("zssl offers x25519 alone") stopped
    being true.

    The less obvious one is the decline that went with it. The client
    role used to refuse any `-curves` list without x25519, because the
    client always shared x25519 and §4.2.8 forbids a share for a group
    `supported_groups` omits. That was right while the share was fixed;
    with `key_shares` the embedder's, the reason was gone, and keeping
    the decline would have been finding 24 again. Lifting it ran the
    P-256 and P-384 client cases for the first time — they pass — and
    their 33 pre-1.3 twins, which end at `protocol_version` and are in
    the ledger with the standard reason.

    Still declined, on purpose: the server's default list leaves the
    hybrid out (`client_hello.server_groups_default`), so
    `PostQuantumEnabledByDefaultForAServer` would fail if it ran; it
    exits 89 on `-server-preference` before that, and when the default
    moves it should be un-declined in the same commit. MLKEM1024 is not
    a group we hold, so every case naming it stays declined.

## Running it

```sh
zig build bogo                                # the gate
zig build bogo -- -test 'TLS13-*'             # one family
zig build bogo -- -test 'Resume-Client-TLS13-TLS13-TLS' -debug   # one case, hexdumped
zig build bogo -- -include-disabled           # ignore the ledger
```

Anything after `--` goes to the runner verbatim. The first run clones
BoringSSL and downloads Go modules; later runs reuse both. The full log
lands in `zig-out/bogo/bogo.log` and the machine-readable counts in
`zig-out/bogo/results.json`.

## Moving the pin

BoringSSL's `main` moves weekly and BoGo grows cases with it. To bump:
change `boringssl_commit` in `bogo/run.zig`, run the gate, and expect it
to go red — new cases arrive failing. Triage each one into a fix or a
ledger entry, then re-derive `passing_floor` from the new number in the
same commit. A pin bump that does not touch the floor has either learned
nothing or hidden something.

## What else exists

The interop gate (`zig build interop`) runs both directions against the
real `openssl` binary — genuine libssl, no shared code, real sockets —
and the unit suite carries an in-process `std.crypto.tls.Client` leg.
Neither is adversarial; that is the gap this file closes.

The ztls differential stays out, deliberately. A differential against
ztls proves we agree with one other implementation that shares our
*assumptions*; BoGo proves we refuse what the protocol says to refuse,
which is the question a proxy's TLS terminator actually gets asked by the
internet. The differential belongs with zoxy's engine swap anyway — that
is where the two run side by side and disagreement is diagnosable against
a live proxy.
