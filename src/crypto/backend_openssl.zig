//! The libcrypto primitive backend: AEAD record protection, RFC 9001
//! packet and header protection, X25519, ECDH, ML-KEM-768, and the SHA-2
//! compression under the transcript, HKDF and HMAC.
//!
//! This file and `c.zig` are the codebase's entire C surface. The division
//! of trust is DESIGN.md §2: constant-time primitives come from the
//! most-watched assembly available; every protocol decision stays above
//! this boundary in Zig. Callers hand in already-framed slices with
//! asserted lengths.
//!
//! One exception, and it is deliberate: `verifyEcdsa` hands a peer's DER
//! ECDSA-Sig-Value to libcrypto's own ASN.1 decoder, and `ecFromPublic` a
//! peer's point to its own point decoder. Both are peer-chosen bytes, and
//! both are length-checked by the caller before they get here — see the
//! note on `ClientHandshake.verifyEcdsa` for why that trade was taken.
//!
//! Allocation: `EVP_CIPHER_CTX_new` and the key-exchange `EVP_PKEY`
//! objects go through libcrypto's allocator, which the embedder redirects
//! to a fixed heap via `mem_hooks` at startup. AEAD contexts are created
//! once per traffic key and reused per record; the key-exchange objects
//! live only for the duration of one call — ML-KEM's included, which is
//! why the client's decapsulation key is rebuilt from its seed at
//! agreement rather than held across the round trip (see `KeyShare`).
//! QUIC's `PacketAead` and
//! `HeaderProtection` follow the record rule: one context per key, made
//! once, reused for every packet under it. `Sha256`/`Sha384` allocate
//! nothing: their context is a value the caller holds.

const std = @import("std");
const assert = std.debug.assert;

const c = @import("c.zig").c;
const cipher_suite = @import("../cipher_suite.zig");
const CipherSuite = cipher_suite.CipherSuite;

pub const Error = error{
    /// The library refused an operation that carries no protocol meaning —
    /// setup, allocation, or an internal failure. Terminal: never retried.
    LibcryptoFailed,
    /// AEAD tag mismatch. The one error an attacker can cause at will.
    AuthenticationFailed,
    /// A degenerate key-agreement result (RFC 8446 §7.4.2's all-zero
    /// abort), or a peer's key-exchange value the group itself refuses: a
    /// share of the wrong length, a point off the curve, an ML-KEM
    /// encapsulation key that fails FIPS 203 §7.2's modulus check. One
    /// name because RFC 8446 §4.2.8.2 and RFC 10024 §4.2–§4.3 give all of
    /// them one answer, illegal_parameter.
    IdentityElement,
};

/// libcrypto records every failure on a per-thread error queue, and
/// nothing above this boundary ever reads it: zssl reports failures as
/// Zig errors, and the queue's string data is a diagnostic for programs
/// that call `ERR_print_errors`. Left alone, the entries sit in the
/// embedder's fixed heap — bounded, because the queue is a ring of
/// `ERR_NUM_ERRORS` (16) slots per thread, but never handed back, so a
/// heap sized with no slack keeps them for the life of the process.
///
/// Every public entry point below clears the queue on the way out of a
/// failure. An `errdefer` rather than a call per failing branch: the
/// branches are many and each one is a chance to forget, while the
/// function has exactly one error exit to guard.
fn clearErrorQueue() void {
    c.ERR_clear_error();
}

pub const SignError = Error || error{
    /// The key is not an ECDSA P-256/P-384 key — a policy refusal at load,
    /// so the handshake never discovers it mid-flight.
    UnsupportedKey,
    /// RFC 6979 nonces were requested and this libcrypto cannot honor the
    /// "nonce-type" parameter (pre-3.2). A loud error, because the silent
    /// alternative is a random nonce — exactly what the option forbids.
    DeterministicNonceUnsupported,
    /// The peer's (or our own round-tripped) signature does not verify.
    SignatureInvalid,
};

pub const nonce_bytes = cipher_suite.nonce_bytes;
pub const tag_bytes = cipher_suite.tag_bytes;

fn aeadCipher(suite: CipherSuite) *const c.EVP_CIPHER {
    return switch (suite) {
        .aes_128_gcm_sha256 => c.EVP_aes_128_gcm(),
        .aes_256_gcm_sha384 => c.EVP_aes_256_gcm(),
        .chacha20_poly1305_sha256 => c.EVP_chacha20_poly1305(),
    } orelse unreachable; // The three statically-linked ciphers always exist.
}

/// One traffic key's pair of AEAD contexts, initialized once and reused
/// for every record under that key. Sealing and opening under the same
/// key (as a test harness does) is why both directions exist even though
/// production traffic keys are unidirectional.
pub const AeadKey = struct {
    enc: *c.EVP_CIPHER_CTX,
    dec: *c.EVP_CIPHER_CTX,
    key_bytes: u8,

    pub fn init(suite: CipherSuite, key: []const u8) Error!AeadKey {
        errdefer clearErrorQueue();
        assert(key.len == suite.keyBytes());
        assert(key.len == 16 or key.len == 32);
        const cipher = aeadCipher(suite);

        const enc = c.EVP_CIPHER_CTX_new() orelse return error.LibcryptoFailed;
        errdefer c.EVP_CIPHER_CTX_free(enc);
        const dec = c.EVP_CIPHER_CTX_new() orelse return error.LibcryptoFailed;
        errdefer c.EVP_CIPHER_CTX_free(dec);

        if (c.EVP_EncryptInit_ex(enc, cipher, null, null, null) != 1) return error.LibcryptoFailed;
        if (c.EVP_CIPHER_CTX_ctrl(enc, c.EVP_CTRL_AEAD_SET_IVLEN, nonce_bytes, null) != 1) return error.LibcryptoFailed;
        if (c.EVP_EncryptInit_ex(enc, null, null, key.ptr, null) != 1) return error.LibcryptoFailed;

        if (c.EVP_DecryptInit_ex(dec, cipher, null, null, null) != 1) return error.LibcryptoFailed;
        if (c.EVP_CIPHER_CTX_ctrl(dec, c.EVP_CTRL_AEAD_SET_IVLEN, nonce_bytes, null) != 1) return error.LibcryptoFailed;
        if (c.EVP_DecryptInit_ex(dec, null, null, key.ptr, null) != 1) return error.LibcryptoFailed;

        return .{ .enc = enc, .dec = dec, .key_bytes = @intCast(key.len) };
    }

    pub fn deinit(self: *AeadKey) void {
        assert(self.key_bytes == 16 or self.key_bytes == 32);
        c.EVP_CIPHER_CTX_free(self.enc);
        c.EVP_CIPHER_CTX_free(self.dec);
        self.* = undefined;
    }

    /// AEAD-seal: `ciphertext` receives exactly `plaintext.len` bytes, the
    /// tag goes out separately so the record layer decides the wire layout.
    pub fn seal(
        self: *AeadKey,
        nonce: *const [nonce_bytes]u8,
        additional_data: []const u8,
        plaintext: []const u8,
        ciphertext: []u8,
        tag: *[tag_bytes]u8,
    ) Error!void {
        errdefer clearErrorQueue();
        assert(ciphertext.len == plaintext.len);
        assert(additional_data.len >= 1);
        var written: c_int = 0;
        if (c.EVP_EncryptInit_ex(self.enc, null, null, null, nonce) != 1) return error.LibcryptoFailed;
        if (c.EVP_EncryptUpdate(self.enc, null, &written, additional_data.ptr, @intCast(additional_data.len)) != 1) return error.LibcryptoFailed;
        if (c.EVP_EncryptUpdate(self.enc, ciphertext.ptr, &written, plaintext.ptr, @intCast(plaintext.len)) != 1) return error.LibcryptoFailed;
        const body_written: usize = @intCast(written);
        if (c.EVP_EncryptFinal_ex(self.enc, ciphertext.ptr + body_written, &written) != 1) return error.LibcryptoFailed;
        assert(body_written + @as(usize, @intCast(written)) == plaintext.len);
        if (c.EVP_CIPHER_CTX_ctrl(self.enc, c.EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag) != 1) return error.LibcryptoFailed;
    }

    /// AEAD-open. `plaintext` holds *unauthenticated* bytes until this
    /// returns without error — the caller must not read it on failure,
    /// which the error return already makes hard to do by accident.
    pub fn open(
        self: *AeadKey,
        nonce: *const [nonce_bytes]u8,
        additional_data: []const u8,
        ciphertext: []const u8,
        tag: *const [tag_bytes]u8,
        plaintext: []u8,
    ) Error!void {
        errdefer clearErrorQueue();
        assert(plaintext.len == ciphertext.len);
        assert(additional_data.len >= 1);
        var written: c_int = 0;
        if (c.EVP_DecryptInit_ex(self.dec, null, null, null, nonce) != 1) return error.LibcryptoFailed;
        if (c.EVP_DecryptUpdate(self.dec, null, &written, additional_data.ptr, @intCast(additional_data.len)) != 1) return error.LibcryptoFailed;
        if (c.EVP_DecryptUpdate(self.dec, plaintext.ptr, &written, ciphertext.ptr, @intCast(ciphertext.len)) != 1) return error.AuthenticationFailed;
        const body_written: usize = @intCast(written);
        // SET_TAG reads through the mutable pointer the control API demands.
        if (c.EVP_CIPHER_CTX_ctrl(self.dec, c.EVP_CTRL_AEAD_SET_TAG, tag_bytes, @constCast(tag)) != 1) return error.LibcryptoFailed;
        if (c.EVP_DecryptFinal_ex(self.dec, plaintext.ptr + body_written, &written) != 1) return error.AuthenticationFailed;
        assert(body_written + @as(usize, @intCast(written)) == ciphertext.len);
    }
};

/// RFC 9001 §5.3's packet AEAD: one key, one direction, one context.
///
/// `AeadKey` carries a context for each direction because the record
/// tests seal and open under one key; a QUIC key is used one way only,
/// and a connection holds up to eight of them (§4.1.4's three levels
/// and §6's next generation, both ways), so a second context per key
/// would double what a connection costs the embedder's fixed heap for
/// nothing. `init` is the one allocation; `seal` and `open` reuse the
/// context and allocate nothing, and `rekey` points it at another key of
/// the same suite, also without allocating — for a caller that passes
/// the raw key per call and keeps one context per suite and direction.
///
/// Both work in place: the payload is overwritten with its own
/// ciphertext or plaintext. libcrypto permits exactly-equal input and
/// output for every AEAD here, and nothing else is ever passed.
pub const PacketAead = struct {
    context: *c.EVP_CIPHER_CTX,
    direction: Direction,
    key_bytes: u8,

    pub const Direction = enum { seal, open };

    /// libcrypto's lengths are `c_int`. A QUIC packet is at most 2^16
    /// octets on the wire (RFC 9000 §14), so this is a bound no caller
    /// holding a packet can reach, stated so the casts below are checked
    /// ones rather than hopeful ones.
    pub const payload_bytes_max: u32 = 1 << 16;

    pub fn init(suite: CipherSuite, key: []const u8, direction: Direction) Error!PacketAead {
        errdefer clearErrorQueue();
        assert(key.len == suite.keyBytes());
        assert(key.len == 16 or key.len == 32);
        const context = c.EVP_CIPHER_CTX_new() orelse return error.LibcryptoFailed;
        errdefer c.EVP_CIPHER_CTX_free(context);
        const cipher = aeadCipher(suite);
        const encrypt: c_int = switch (direction) {
            .seal => 1,
            .open => 0,
        };
        if (c.EVP_CipherInit_ex(context, cipher, null, null, null, encrypt) != 1) return error.LibcryptoFailed;
        if (c.EVP_CIPHER_CTX_ctrl(context, c.EVP_CTRL_AEAD_SET_IVLEN, nonce_bytes, null) != 1) {
            return error.LibcryptoFailed;
        }
        if (c.EVP_CipherInit_ex(context, null, null, key.ptr, null, encrypt) != 1) return error.LibcryptoFailed;
        return .{ .context = context, .direction = direction, .key_bytes = @intCast(key.len) };
    }

    pub fn deinit(self: *PacketAead) void {
        assert(self.key_bytes == 16 or self.key_bytes == 32);
        c.EVP_CIPHER_CTX_free(self.context);
        self.* = undefined;
    }

    /// Key the context afresh, in place, for a key of the same suite: no
    /// allocation, so a caller that keeps one context per suite and
    /// direction can seal under any number of keys without touching the
    /// libcrypto heap after `init`. The IV length `init` set survives —
    /// a null-IV init leaves it — and `seal` and `open` set each packet's
    /// nonce themselves, which is what makes a context sealed under one key
    /// and then rekeyed exactly a fresh one.
    ///
    /// After an error the context's key is unspecified: it must not seal
    /// or open again until a `rekey` succeeds, and a caller treats the
    /// error as fatal to the packet in hand.
    pub fn rekey(self: *PacketAead, key: []const u8) Error!void {
        errdefer clearErrorQueue();
        assert(key.len == self.key_bytes);
        const encrypt: c_int = switch (self.direction) {
            .seal => 1,
            .open => 0,
        };
        assert(encrypt == 0 or encrypt == 1);
        if (c.EVP_CipherInit_ex(self.context, null, null, key.ptr, null, encrypt) != 1) return error.LibcryptoFailed;
    }

    /// Encrypt `payload` in place and write its tag to `tag`.
    pub fn seal(
        self: *PacketAead,
        nonce: *const [nonce_bytes]u8,
        additional_data: []const u8,
        payload: []u8,
        tag: *[tag_bytes]u8,
    ) Error!void {
        errdefer clearErrorQueue();
        assert(self.direction == .seal);
        assert(payload.len <= payload_bytes_max);
        assert(additional_data.len <= payload_bytes_max);
        var written: c_int = 0;
        if (c.EVP_EncryptInit_ex(self.context, null, null, null, nonce) != 1) return error.LibcryptoFailed;
        if (c.EVP_EncryptUpdate(self.context, null, &written, additional_data.ptr, @intCast(additional_data.len)) != 1) {
            return error.LibcryptoFailed;
        }
        if (c.EVP_EncryptUpdate(self.context, payload.ptr, &written, payload.ptr, @intCast(payload.len)) != 1) {
            return error.LibcryptoFailed;
        }
        const body_written: usize = @intCast(written);
        if (c.EVP_EncryptFinal_ex(self.context, payload.ptr + body_written, &written) != 1) return error.LibcryptoFailed;
        assert(body_written + @as(usize, @intCast(written)) == payload.len);
        if (c.EVP_CIPHER_CTX_ctrl(self.context, c.EVP_CTRL_AEAD_GET_TAG, tag_bytes, tag) != 1) {
            return error.LibcryptoFailed;
        }
    }

    /// Decrypt `payload` in place against `tag`. On any error the payload
    /// is zeroed: libcrypto has already written unauthenticated plaintext
    /// over it by the time the tag is checked, and bytes no key vouched
    /// for must not outlive the call that refused them.
    pub fn open(
        self: *PacketAead,
        nonce: *const [nonce_bytes]u8,
        additional_data: []const u8,
        payload: []u8,
        tag: *const [tag_bytes]u8,
    ) Error!void {
        errdefer clearErrorQueue();
        errdefer std.crypto.secureZero(u8, payload);
        assert(self.direction == .open);
        assert(payload.len <= payload_bytes_max);
        assert(additional_data.len <= payload_bytes_max);
        var written: c_int = 0;
        // Absorbing the associated data checks nothing, so a failure there
        // is libcrypto's; the payload update is where a cipher may refuse
        // what it was given, and that is the forgery verdict `AeadKey`
        // gives the same call.
        if (c.EVP_DecryptInit_ex(self.context, null, null, null, nonce) != 1) return error.LibcryptoFailed;
        if (c.EVP_DecryptUpdate(self.context, null, &written, additional_data.ptr, @intCast(additional_data.len)) != 1) {
            return error.LibcryptoFailed;
        }
        if (c.EVP_DecryptUpdate(self.context, payload.ptr, &written, payload.ptr, @intCast(payload.len)) != 1) {
            return error.AuthenticationFailed;
        }
        const body_written: usize = @intCast(written);
        // SET_TAG reads through the mutable pointer the control API demands.
        if (c.EVP_CIPHER_CTX_ctrl(self.context, c.EVP_CTRL_AEAD_SET_TAG, tag_bytes, @constCast(tag)) != 1) {
            return error.LibcryptoFailed;
        }
        if (c.EVP_DecryptFinal_ex(self.context, payload.ptr + body_written, &written) != 1) {
            return error.AuthenticationFailed;
        }
        assert(body_written + @as(usize, @intCast(written)) == payload.len);
    }
};

/// RFC 9001 §5.4's header protection: a five-octet mask from a sixteen-
/// octet sample, under one header-protection key.
///
/// §5.4.3's AES variant is one raw block — ECB over exactly one block,
/// the one place that is not a mistake — so the context is keyed at
/// `init`, or again by `rekey`, and each mask is a single update. §5.4.4's ChaCha20 variant takes the
/// sample's first four octets as a little-endian block counter and the
/// other twelve as the nonce, which is octet for octet the sixteen-octet
/// IV libcrypto's `EVP_chacha20` defines, so each mask re-IVs the context
/// and encrypts five zero octets. Neither allocates after `init`.
pub const HeaderProtection = struct {
    context: *c.EVP_CIPHER_CTX,
    kind: Kind,
    /// The key length the cipher reads: 16 for AES-128, 32 for AES-256 and
    /// ChaCha20. `rekey` holds a new key to it, since libcrypto reads the
    /// cipher's length from the pointer whatever the slice says.
    key_bytes: u8,
    pub const Kind = enum { aes, chacha20 };
    pub const sample_bytes: u8 = 16;
    pub const mask_bytes: u8 = 5;

    pub fn init(suite: CipherSuite, key: []const u8) Error!HeaderProtection {
        errdefer clearErrorQueue();
        // §5.4.3/§5.4.4: the header-protection key is the AEAD key's
        // length — 16 octets for AES-128, 32 for the other two.
        assert(key.len == suite.keyBytes());
        assert(key.len == 16 or key.len == 32);
        const kind: Kind = switch (suite) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => .aes,
            .chacha20_poly1305_sha256 => .chacha20,
        };
        const cipher = switch (suite) {
            .aes_128_gcm_sha256 => c.EVP_aes_128_ecb(),
            .aes_256_gcm_sha384 => c.EVP_aes_256_ecb(),
            .chacha20_poly1305_sha256 => c.EVP_chacha20(),
        } orelse unreachable; // Statically linked, so always present.
        const context = c.EVP_CIPHER_CTX_new() orelse return error.LibcryptoFailed;
        errdefer c.EVP_CIPHER_CTX_free(context);
        // The IV is each mask's sample, so ChaCha20 is keyed without one.
        if (c.EVP_EncryptInit_ex(context, cipher, null, key.ptr, null) != 1) return error.LibcryptoFailed;
        // One block in, one block out: PKCS#7 padding would owe a second
        // block to a mask that is only ever one.
        if (kind == .aes) {
            if (c.EVP_CIPHER_CTX_set_padding(context, 0) != 1) return error.LibcryptoFailed;
        }
        return .{ .context = context, .kind = kind, .key_bytes = @intCast(key.len) };
    }

    pub fn deinit(self: *HeaderProtection) void {
        assert(self.kind == .aes or self.kind == .chacha20);
        c.EVP_CIPHER_CTX_free(self.context);
        self.* = undefined;
    }

    /// `PacketAead.rekey`'s twin: the same cipher, a new key, in place, and
    /// the same rule after an error. A key-only init keeps the padding
    /// `init` turned off, so there is nothing else to set again.
    pub fn rekey(self: *HeaderProtection, key: []const u8) Error!void {
        errdefer clearErrorQueue();
        assert(key.len == self.key_bytes);
        assert(self.kind == .aes or self.kind == .chacha20);
        if (c.EVP_EncryptInit_ex(self.context, null, null, key.ptr, null) != 1) return error.LibcryptoFailed;
    }

    /// The whole AES block §5.4.3 takes its mask from: for a caller whose
    /// interface is the block rather than the mask (h3's backend).
    pub fn encryptBlock(self: *HeaderProtection, input: *const [sample_bytes]u8, output: *[sample_bytes]u8) Error!void {
        errdefer clearErrorQueue();
        assert(self.kind == .aes);
        var written: c_int = 0;
        if (c.EVP_EncryptUpdate(self.context, output, &written, input, sample_bytes) != 1) return error.LibcryptoFailed;
        if (written != sample_bytes) return error.LibcryptoFailed;
    }

    /// `output.len` octets of RFC 8439's ChaCha20 keystream from the
    /// sixteen-octet IV `counter_and_nonce` (§5.4.4's sample: a
    /// little-endian block counter, then the nonce) — the mask §5.4.4
    /// takes five of, for a caller whose interface is the keystream.
    pub fn writeKeystream(self: *HeaderProtection, counter_and_nonce: *const [sample_bytes]u8, output: []u8) Error!void {
        errdefer clearErrorQueue();
        assert(self.kind == .chacha20);
        assert(output.len >= 1);
        assert(output.len <= keystream_bytes_max);
        if (c.EVP_EncryptInit_ex(self.context, null, null, null, counter_and_nonce) != 1) return error.LibcryptoFailed;
        var written: c_int = 0;
        if (c.EVP_EncryptUpdate(self.context, output.ptr, &written, &keystream_zeroes, @intCast(output.len)) != 1) {
            return error.LibcryptoFailed;
        }
        if (written != @as(c_int, @intCast(output.len))) return error.LibcryptoFailed;
    }

    /// The most keystream one `writeKeystream` call writes: a ChaCha20 block.
    pub const keystream_bytes_max: u8 = 64;
    const keystream_zeroes: [keystream_bytes_max]u8 = @splat(0);

    pub fn mask(self: *HeaderProtection, sample: *const [sample_bytes]u8) Error![mask_bytes]u8 {
        errdefer clearErrorQueue();
        assert(self.kind == .aes or self.kind == .chacha20);
        var written: c_int = 0;
        switch (self.kind) {
            .aes => {
                var block: [sample_bytes]u8 = undefined;
                if (c.EVP_EncryptUpdate(self.context, &block, &written, sample, sample_bytes) != 1) {
                    return error.LibcryptoFailed;
                }
                if (written != sample_bytes) return error.LibcryptoFailed;
                return block[0..mask_bytes].*;
            },
            .chacha20 => {
                if (c.EVP_EncryptInit_ex(self.context, null, null, null, sample) != 1) return error.LibcryptoFailed;
                const zeroes: [mask_bytes]u8 = @splat(0);
                var keystream: [mask_bytes]u8 = undefined;
                if (c.EVP_EncryptUpdate(self.context, &keystream, &written, &zeroes, mask_bytes) != 1) {
                    return error.LibcryptoFailed;
                }
                if (written != mask_bytes) return error.LibcryptoFailed;
                return keystream;
            },
        }
    }
};

/// SHA-256 under the transcript, HKDF and HMAC of the SHA-256 suites.
pub const Sha256 = Sha2(.{
    .Context = c.SHA256_CTX,
    .digest_length = 32,
    .block_length = 64,
    .init = c.SHA256_Init,
    .update = c.SHA256_Update,
    .final = c.SHA256_Final,
});

/// SHA-384 under the transcript, HKDF and HMAC of TLS_AES_256_GCM_SHA384.
pub const Sha384 = Sha2(.{
    .Context = c.SHA512_CTX,
    .digest_length = 48,
    .block_length = 128,
    .init = c.SHA384_Init,
    .update = c.SHA384_Update,
    .final = c.SHA384_Final,
});

/// A SHA-2 hash with std.crypto's interface (`init`, `update`, `final`,
/// `hash`, `digest_length`, `block_length`), so `std.crypto.auth.hmac`
/// and everything above it in zssl takes it unchanged. DESIGN.md §2 says
/// why the compression is libcrypto's: std picks its SHA-NI or ARMv8 SHA2
/// code at *compile* time from the target's CPU features, and a release
/// built for a baseline such as `x86_64_v3` or generic aarch64 cannot
/// name them, so it hashed in scalar code on every CPU. libcrypto picks
/// from cpuid at run time.
///
/// The low-level `SHA256_*`/`SHA384_*` calls and not `EVP_Digest*`, for
/// two reasons. The context is a plain struct, so the state copies by
/// value, which is how `Transcript.currentHash` snapshots it; an
/// `EVP_MD_CTX` is a pointer, and copying one aliases it. And it costs no
/// allocation and no algorithm fetch, so hashing never reaches the
/// embedder's heap. OpenSSL 3 marks these calls deprecated; the pinned
/// 3.5.7 still builds and exports them, and a repin to a release that
/// drops them is where this choice gets revisited.
///
/// The lengths are `comptime_int`, as std's are: this type stands in for
/// std's, and HMAC and HKDF do their length arithmetic in its terms.
fn Sha2(comptime spec: anytype) type {
    return struct {
        context: spec.Context,

        const Self = @This();

        pub const digest_length = spec.digest_length;
        pub const block_length = spec.block_length;
        pub const Options = struct {};

        comptime {
            assert(digest_length == 32 or digest_length == 48);
            assert(block_length == 64 or block_length == 128);
        }

        /// Hashing cannot fail: these calls return 1 unconditionally.
        /// `md_len` is what `*_Init` sets and nothing else changes, so in
        /// a Debug build, where undefined memory is 0xaa, a context that
        /// never passed through `init` trips the assertion. It does not
        /// catch reuse after `final`, which leaves `md_len` alone.
        pub fn init(options: Options) Self {
            _ = options;
            var self: Self = undefined;
            const status = spec.init(&self.context);
            assert(status == 1);
            assert(self.context.md_len == digest_length);
            return self;
        }

        pub fn update(self: *Self, bytes: []const u8) void {
            assert(self.context.md_len == digest_length);
            const status = spec.update(&self.context, bytes.ptr, bytes.len);
            assert(status == 1);
        }

        pub fn final(self: *Self, out: *[digest_length]u8) void {
            assert(self.context.md_len == digest_length);
            const status = spec.final(out, &self.context);
            assert(status == 1);
        }

        pub fn hash(bytes: []const u8, out: *[digest_length]u8, options: Options) void {
            var state = init(options);
            assert(state.context.num == 0);
            state.update(bytes);
            state.final(out);
        }
    };
}

pub const x25519_key_bytes: u8 = 32;

/// X25519(private, peer_public) → shared secret (RFC 7748), with RFC 8446
/// §7.4.2's all-zero abort. The EVP_PKEY objects live only inside the call.
pub fn x25519Shared(
    private_key: *const [x25519_key_bytes]u8,
    peer_public: *const [x25519_key_bytes]u8,
    out: *[x25519_key_bytes]u8,
) Error!void {
    errdefer clearErrorQueue();
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_X25519, null, private_key, x25519_key_bytes) orelse
        return error.LibcryptoFailed;
    defer c.EVP_PKEY_free(pkey);
    const peer = c.EVP_PKEY_new_raw_public_key(c.EVP_PKEY_X25519, null, peer_public, x25519_key_bytes) orelse
        return error.LibcryptoFailed;
    defer c.EVP_PKEY_free(peer);
    const ctx = c.EVP_PKEY_CTX_new(pkey, null) orelse return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);

    if (c.EVP_PKEY_derive_init(ctx) != 1) return error.LibcryptoFailed;
    if (c.EVP_PKEY_derive_set_peer(ctx, peer) != 1) return error.IdentityElement;
    var shared_len: usize = x25519_key_bytes;
    if (c.EVP_PKEY_derive(ctx, out, &shared_len) != 1) return error.IdentityElement;
    if (shared_len != x25519_key_bytes) return error.LibcryptoFailed;
    // libcrypto already rejects the low-order result; asserting the
    // negative space here keeps the §7.4.2 guarantee ours, not OpenSSL's.
    if (std.mem.allEqual(u8, out, 0)) return error.IdentityElement;
}

/// FIPS 203's ML-KEM-768 sizes (§8, Table 3), of which the hybrid's own
/// sizes are sums. A namespace rather than loose constants so a reader
/// sees which standard each number belongs to.
const ml_kem_768 = struct {
    /// FIPS 203 §7.1's `d ‖ z`: the whole of key generation's input.
    const seed_bytes: u8 = 64;
    /// FIPS 203 §7.2's `m`: the whole of encapsulation's randomness.
    const encapsulation_seed_bytes: u8 = 32;
    const encapsulation_key_bytes: u16 = 1184;
    const ciphertext_bytes: u16 = 1088;
    const shared_bytes: u8 = 32;
    /// libcrypto's name for the parameter set, `LN_ML_KEM_768`.
    const algorithm: [:0]const u8 = "ML-KEM-768";
};

comptime {
    // std's ML-KEM shares no code with libcrypto's, and its sizes are the
    // standard's own arithmetic rather than a table someone copied; the
    // two agreeing is the check that these were not mistyped.
    const Std = std.crypto.kem.ml_kem.MLKem768;
    assert(Std.seed_length == ml_kem_768.seed_bytes);
    assert(Std.encaps_seed_length == ml_kem_768.encapsulation_seed_bytes);
    assert(Std.PublicKey.encoded_length == ml_kem_768.encapsulation_key_bytes);
    assert(Std.ciphertext_length == ml_kem_768.ciphertext_bytes);
    assert(Std.shared_length == ml_kem_768.shared_bytes);
}

/// The key-exchange groups zssl offers, and the sizes each implies.
/// x25519 is the one every peer has; the two NIST curves are here
/// because half the TLS test corpora in existence assume secp256r1, and
/// because a terminating proxy meets clients that offer nothing else.
/// X25519MLKEM768 (RFC 10024, draft-ietf-tls-ecdhe-mlkem) is the hybrid
/// Chrome, Firefox and OpenSSL 3.5 offer by default: ML-KEM-768 (FIPS
/// 203) beside X25519, so the session holds if either half does.
///
/// The hybrid is a KEM rather than a Diffie–Hellman, and that is the
/// shape of every size below. The two sides no longer send the same kind
/// of value or keep the same kind of secret: the client sends an
/// encapsulation key and keeps the seed that made it, the server sends a
/// ciphertext made *from* that key and keeps the randomness it encrypted
/// under. So each size is asked of a side by name, and the classical
/// groups — where a Diffie–Hellman is a KEM whose ciphertext is the
/// server's own public value — answer the same number twice.
pub const Group = enum(u16) {
    secp256r1 = 0x0017,
    secp384r1 = 0x0018,
    x25519 = 0x001d,
    /// RFC 10024 §7.1's code point.
    x25519_mlkem768 = 0x11ec,

    pub fn fromWire(wire: u16) ?Group {
        return std.enums.fromInt(Group, wire);
    }

    /// What the embedder supplies to build a ClientHello share. Each
    /// curve's own order size — never a hash of something shorter,
    /// because the entropy policy is the embedder's and silently
    /// stretching it would take that away. For the hybrid, FIPS 203's
    /// key-generation seed `d ‖ z` and then the X25519 scalar, in the
    /// order RFC 10024 §4.1 puts their public halves on the wire.
    pub fn clientPrivateBytes(group: Group) u8 {
        return switch (group) {
            .x25519, .secp256r1 => 32,
            .secp384r1 => 48,
            .x25519_mlkem768 => ml_kem_768.seed_bytes + x25519_key_bytes,
        };
    }

    /// What the embedder supplies to answer a client's share: the same
    /// scalar a client would for the classical groups, and for the hybrid
    /// FIPS 203's encapsulation randomness `m` and then the X25519 scalar.
    pub fn serverPrivateBytes(group: Group) u8 {
        return switch (group) {
            .x25519, .secp256r1, .secp384r1 => group.clientPrivateBytes(),
            .x25519_mlkem768 => ml_kem_768.encapsulation_seed_bytes + x25519_key_bytes,
        };
    }

    /// A ClientHello KeyShareEntry's `key_exchange`: a raw u-coordinate
    /// for x25519, an uncompressed SEC1 point for the NIST curves
    /// (§4.2.8.2), and for the hybrid the ML-KEM-768 encapsulation key
    /// followed by the X25519 share (RFC 10024 §4.1).
    pub fn clientShareBytes(group: Group) u16 {
        return switch (group) {
            .x25519 => x25519_key_bytes,
            .secp256r1 => 65,
            .secp384r1 => 97,
            .x25519_mlkem768 => ml_kem_768.encapsulation_key_bytes + x25519_key_bytes,
        };
    }

    /// A ServerHello's: the server's own public value for the classical
    /// groups, and for the hybrid the ML-KEM-768 ciphertext followed by
    /// the X25519 share (RFC 10024 §4.2).
    pub fn serverShareBytes(group: Group) u16 {
        return switch (group) {
            .x25519, .secp256r1, .secp384r1 => group.clientShareBytes(),
            .x25519_mlkem768 => ml_kem_768.ciphertext_bytes + x25519_key_bytes,
        };
    }

    /// What §7.4.2 feeds the key schedule: the ECDH x-coordinate at the
    /// curve's field size, and for the hybrid the ML-KEM shared secret
    /// followed by X25519's (RFC 10024 §4.3 — ML-KEM first, which is the
    /// reverse of the name and the opposite of SecP256r1MLKEM768).
    pub fn sharedBytes(group: Group) u8 {
        return switch (group) {
            .x25519, .secp256r1 => 32,
            .secp384r1 => 48,
            .x25519_mlkem768 => ml_kem_768.shared_bytes + x25519_key_bytes,
        };
    }

    fn curveNid(group: Group) c_int {
        return switch (group) {
            .secp256r1 => c.NID_X9_62_prime256v1,
            .secp384r1 => c.NID_secp384r1,
            // Not EC groups in libcrypto's sense.
            .x25519, .x25519_mlkem768 => unreachable,
        };
    }

    fn curveName(group: Group) [:0]const u8 {
        return switch (group) {
            // libcrypto's own spelling: P-256 is "prime256v1" there.
            .secp256r1 => "prime256v1",
            .secp384r1 => "secp384r1",
            // Not EC groups in libcrypto's sense.
            .x25519, .x25519_mlkem768 => unreachable,
        };
    }
};

/// Each side's widest value, so a caller can size a fixed buffer without
/// knowing which group the peer will pick. Five numbers where there used
/// to be three, because the hybrid made "the private key" and "the share"
/// mean two different things per side; one maximum across both would
/// make a server carry the client's 96 bytes and promise it needs them.
pub const group_client_private_bytes_max: u8 = 96;
pub const group_server_private_bytes_max: u8 = 64;
pub const group_client_share_bytes_max: u16 = 1216;
pub const group_server_share_bytes_max: u16 = 1120;
pub const group_shared_bytes_max: u8 = 64;

comptime {
    // Each maximum is exactly the widest group's, not merely at least it:
    // these size per-connection buffers, so slack is memory per session.
    var client_private: u8 = 0;
    var server_private: u8 = 0;
    var client_share: u16 = 0;
    var server_share: u16 = 0;
    var shared: u8 = 0;
    for (std.enums.values(Group)) |group| {
        client_private = @max(client_private, group.clientPrivateBytes());
        server_private = @max(server_private, group.serverPrivateBytes());
        client_share = @max(client_share, group.clientShareBytes());
        server_share = @max(server_share, group.serverShareBytes());
        shared = @max(shared, group.sharedBytes());
    }
    assert(client_private == group_client_private_bytes_max);
    assert(server_private == group_server_private_bytes_max);
    assert(client_share == group_client_share_bytes_max);
    assert(server_share == group_server_share_bytes_max);
    assert(shared == group_shared_bytes_max);
}

/// The ClientHello share `private_key` implies under `group`, written
/// into `out`: the public half for the classical groups, and for the
/// hybrid the encapsulation key ML-KEM KeyGen derives from the seed
/// followed by the X25519 public value (RFC 10024 §4.1).
pub fn keySharePublic(group: Group, private_key: []const u8, out: []u8) Error![]u8 {
    assert(private_key.len == group.clientPrivateBytes());
    assert(out.len >= group.clientShareBytes());
    errdefer clearErrorQueue();
    const share = out[0..group.clientShareBytes()];
    switch (group) {
        .x25519 => try x25519Public(private_key[0..x25519_key_bytes], share[0..x25519_key_bytes]),
        .secp256r1, .secp384r1 => _ = try ecPublicFromScalar(group, private_key, share),
        .x25519_mlkem768 => {
            const seed = private_key[0..ml_kem_768.seed_bytes];
            const scalar = private_key[ml_kem_768.seed_bytes..][0..x25519_key_bytes];
            try mlKemPublic(seed, share[0..ml_kem_768.encapsulation_key_bytes]);
            try x25519Public(scalar, share[ml_kem_768.encapsulation_key_bytes..][0..x25519_key_bytes]);
        },
    }
    assert(share.len == group.clientShareBytes());
    return share;
}

/// scalar × G, as an uncompressed SEC1 point.
///
/// Deliberately the low-level EC API rather than `EVP_PKEY_fromdata`:
/// importing a private key alone does *not* make the provider compute
/// the public half, so asking for `OSSL_PKEY_PARAM_PUB_KEY` afterwards
/// fails. The multiplication is the thing we actually want, and this is
/// the call that does it.
fn ecPublicFromScalar(group: Group, private_key: []const u8, out: []u8) Error![]u8 {
    const ec_group = c.EC_GROUP_new_by_curve_name(group.curveNid()) orelse
        return error.LibcryptoFailed;
    defer c.EC_GROUP_free(ec_group);
    const scalar = c.BN_bin2bn(private_key.ptr, @intCast(private_key.len), null) orelse
        return error.LibcryptoFailed;
    defer c.BN_clear_free(scalar);
    const point = c.EC_POINT_new(ec_group) orelse return error.LibcryptoFailed;
    defer c.EC_POINT_free(point);
    if (c.EC_POINT_mul(ec_group, point, scalar, null, null, null) != 1) {
        return error.LibcryptoFailed;
    }
    const written = c.EC_POINT_point2oct(
        ec_group,
        point,
        c.POINT_CONVERSION_UNCOMPRESSED,
        out.ptr,
        out.len,
        null,
    );
    if (written != group.clientShareBytes()) return error.LibcryptoFailed;
    return out[0..written];
}

/// The client's key-exchange keypair for one ClientHello share: the
/// embedder's private material, and the share it implies, computed once
/// and kept. It is also the server's own keypair for the Diffie–Hellman
/// groups, where the two sides hold the same kind of key — `encapsulate`
/// builds one there and nowhere else.
///
/// The two halves are bundled because OpenSSL 3 offers no way to build a
/// private-key object *without* deriving its public one. For X25519,
/// `ossl_ecx_key_fromdata` calls `ossl_ecx_public_from_private` whenever
/// the public parameter is absent — which `EVP_PKEY_new_raw_private_key`
/// always leaves absent — and the EC path's `fromdata` rejects a keypair
/// selection that carries only the scalar. So an agreement handed only a
/// scalar pays for a fixed-base scalar multiplication and then throws the
/// answer away. That was ~18 µs of a ~43 µs X25519 agreement, and a
/// handshake did it twice: once on each peer, on top of the multiplication
/// each had already done to put a share on the wire (bench/README.md).
///
/// Bundled rather than passed as a second argument to `agree` so the two
/// halves cannot disagree: only `init` builds one, and it builds both. A
/// public value that did not match its scalar would derive a shared
/// secret the peer does not hold, and surface three flights later as a
/// bad record MAC — the same shape as the key-selection bug
/// `ClientHandshake` records in its own comment.
///
/// For the hybrid the bundle is 96 bytes of private material and the
/// 1216-byte share, and the ML-KEM half is deliberately *not* kept as a
/// libcrypto object between the hello and the agreement. Holding the
/// `EVP_PKEY` would save one ML-KEM key generation at agreement, and cost
/// the embedder's fixed libcrypto heap the expanded key — the matrix, `t`
/// and `s`, several KiB — for every handshake waiting a round trip on its
/// ServerHello, which for a load generator is every connection it has.
/// Rebuilding it from the 64-byte seed keeps §3's rule that libcrypto
/// objects live inside one call; importing the expanded decapsulation key
/// instead would be no cheaper and draws randomness (`mlKemFromSeed`).
///
/// The private material is copied in. The embedder's original outlives
/// this (`Config` owns it); `deinit` zeroes the copy.
pub const KeyShare = struct {
    group: Group,
    private: [group_client_private_bytes_max]u8,
    public: [group_client_share_bytes_max]u8,

    pub fn init(group: Group, private_key: []const u8) Error!KeyShare {
        assert(private_key.len == group.clientPrivateBytes());
        var share: KeyShare = undefined;
        share.group = group;
        @memset(&share.private, 0);
        @memcpy(share.private[0..private_key.len], private_key);
        errdefer std.crypto.secureZero(u8, &share.private);
        @memset(&share.public, 0);
        // The one multiplication — for the hybrid, one key generation and
        // one multiplication. Everything else here exists so that it
        // happens exactly once before the hello goes out.
        const public = try keySharePublic(group, private_key, &share.public);
        assert(public.len == group.clientShareBytes());
        assert(share.group == group);
        // A share that came back all zero is not a key, and every caller
        // is about to put this on the wire as its KeyShareEntry.
        assert(!std.mem.allEqual(u8, public, 0));
        return share;
    }

    pub fn deinit(self: *KeyShare) void {
        std.crypto.secureZero(u8, &self.private);
        self.* = undefined;
    }

    /// What goes in the ClientHello's KeyShareEntry.
    pub fn publicValue(self: *const KeyShare) []const u8 {
        return self.public[0..self.group.clientShareBytes()];
    }

    fn privateValue(self: *const KeyShare) []const u8 {
        return self.private[0..self.group.clientPrivateBytes()];
    }

    /// §7.4.2's shared secret from the server's share: X25519's raw
    /// output, the x-coordinate of the ECDH point, or for the hybrid the
    /// ML-KEM shared secret followed by X25519's (RFC 10024 §4.3). An
    /// all-zero X25519 result is `IdentityElement`, the abort §7.4.2
    /// names, and libcrypto refuses a point off the curve for us.
    pub fn agree(self: *const KeyShare, server_share: []const u8, out: []u8) Error![]u8 {
        assert(out.len >= self.group.sharedBytes());
        errdefer clearErrorQueue();
        // A peer value of the wrong length never reaches libcrypto: the
        // length is the peer's to choose and this is the boundary that
        // checks it (DESIGN.md §2). For the hybrid it is also RFC 10024
        // §4.2's ciphertext-length check, which is all FIPS 203 §7.3
        // asks of a decapsulator before it starts.
        if (server_share.len != self.group.serverShareBytes()) return error.IdentityElement;
        const shared = out[0..self.group.sharedBytes()];
        // Half a secret is still a secret: the hybrid writes its X25519
        // half before its ML-KEM half can fail.
        errdefer std.crypto.secureZero(u8, shared);
        switch (self.group) {
            .x25519 => try x25519Agree(
                self.private[0..x25519_key_bytes],
                self.public[0..x25519_key_bytes],
                server_share[0..x25519_key_bytes],
                shared[0..x25519_key_bytes],
            ),
            .secp256r1, .secp384r1 => try self.agreeEc(server_share, shared),
            .x25519_mlkem768 => try self.agreeHybrid(server_share, shared),
        }
        assert(shared.len == self.group.sharedBytes());
        return shared;
    }

    fn agreeEc(self: *const KeyShare, server_share: []const u8, shared: []u8) Error!void {
        assert(self.group == .secp256r1 or self.group == .secp384r1);
        assert(server_share.len == self.group.serverShareBytes());
        if (server_share[0] != 0x04) return error.IdentityElement; // §4.2.8.2: uncompressed only.
        const pkey = try ecFromKeypair(self.group, self.privateValue(), self.publicValue());
        defer c.EVP_PKEY_free(pkey);
        const peer = try ecFromPublic(self.group, server_share);
        defer c.EVP_PKEY_free(peer);
        const written = try derive(pkey, peer, shared);
        if (written != self.group.sharedBytes()) return error.LibcryptoFailed;
    }

    /// RFC 10024 §4.2–§4.3 from the client's side: decapsulate the
    /// ciphertext, agree on the X25519 half, and lay the two secrets down
    /// ML-KEM first.
    ///
    /// X25519 runs first in *time*, though not in the output: it is the
    /// half that can refuse (§7.4.2's all-zero result), and refusing there
    /// spares the ML-KEM work on a handshake that is already dead. ML-KEM
    /// itself never refuses a ciphertext of the right length — FIPS 203's
    /// implicit rejection answers a forged one with a secret the server
    /// does not hold, which fails at the server's Finished instead.
    fn agreeHybrid(self: *const KeyShare, server_share: []const u8, shared: []u8) Error!void {
        assert(self.group == .x25519_mlkem768);
        assert(server_share.len == ml_kem_768.ciphertext_bytes + x25519_key_bytes);
        assert(shared.len == ml_kem_768.shared_bytes + x25519_key_bytes);
        const seed = self.private[0..ml_kem_768.seed_bytes];
        const scalar = self.private[ml_kem_768.seed_bytes..][0..x25519_key_bytes];
        const x25519_public = self.public[ml_kem_768.encapsulation_key_bytes..][0..x25519_key_bytes];
        try x25519Agree(
            scalar,
            x25519_public,
            server_share[ml_kem_768.ciphertext_bytes..][0..x25519_key_bytes],
            shared[ml_kem_768.shared_bytes..][0..x25519_key_bytes],
        );
        try mlKemDecapsulate(
            seed,
            server_share[0..ml_kem_768.ciphertext_bytes],
            shared[0..ml_kem_768.shared_bytes],
        );
    }
};

/// One-shot agreement from the client's side, for a caller that holds no
/// `KeyShare`: build one, use it, drop it.
///
/// This pays the fixed-base multiplication `KeyShare.init` does, which is
/// exactly what holding a share avoids — so the two handshakes hold one
/// and this is for test scaffolding, which agrees once and does not care.
pub fn keyShareShared(
    group: Group,
    private_key: []const u8,
    server_share: []const u8,
    out: []u8,
) Error![]u8 {
    var share = try KeyShare.init(group, private_key);
    defer share.deinit();
    return share.agree(server_share, out);
}

/// What the server's key_share answer is made of: the share its
/// ServerHello carries and the secret both sides now hold. Both are views
/// into the caller's buffers.
pub const Encapsulation = struct {
    share: []const u8,
    shared: []const u8,
};

/// The server's half of a key exchange, KEM-shaped for every group: from
/// the client's share and the embedder's private material, the share the
/// ServerHello carries and the shared secret.
///
/// One entry point because the hybrid made the old two-step wrong. A
/// server used to build a `KeyShare` and `agree` with the client's
/// public value, which is right for a Diffie–Hellman: each side's public
/// value depends on its own scalar alone. An ML-KEM ciphertext depends on
/// the *client's* encapsulation key, so the server's share cannot exist
/// before the client's has been read. The classical groups still run as
/// they did underneath — a Diffie–Hellman is a KEM whose ciphertext is the
/// server's own public value.
pub fn encapsulate(
    group: Group,
    private_key: []const u8,
    client_share: []const u8,
    share_out: []u8,
    shared_out: []u8,
) Error!Encapsulation {
    assert(private_key.len == group.serverPrivateBytes());
    assert(share_out.len >= group.serverShareBytes());
    assert(shared_out.len >= group.sharedBytes());
    errdefer clearErrorQueue();
    // The client's length, checked at the boundary that owns it, before
    // any of it reaches libcrypto (DESIGN.md §2).
    if (client_share.len != group.clientShareBytes()) return error.IdentityElement;
    const share = share_out[0..group.serverShareBytes()];
    const shared = shared_out[0..group.sharedBytes()];
    errdefer std.crypto.secureZero(u8, shared);
    switch (group) {
        .x25519, .secp256r1, .secp384r1 => {
            // One `KeyShare` for both halves of the answer. The pair used
            // to be an agreement and a separate `keySharePublic`, which
            // multiplied by the base point twice — once inside the
            // agreement, discarded, and once for the share on the wire.
            assert(group.serverPrivateBytes() == group.clientPrivateBytes());
            var key_share = try KeyShare.init(group, private_key);
            defer key_share.deinit();
            _ = try key_share.agree(client_share, shared);
            @memcpy(share, key_share.publicValue());
        },
        .x25519_mlkem768 => try encapsulateHybrid(private_key, client_share, share, shared),
    }
    assert(!std.mem.allEqual(u8, share, 0));
    return .{ .share = share, .shared = shared };
}

/// RFC 10024 §4.2–§4.3 from the server's side: encapsulate against the
/// client's key, agree on the X25519 half, and lay out ciphertext then
/// X25519 share, ML-KEM secret then X25519 secret. X25519 first in time,
/// for the reason `KeyShare.agreeHybrid` gives.
fn encapsulateHybrid(
    private_key: []const u8,
    client_share: []const u8,
    share: []u8,
    shared: []u8,
) Error!void {
    assert(private_key.len == ml_kem_768.encapsulation_seed_bytes + x25519_key_bytes);
    assert(client_share.len == ml_kem_768.encapsulation_key_bytes + x25519_key_bytes);
    assert(share.len == ml_kem_768.ciphertext_bytes + x25519_key_bytes);
    assert(shared.len == ml_kem_768.shared_bytes + x25519_key_bytes);
    const randomness = private_key[0..ml_kem_768.encapsulation_seed_bytes];
    const scalar = private_key[ml_kem_768.encapsulation_seed_bytes..][0..x25519_key_bytes];
    var x25519_share = try KeyShare.init(.x25519, scalar);
    defer x25519_share.deinit();
    _ = try x25519_share.agree(
        client_share[ml_kem_768.encapsulation_key_bytes..],
        shared[ml_kem_768.shared_bytes..],
    );
    @memcpy(share[ml_kem_768.ciphertext_bytes..], x25519_share.publicValue());
    try mlKemEncapsulate(
        client_share[0..ml_kem_768.encapsulation_key_bytes],
        randomness,
        share[0..ml_kem_768.ciphertext_bytes],
        shared[0..ml_kem_768.shared_bytes],
    );
}

/// X25519 with both of our halves in hand (`x25519FromKeypair`), against
/// the peer's u-coordinate.
fn x25519Agree(
    private_key: *const [x25519_key_bytes]u8,
    public_key: *const [x25519_key_bytes]u8,
    peer_public: *const [x25519_key_bytes]u8,
    out: *[x25519_key_bytes]u8,
) Error!void {
    const pkey = try x25519FromKeypair(private_key, public_key);
    defer c.EVP_PKEY_free(pkey);
    const peer = c.EVP_PKEY_new_raw_public_key(
        c.EVP_PKEY_X25519,
        null,
        peer_public,
        x25519_key_bytes,
    ) orelse return error.LibcryptoFailed;
    defer c.EVP_PKEY_free(peer);
    const written = try derive(pkey, peer, out);
    if (written != x25519_key_bytes) return error.LibcryptoFailed;
}

/// `EVP_PKEY_derive` into `out`, with §7.4.2's all-zero abort. libcrypto
/// already rejects the low-order X25519 result and a peer key on another
/// curve; checking the negative space here keeps the guarantee ours, not
/// OpenSSL's.
fn derive(pkey: *c.EVP_PKEY, peer: *c.EVP_PKEY, out: []u8) Error!usize {
    assert(out.len >= x25519_key_bytes);
    assert(out.len <= group_shared_bytes_max);
    const ctx = c.EVP_PKEY_CTX_new(pkey, null) orelse return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_derive_init(ctx) != 1) return error.LibcryptoFailed;
    if (c.EVP_PKEY_derive_set_peer(ctx, peer) != 1) return error.IdentityElement;
    var shared_len: usize = out.len;
    if (c.EVP_PKEY_derive(ctx, out.ptr, &shared_len) != 1) return error.IdentityElement;
    if (shared_len > out.len) return error.LibcryptoFailed;
    if (std.mem.allEqual(u8, out[0..shared_len], 0)) return error.IdentityElement;
    return shared_len;
}

/// ML-KEM-768 key generation from the embedder's seed (FIPS 203 §7.1,
/// ML-KEM.KeyGen_internal(d, z)), as an `EVP_PKEY` holding both keys.
///
/// Generated rather than imported, and the difference is libcrypto's own
/// RNG. The default provider runs a pairwise consistency test on every
/// ML-KEM *private*-key import (`ml_kem_import` → `ml_kem_pairwise_test`,
/// whose default type is "random"): an encapsulation under fresh
/// randomness and a decapsulation, which we would pay for and could not
/// replay. Generation from a seed runs no such test outside FIPS mode and
/// draws nothing — `ossl_ml_kem_genkey` reads the seed it was handed.
///
/// The parameter is looked for before it is set, the way
/// `requireDeterministicNonce` looks for RFC 6979's: a provider that did
/// not know "seed" would generate from its own RNG and still succeed,
/// which is the one outcome the no-randomness rule cannot survive
/// quietly. libcrypto copies the seed and cleanses its copy after use.
fn mlKemFromSeed(seed: *const [ml_kem_768.seed_bytes]u8) Error!*c.EVP_PKEY {
    const ctx = c.EVP_PKEY_CTX_new_from_name(null, ml_kem_768.algorithm.ptr, null) orelse
        return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_keygen_init(ctx) != 1) return error.LibcryptoFailed;
    try requireSettable(ctx, c.OSSL_PKEY_PARAM_ML_KEM_SEED);
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_PKEY_PARAM_ML_KEM_SEED, @constCast(seed), seed.len),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_PKEY_CTX_set_params(ctx, &params) != 1) return error.LibcryptoFailed;
    var pkey: ?*c.EVP_PKEY = null;
    if (c.EVP_PKEY_generate(ctx, &pkey) != 1) return error.LibcryptoFailed;
    return pkey orelse error.LibcryptoFailed;
}

/// A deterministic input the provider will honour, or a refusal. Asked of
/// the operation the context is initialised for, which is where libcrypto
/// answers it; a provider that does not list the parameter would ignore
/// it and use its own RNG.
fn requireSettable(ctx: *c.EVP_PKEY_CTX, name: [*:0]const u8) Error!void {
    const settable = c.EVP_PKEY_CTX_settable_params(ctx);
    if (settable == null) return error.LibcryptoFailed;
    if (c.OSSL_PARAM_locate_const(settable, name) == null) return error.LibcryptoFailed;
}

/// The encapsulation key ML-KEM-768 key generation derives from `seed`.
fn mlKemPublic(
    seed: *const [ml_kem_768.seed_bytes]u8,
    out: *[ml_kem_768.encapsulation_key_bytes]u8,
) Error!void {
    const pkey = try mlKemFromSeed(seed);
    defer c.EVP_PKEY_free(pkey);
    var public_len: usize = out.len;
    if (c.EVP_PKEY_get_raw_public_key(pkey, out, &public_len) != 1) return error.LibcryptoFailed;
    if (public_len != ml_kem_768.encapsulation_key_bytes) return error.LibcryptoFailed;
}

/// FIPS 203 §7.3's ML-KEM.Decaps under the key `seed` generates. Never a
/// refusal for a ciphertext of the right length — implicit rejection
/// answers a forged one with a secret nobody else holds, and that is the
/// standard's answer rather than a gap — so a failure here is libcrypto's
/// own, which RFC 10024 §4.2 answers with internal_error.
fn mlKemDecapsulate(
    seed: *const [ml_kem_768.seed_bytes]u8,
    ciphertext: *const [ml_kem_768.ciphertext_bytes]u8,
    out: *[ml_kem_768.shared_bytes]u8,
) Error!void {
    const pkey = try mlKemFromSeed(seed);
    defer c.EVP_PKEY_free(pkey);
    const ctx = c.EVP_PKEY_CTX_new_from_pkey(null, pkey, null) orelse return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_decapsulate_init(ctx, null) != 1) return error.LibcryptoFailed;
    var shared_len: usize = out.len;
    if (c.EVP_PKEY_decapsulate(ctx, out, &shared_len, ciphertext, ciphertext.len) != 1) {
        return error.LibcryptoFailed;
    }
    if (shared_len != ml_kem_768.shared_bytes) return error.LibcryptoFailed;
}

/// The client's encapsulation key as a public-only `EVP_PKEY`. Import is
/// where FIPS 203 §7.2's encapsulation key check happens —
/// `ossl_ml_kem_parse_public_key` refuses a coefficient not reduced mod q
/// — so a key that fails it surfaces from `pkeyFromBuilder` as
/// `IdentityElement`, the illegal_parameter RFC 10024 §4.2 asks for.
/// Public-only on purpose as well: the pairwise test that makes a private
/// import draw randomness needs a private key to run.
fn mlKemFromPublic(
    encapsulation_key: *const [ml_kem_768.encapsulation_key_bytes]u8,
) Error!*c.EVP_PKEY {
    const builder = c.OSSL_PARAM_BLD_new() orelse return error.LibcryptoFailed;
    defer c.OSSL_PARAM_BLD_free(builder);
    if (c.OSSL_PARAM_BLD_push_octet_string(
        builder,
        c.OSSL_PKEY_PARAM_PUB_KEY,
        encapsulation_key,
        encapsulation_key.len,
    ) != 1) return error.LibcryptoFailed;
    return pkeyFromBuilder(ml_kem_768.algorithm, builder, c.EVP_PKEY_PUBLIC_KEY);
}

/// FIPS 203 §7.2's ML-KEM.Encaps against the client's key, with the
/// embedder's `m` as its randomness: the provider's "ikme"
/// (`OSSL_KEM_PARAM_IKME`), which it takes for exactly one encapsulation
/// and cleanses. Looked for before it is set, for the reason
/// `mlKemFromSeed` gives — without it the provider encapsulates under its
/// own RNG and succeeds.
fn mlKemEncapsulate(
    encapsulation_key: *const [ml_kem_768.encapsulation_key_bytes]u8,
    randomness: *const [ml_kem_768.encapsulation_seed_bytes]u8,
    ciphertext: *[ml_kem_768.ciphertext_bytes]u8,
    shared: *[ml_kem_768.shared_bytes]u8,
) Error!void {
    const pkey = try mlKemFromPublic(encapsulation_key);
    defer c.EVP_PKEY_free(pkey);
    const ctx = c.EVP_PKEY_CTX_new_from_pkey(null, pkey, null) orelse return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_encapsulate_init(ctx, null) != 1) return error.LibcryptoFailed;
    try requireSettable(ctx, c.OSSL_KEM_PARAM_IKME);
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_KEM_PARAM_IKME, @constCast(randomness), randomness.len),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_PKEY_CTX_set_params(ctx, &params) != 1) return error.LibcryptoFailed;
    var ciphertext_len: usize = ciphertext.len;
    var shared_len: usize = shared.len;
    if (c.EVP_PKEY_encapsulate(ctx, ciphertext, &ciphertext_len, shared, &shared_len) != 1) {
        return error.LibcryptoFailed;
    }
    if (ciphertext_len != ml_kem_768.ciphertext_bytes) return error.LibcryptoFailed;
    if (shared_len != ml_kem_768.shared_bytes) return error.LibcryptoFailed;
}

/// An X25519 `EVP_PKEY` carrying both halves, so that
/// `ossl_ecx_key_fromdata` takes the public one as given rather than
/// multiplying for it. `EVP_PKEY_new_raw_private_key` cannot express
/// this — it builds a params array with the private key alone.
fn x25519FromKeypair(
    private_key: *const [x25519_key_bytes]u8,
    public_key: *const [x25519_key_bytes]u8,
) Error!*c.EVP_PKEY {
    const builder = c.OSSL_PARAM_BLD_new() orelse return error.LibcryptoFailed;
    defer c.OSSL_PARAM_BLD_free(builder);
    if (c.OSSL_PARAM_BLD_push_octet_string(
        builder,
        c.OSSL_PKEY_PARAM_PRIV_KEY,
        private_key,
        x25519_key_bytes,
    ) != 1) return error.LibcryptoFailed;
    if (c.OSSL_PARAM_BLD_push_octet_string(
        builder,
        c.OSSL_PKEY_PARAM_PUB_KEY,
        public_key,
        x25519_key_bytes,
    ) != 1) return error.LibcryptoFailed;
    return pkeyFromBuilder("X25519", builder, c.EVP_PKEY_KEYPAIR);
}

/// Build an EC `EVP_PKEY` from a scalar and the point it implies. The
/// point is passed in rather than computed: `fromdata` does not derive
/// the public half from the private, and a keypair selection without it
/// is rejected, so somebody has to supply it — and `KeyShare` already
/// has.
fn ecFromKeypair(group: Group, private_key: []const u8, public_key: []const u8) Error!*c.EVP_PKEY {
    const bn = c.BN_bin2bn(private_key.ptr, @intCast(private_key.len), null) orelse
        return error.LibcryptoFailed;
    defer c.BN_clear_free(bn);
    const builder = c.OSSL_PARAM_BLD_new() orelse return error.LibcryptoFailed;
    defer c.OSSL_PARAM_BLD_free(builder);
    const name = group.curveName();
    if (c.OSSL_PARAM_BLD_push_utf8_string(
        builder,
        c.OSSL_PKEY_PARAM_GROUP_NAME,
        name.ptr,
        name.len,
    ) != 1) return error.LibcryptoFailed;
    if (c.OSSL_PARAM_BLD_push_BN(builder, c.OSSL_PKEY_PARAM_PRIV_KEY, bn) != 1)
        return error.LibcryptoFailed;
    if (c.OSSL_PARAM_BLD_push_octet_string(
        builder,
        c.OSSL_PKEY_PARAM_PUB_KEY,
        public_key.ptr,
        public_key.len,
    ) != 1) return error.LibcryptoFailed;
    return pkeyFromBuilder("EC", builder, c.EVP_PKEY_KEYPAIR);
}

/// The peer's point, as an uncompressed SEC1 octet string. libcrypto
/// rejects a point that is not on the curve at import, which is where
/// §4.2.8.2's validation actually happens.
fn ecFromPublic(group: Group, peer_public: []const u8) Error!*c.EVP_PKEY {
    const builder = c.OSSL_PARAM_BLD_new() orelse return error.LibcryptoFailed;
    defer c.OSSL_PARAM_BLD_free(builder);
    const name = group.curveName();
    if (c.OSSL_PARAM_BLD_push_utf8_string(
        builder,
        c.OSSL_PKEY_PARAM_GROUP_NAME,
        name.ptr,
        name.len,
    ) != 1) return error.LibcryptoFailed;
    if (c.OSSL_PARAM_BLD_push_octet_string(
        builder,
        c.OSSL_PKEY_PARAM_PUB_KEY,
        peer_public.ptr,
        peer_public.len,
    ) != 1) return error.LibcryptoFailed;
    return pkeyFromBuilder("EC", builder, c.EVP_PKEY_PUBLIC_KEY);
}

fn pkeyFromBuilder(
    algorithm: [:0]const u8,
    builder: *c.OSSL_PARAM_BLD,
    selection: c_int,
) Error!*c.EVP_PKEY {
    const params = c.OSSL_PARAM_BLD_to_param(builder) orelse return error.LibcryptoFailed;
    defer c.OSSL_PARAM_free(params);
    const ctx = c.EVP_PKEY_CTX_new_from_name(null, algorithm.ptr, null) orelse
        return error.LibcryptoFailed;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_fromdata_init(ctx) != 1) return error.LibcryptoFailed;
    var pkey: ?*c.EVP_PKEY = null;
    if (c.EVP_PKEY_fromdata(ctx, &pkey, selection, params) != 1) return error.IdentityElement;
    return pkey orelse error.LibcryptoFailed;
}

/// Recover the public half of an X25519 private key.
pub fn x25519Public(
    private_key: *const [x25519_key_bytes]u8,
    out: *[x25519_key_bytes]u8,
) Error!void {
    errdefer clearErrorQueue();
    const pkey = c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_X25519, null, private_key, x25519_key_bytes) orelse
        return error.LibcryptoFailed;
    defer c.EVP_PKEY_free(pkey);
    var public_len: usize = x25519_key_bytes;
    if (c.EVP_PKEY_get_raw_public_key(pkey, out, &public_len) != 1) return error.LibcryptoFailed;
    if (public_len != x25519_key_bytes) return error.LibcryptoFailed;
    assert(!std.mem.allEqual(u8, out, 0));
}

/// The two signature schemes zssl will ever hold a private key for
/// (RFC 8446 §4.2.3 code points). RSA is a policy exclusion, not a gap.
pub const SignatureScheme = enum(u16) {
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    /// §4.4.3 forbids rsa_pkcs1_* in CertificateVerify, so an RSA leaf
    /// signs PSS or not at all. All three digests, because the choice is
    /// the *peer's*: a client that offers only rsa_pss_rsae_sha384 is a
    /// client we can still answer, and refusing it would be a handshake
    /// failure over a digest we hold.
    rsa_pss_rsae_sha256 = 0x0804,
    rsa_pss_rsae_sha384 = 0x0805,
    rsa_pss_rsae_sha512 = 0x0806,

    /// Null for every code point outside the five, which is how §4.4.3's
    /// "not offered" case is told from a signature that simply failed.
    pub fn fromWire(wire: u16) ?SignatureScheme {
        return std.enums.fromInt(SignatureScheme, wire);
    }

    /// Which key an embedder must hold to answer this scheme. The
    /// pairing is fixed by §4.4.3, so a scheme against the wrong kind of
    /// leaf is the peer's error rather than a signature to attempt.
    pub fn keyKind(scheme: SignatureScheme) enum { ecdsa, rsa } {
        return switch (scheme) {
            .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => .ecdsa,
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => .rsa,
        };
    }

    fn digest(scheme: SignatureScheme) *const c.EVP_MD {
        return switch (scheme) {
            .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256 => c.EVP_sha256(),
            .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha384 => c.EVP_sha384(),
            .rsa_pss_rsae_sha512 => c.EVP_sha512(),
        } orelse unreachable; // Statically-linked digests always exist.
    }

    fn isRsaPss(scheme: SignatureScheme) bool {
        return switch (scheme) {
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => true,
            .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => false,
        };
    }
};

/// The most schemes one key admits: an RSA modulus signs PSS under any of
/// three digests, an EC key under exactly the one its curve names.
pub const schemes_max: u8 = 3;

/// A DER ECDSA-Sig-Value is at most 72 bytes for P-256 and 104 for P-384;
/// an RSA-PSS signature is exactly the modulus, which `Signer.fromPem`
/// bounds at 4096 bits. The larger of the two is the buffer everything
/// downstream sizes against.
pub const signature_bytes_max: u16 = 512;

/// The RSA moduli we will sign with. The floor is what PSS-SHA256 with a
/// digest-length salt needs before it is worth anything and what the
/// public web has used for a decade; the ceiling is what
/// `signature_bytes_max` reserves, refused at load rather than discovered
/// mid-flight.
pub const rsa_bits_min: u32 = 2048;
pub const rsa_bits_max: u32 = 4096;

/// A signing key held as a libcrypto `EVP_PKEY` — ECDSA P-256/P-384, or
/// RSA under PSS. Lives from credential load to shutdown; each `sign`
/// call creates and frees one digest context through the hooked
/// allocator — handshake-time cost, never per-record.
/// §4.4.3's PSS parameters, spelled out rather than left to libcrypto's
/// default: an RSA `EVP_PKEY` signs PKCS#1 v1.5 unless told otherwise,
/// and v1.5 is the one padding TLS 1.3 forbids in CertificateVerify. The
/// salt is the digest's own length and MGF1 uses the same digest, which
/// is what §4.4.3 requires and what a peer will check.
fn configureRsaPss(scheme: SignatureScheme, pkey_ctx: ?*c.EVP_PKEY_CTX) SignError!void {
    if (!scheme.isRsaPss()) return;
    const ctx = pkey_ctx orelse return error.LibcryptoFailed;
    if (c.EVP_PKEY_CTX_set_rsa_padding(ctx, c.RSA_PKCS1_PSS_PADDING) <= 0) {
        return error.LibcryptoFailed;
    }
    if (c.EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, c.RSA_PSS_SALTLEN_DIGEST) <= 0) {
        return error.LibcryptoFailed;
    }
    if (c.EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, scheme.digest()) <= 0) {
        return error.LibcryptoFailed;
    }
}

pub const Signer = struct {
    pkey: *c.EVP_PKEY,
    /// Every scheme this key can sign under, in our preference order.
    /// The peer picks from it: §4.4.2 requires the CertificateVerify to
    /// name a scheme the client offered, and an RSA key admits three.
    schemes: [schemes_max]SignatureScheme,
    scheme_count: u8,
    /// Opt-in RFC 6979 nonces make the signature — and through DER
    /// integer trimming, the flight length — a pure function of key and
    /// transcript, which is what seeded-simulation replay needs. Off in
    /// production: hedged random nonces are the conservative default.
    deterministic_nonces: bool,

    /// Load a PEM private key and classify it. Everything outside the
    /// policy — a curve we do not sign on, an RSA modulus outside
    /// `rsa_bits_min`..`rsa_bits_max` — is refused here, at load, where
    /// the operator can read the error rather than meeting it mid-flight
    /// with a client already waiting on a flight.
    pub fn fromPem(key_pem: []const u8, deterministic_nonces: bool) SignError!Signer {
        errdefer clearErrorQueue();
        assert(key_pem.len >= 1);
        assert(key_pem.len <= 1 << 20);
        const bio = c.BIO_new_mem_buf(key_pem.ptr, @intCast(key_pem.len)) orelse
            return error.LibcryptoFailed;
        defer _ = c.BIO_free(bio);
        const pkey = c.PEM_read_bio_PrivateKey(bio, null, null, null) orelse
            return error.UnsupportedKey;
        errdefer c.EVP_PKEY_free(pkey);

        const bits = c.EVP_PKEY_get_bits(pkey);
        var schemes: [schemes_max]SignatureScheme = undefined;
        var count: u8 = 0;
        if (c.EVP_PKEY_is_a(pkey, "EC") == 1) {
            schemes[0] = switch (bits) {
                256 => .ecdsa_secp256r1_sha256,
                384 => .ecdsa_secp384r1_sha384,
                else => return error.UnsupportedKey,
            };
            count = 1;
        } else if (c.EVP_PKEY_is_a(pkey, "RSA") == 1) {
            if (bits < rsa_bits_min or bits > rsa_bits_max) return error.UnsupportedKey;
            // PSS draws a fresh salt per signature, so a signature over
            // the same transcript is never the same bytes twice. An
            // embedder that asked for replayable flights has to be told
            // it cannot have them with this key, not quietly given random
            // ones — the same loudness the ECDSA path gets from
            // `requireDeterministicNonce`.
            if (deterministic_nonces) return error.DeterministicNonceUnsupported;
            schemes[0] = .rsa_pss_rsae_sha256;
            schemes[1] = .rsa_pss_rsae_sha384;
            schemes[2] = .rsa_pss_rsae_sha512;
            count = 3;
        } else return error.UnsupportedKey;
        assert(count >= 1);
        assert(count <= schemes_max);
        return .{
            .pkey = pkey,
            .schemes = schemes,
            .scheme_count = count,
            .deterministic_nonces = deterministic_nonces,
        };
    }

    pub fn deinit(self: *Signer) void {
        assert(self.scheme_count >= 1);
        c.EVP_PKEY_free(self.pkey);
        self.* = undefined;
    }

    /// What this key can sign under, in our preference order — the list
    /// a server intersects with the client's signature_algorithms.
    pub fn supported(self: *const Signer) []const SignatureScheme {
        assert(self.scheme_count >= 1);
        assert(self.scheme_count <= schemes_max);
        return self.schemes[0..self.scheme_count];
    }

    /// Sign `content` (the full CertificateVerify content structure — the
    /// digest happens inside). Returns the DER signature written into `out`.
    pub fn sign(
        self: *const Signer,
        scheme: SignatureScheme,
        content: []const u8,
        out: []u8,
    ) SignError![]const u8 {
        errdefer clearErrorQueue();
        assert(content.len >= 1);
        assert(out.len >= signature_bytes_max);
        // The caller chose from `supported`; anything else would sign
        // under a digest this key does not admit.
        assert(std.mem.indexOfScalar(SignatureScheme, self.supported(), scheme) != null);
        const ctx = c.EVP_MD_CTX_new() orelse return error.LibcryptoFailed;
        defer c.EVP_MD_CTX_free(ctx);

        var pkey_ctx: ?*c.EVP_PKEY_CTX = null;
        if (c.EVP_DigestSignInit(ctx, &pkey_ctx, scheme.digest(), null, self.pkey) != 1)
            return error.LibcryptoFailed;
        try configureRsaPss(scheme, pkey_ctx);
        if (self.deterministic_nonces) try requireDeterministicNonce(pkey_ctx);
        if (c.EVP_DigestSignUpdate(ctx, content.ptr, content.len) != 1) return error.LibcryptoFailed;

        var required: usize = 0;
        if (c.EVP_DigestSignFinal(ctx, null, &required) != 1) return error.LibcryptoFailed;
        if (required > out.len) return error.LibcryptoFailed;
        var written: usize = out.len;
        if (c.EVP_DigestSignFinal(ctx, out.ptr, &written) != 1) return error.LibcryptoFailed;
        assert(written >= 8);
        assert(written <= signature_bytes_max);
        return out[0..written];
    }

    /// Verify a DER signature over `content` against this key's public
    /// half. Test-side tooling: the independent verification paths are
    /// `std.crypto` in the test client and real peers in interop.
    pub fn verify(
        self: *const Signer,
        scheme: SignatureScheme,
        content: []const u8,
        signature: []const u8,
    ) SignError!void {
        errdefer clearErrorQueue();
        assert(content.len >= 1);
        assert(signature.len >= 8);
        assert(std.mem.indexOfScalar(SignatureScheme, self.supported(), scheme) != null);
        const ctx = c.EVP_MD_CTX_new() orelse return error.LibcryptoFailed;
        defer c.EVP_MD_CTX_free(ctx);
        var pkey_ctx: ?*c.EVP_PKEY_CTX = null;
        if (c.EVP_DigestVerifyInit(ctx, &pkey_ctx, scheme.digest(), null, self.pkey) != 1)
            return error.LibcryptoFailed;
        try configureRsaPss(scheme, pkey_ctx);
        if (c.EVP_DigestVerifyUpdate(ctx, content.ptr, content.len) != 1) return error.LibcryptoFailed;
        if (c.EVP_DigestVerifyFinal(ctx, signature.ptr, signature.len) != 1)
            return error.SignatureInvalid;
    }
};

pub const VerifyError = Error || error{
    /// The octet string is not a public key on the scheme's curve —
    /// wrong length, not a point encoding, or not on the curve.
    /// libcrypto validates at import, and this is that refusal.
    BadPublicKey,
    /// The signature did not verify against the key.
    SignatureInvalid,
};

/// Verify a *peer's* ECDSA signature against a public key we were handed,
/// as a SEC1 octet string — the CertificateVerify path.
///
/// `Signer.verify` is the same operation from the other side of a keypair
/// we loaded ourselves, and is test-side tooling. This one is production:
/// the key, the signature and the content all came off the wire, and only
/// the content was assembled by us.
///
/// The two failures are kept apart because the caller owes the peer
/// different alerts for them. `BadPublicKey` is a leaf we cannot use;
/// `SignatureInvalid` is a signature that did not check out. libcrypto
/// re-encodes the DER ECDSA-Sig-Value and compares it against the input
/// before verifying, so a non-canonical encoding lands in the second —
/// the same strictness `std.crypto`'s `Signature.fromDer` applied, which
/// matters because BoGo asks for it.
pub fn verifyEcdsa(
    scheme: SignatureScheme,
    public_key_sec1: []const u8,
    content: []const u8,
    signature_der: []const u8,
) VerifyError!void {
    errdefer clearErrorQueue();
    assert(content.len >= 1);
    assert(signature_der.len >= 1);
    // The caller chose an ECDSA scheme; RSA-PSS has no curve to name.
    assert(!scheme.isRsaPss());
    const group: Group = switch (scheme) {
        .ecdsa_secp256r1_sha256 => .secp256r1,
        .ecdsa_secp384r1_sha384 => .secp384r1,
        else => unreachable, // The assert above admitted only these two.
    };

    // Point validation happens here, at import, exactly as it does for a
    // KeyShareEntry: a point off the curve never reaches the verifier.
    const pkey = ecFromPublic(group, public_key_sec1) catch |err| return switch (err) {
        error.IdentityElement => error.BadPublicKey,
        else => err,
    };
    defer c.EVP_PKEY_free(pkey);

    const ctx = c.EVP_MD_CTX_new() orelse return error.LibcryptoFailed;
    defer c.EVP_MD_CTX_free(ctx);
    if (c.EVP_DigestVerifyInit(ctx, null, scheme.digest(), null, pkey) != 1)
        return error.LibcryptoFailed;
    if (c.EVP_DigestVerifyUpdate(ctx, content.ptr, content.len) != 1)
        return error.LibcryptoFailed;
    if (c.EVP_DigestVerifyFinal(ctx, signature_der.ptr, signature_der.len) != 1)
        return error.SignatureInvalid;
}

/// The settable-params probe first: `EVP_PKEY_CTX_set_params` can succeed
/// while the provider ignores an unknown key, and a silently random nonce
/// is precisely the failure the option exists to prevent.
fn requireDeterministicNonce(pkey_ctx: ?*c.EVP_PKEY_CTX) SignError!void {
    // DigestSignInit populated this or failed; a null here would probe
    // the provider's global params and "succeed" vacuously.
    assert(pkey_ctx != null);
    const settable = c.EVP_PKEY_CTX_settable_params(pkey_ctx);
    if (c.OSSL_PARAM_locate_const(settable, c.OSSL_SIGNATURE_PARAM_NONCE_TYPE) == null)
        return error.DeterministicNonceUnsupported;
    var nonce_type: c_uint = 1; // 1 = deterministic-k (RFC 6979).
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_uint(c.OSSL_SIGNATURE_PARAM_NONCE_TYPE, &nonce_type),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_PKEY_CTX_set_params(pkey_ctx, &params) != 1) return error.LibcryptoFailed;
}

test "AEAD differential against std.crypto, all three suites" {
    // Two implementations sharing no code agreeing on the same bytes is
    // the cheapest strong oracle available offline. Lengths cover empty,
    // sub-block, block-straddling, and a full record's order of magnitude.
    const lengths = [_]usize{ 0, 1, 16, 17, 1000 };
    var plaintext: [1000]u8 = undefined;
    for (&plaintext, 0..) |*byte, index| byte.* = @truncate(index *% 31);
    const additional_data = "zssl differential aad";
    const nonce: [12]u8 = @splat(0xa5);

    inline for (.{
        .{ CipherSuite.aes_128_gcm_sha256, std.crypto.aead.aes_gcm.Aes128Gcm },
        .{ CipherSuite.aes_256_gcm_sha384, std.crypto.aead.aes_gcm.Aes256Gcm },
        .{ CipherSuite.chacha20_poly1305_sha256, std.crypto.aead.chacha_poly.ChaCha20Poly1305 },
    }) |pair| {
        const suite = pair[0];
        const Std = pair[1];
        var key: [suite.keyBytes()]u8 = undefined;
        for (&key, 0..) |*byte, index| byte.* = @truncate(index + 7);

        var aead = try AeadKey.init(suite, &key);
        defer aead.deinit();

        for (lengths) |length| {
            var ours: [1000]u8 = undefined;
            var ours_tag: [tag_bytes]u8 = undefined;
            try aead.seal(&nonce, additional_data, plaintext[0..length], ours[0..length], &ours_tag);

            var theirs: [1000]u8 = undefined;
            var theirs_tag: [Std.tag_length]u8 = undefined;
            Std.encrypt(theirs[0..length], &theirs_tag, plaintext[0..length], additional_data, nonce, key);

            try std.testing.expectEqualSlices(u8, theirs[0..length], ours[0..length]);
            try std.testing.expectEqualSlices(u8, &theirs_tag, &ours_tag);

            // Round-trip, then the negative space: a flipped tag bit fails.
            var opened: [1000]u8 = undefined;
            try aead.open(&nonce, additional_data, ours[0..length], &ours_tag, opened[0..length]);
            try std.testing.expectEqualSlices(u8, plaintext[0..length], opened[0..length]);
            ours_tag[0] ^= 1;
            try std.testing.expectError(
                error.AuthenticationFailed,
                aead.open(&nonce, additional_data, ours[0..length], &ours_tag, opened[0..length]),
            );
        }
    }
}

test "SHA-2 differential against std.crypto: one-shot, split, snapshot, HMAC" {
    // std's SHA-2 shares no code with libcrypto's. Agreement at every
    // length across both block sizes' padding edges (55/56, 111/112), at
    // every split point, and through a by-value snapshot is the oracle the
    // transcript, the key schedule and HKDF rest on.
    var input: [300]u8 = undefined;
    for (&input, 0..) |*byte, index| byte.* = @truncate(index *% 151 +% 7);

    inline for (.{
        .{ Sha256, std.crypto.hash.sha2.Sha256 },
        .{ Sha384, std.crypto.hash.sha2.Sha384 },
    }) |pair| {
        const Ours = pair[0];
        const Std = pair[1];
        comptime assert(Ours.digest_length == Std.digest_length);
        comptime assert(Ours.block_length == Std.block_length);
        var whole: [Std.digest_length]u8 = undefined;
        Std.hash(&input, &whole, .{});

        for (0..input.len + 1) |length| {
            var ours: [Ours.digest_length]u8 = undefined;
            var theirs: [Std.digest_length]u8 = undefined;
            Ours.hash(input[0..length], &ours, .{});
            Std.hash(input[0..length], &theirs, .{});
            try std.testing.expectEqualSlices(u8, &theirs, &ours);

            // Two pieces split at `length`, snapshotted by value at the
            // split the way `Transcript.currentHash` does: the copy
            // finalizes the prefix, the original goes on to the whole.
            var state = Ours.init(.{});
            state.update(input[0..length]);
            var snapshot = state;
            state.update(input[length..]);
            snapshot.final(&ours);
            try std.testing.expectEqualSlices(u8, &theirs, &ours);
            state.final(&ours);
            try std.testing.expectEqualSlices(u8, &whole, &ours);
        }

        var bytewise = Ours.init(.{});
        for (0..input.len) |index| bytewise.update(input[index..][0..1]);
        var ours: [Ours.digest_length]u8 = undefined;
        bytewise.final(&ours);
        try std.testing.expectEqualSlices(u8, &whole, &ours);

        // HMAC over it, keys either side of a block: a longer key is
        // hashed first, which is the one path through `hash` HMAC takes.
        const Hmac = std.crypto.auth.hmac.Hmac;
        for ([_]usize{ 0, 13, Ours.block_length, Ours.block_length + 1, 200 }) |key_length| {
            var ours_mac: [Ours.digest_length]u8 = undefined;
            var theirs_mac: [Std.digest_length]u8 = undefined;
            Hmac(Ours).create(&ours_mac, &input, input[0..key_length]);
            Hmac(Std).create(&theirs_mac, &input, input[0..key_length]);
            try std.testing.expectEqualSlices(u8, &theirs_mac, &ours_mac);
        }
    }
}

test "signer: classification, round-trip, and RFC 6979 determinism" {
    const key_pem = @embedFile("../testdata/key.pem");
    const content = "TLS 1.3 test content, signed twice";

    var deterministic = try Signer.fromPem(key_pem, true);
    defer deterministic.deinit();
    const p256 = SignatureScheme.ecdsa_secp256r1_sha256;
    try std.testing.expectEqualSlices(
        SignatureScheme,
        &.{p256},
        deterministic.supported(),
    );

    var first_buffer: [signature_bytes_max]u8 = undefined;
    var second_buffer: [signature_bytes_max]u8 = undefined;
    const first = try deterministic.sign(p256, content, &first_buffer);
    const second = try deterministic.sign(p256, content, &second_buffer);
    // RFC 6979: same key, same content — the same signature, bit for bit.
    try std.testing.expectEqualSlices(u8, first, second);
    try deterministic.verify(p256, content, first);

    // Negative space: a tampered signature and tampered content both fail.
    var tampered_buffer: [signature_bytes_max]u8 = undefined;
    @memcpy(tampered_buffer[0..first.len], first);
    tampered_buffer[first.len - 1] ^= 1;
    try std.testing.expectError(error.SignatureInvalid, deterministic.verify(p256, content, tampered_buffer[0..first.len]));
    try std.testing.expectError(error.SignatureInvalid, deterministic.verify(p256, "TLS 1.3 test content, signed 0nce", first));

    // Hedged (default) nonces: two signatures over the same content differ.
    var hedged = try Signer.fromPem(key_pem, false);
    defer hedged.deinit();
    const third = try hedged.sign(p256, content, &first_buffer);
    const fourth = try hedged.sign(p256, content, &second_buffer);
    try std.testing.expect(!std.mem.eql(u8, third, fourth));
    try hedged.verify(p256, content, third);
    try hedged.verify(p256, content, fourth);
}

test "an RSA key offers all three PSS digests and signs under each" {
    const key_pem = @embedFile("../testdata/rsa2048-key.pem");
    const content = "TLS 1.3 CertificateVerify content, PSS";

    var signer = try Signer.fromPem(key_pem, false);
    defer signer.deinit();
    // The digest is the peer's choice among these, never ours alone.
    try std.testing.expectEqualSlices(
        SignatureScheme,
        &.{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 },
        signer.supported(),
    );

    var buffer: [signature_bytes_max]u8 = undefined;
    for (signer.supported()) |scheme| {
        const signature = try signer.sign(scheme, content, &buffer);
        // PSS emits exactly the modulus, and a v1.5 signature would too —
        // what separates them is that verification is configured for PSS
        // on both sides, so a v1.5 signature would not round-trip here.
        try std.testing.expectEqual(@as(usize, 256), signature.len);
        try signer.verify(scheme, content, signature);
    }

    // Negative space: a fresh salt per signature means PSS is never
    // reproducible, which is why deterministic nonces are refused at load.
    var first: [signature_bytes_max]u8 = undefined;
    var second: [signature_bytes_max]u8 = undefined;
    const a = try signer.sign(.rsa_pss_rsae_sha256, content, &first);
    const b = try signer.sign(.rsa_pss_rsae_sha256, content, &second);
    try std.testing.expect(!std.mem.eql(u8, a, b));
}

test "signer refuses what policy excludes" {
    // An Ed25519 key is a fine key for someone else's TLS library.
    const ed25519_pem =
        "-----BEGIN PRIVATE KEY-----\n" ++
        "MC4CAQAwBQYDK2VwBCIEIFf+dQTz6cUdWa5TXBWSGCNjZfbWEUxTAKF+bmKlbYzR\n" ++
        "-----END PRIVATE KEY-----\n";
    try std.testing.expectError(error.UnsupportedKey, Signer.fromPem(ed25519_pem, false));
}

test "P-256 and P-384 key exchange agree with std.crypto and with themselves" {
    const std_curves = .{
        .{ Group.secp256r1, std.crypto.ecc.P256 },
        .{ Group.secp384r1, std.crypto.ecc.P384 },
    };
    inline for (std_curves) |pair| {
        const group: Group = pair[0];
        const Curve = pair[1];
        const private_bytes = comptime group.clientPrivateBytes();

        // Two scalars an embedder might have handed us. Fixed, because
        // zssl draws no randomness and neither does its test suite.
        var alice: [group_client_private_bytes_max]u8 = undefined;
        var bob: [group_client_private_bytes_max]u8 = undefined;
        for (0..private_bytes) |i| {
            alice[i] = @intCast((i * 7 + 3) & 0x7f);
            bob[i] = @intCast((i * 11 + 5) & 0x7f);
        }

        var alice_public: [group_client_share_bytes_max]u8 = undefined;
        var bob_public: [group_client_share_bytes_max]u8 = undefined;
        const alice_share = try keySharePublic(group, alice[0..private_bytes], &alice_public);
        const bob_share = try keySharePublic(group, bob[0..private_bytes], &bob_public);
        try std.testing.expectEqual(@as(usize, group.clientShareBytes()), alice_share.len);
        try std.testing.expectEqual(@as(u8, 0x04), alice_share[0]); // §4.2.8.2: uncompressed.

        // Oracle one: `std.crypto`'s own scalar multiplication, which
        // shares no line of code with libcrypto's.
        const expected = try Curve.basePoint.mul(alice[0..private_bytes].*, .big);
        try std.testing.expectEqualSlices(u8, &expected.toUncompressedSec1(), alice_share);

        // Oracle two: both sides reach the same secret, which is the
        // property the key schedule actually rests on.
        var alice_shared: [group_shared_bytes_max]u8 = undefined;
        var bob_shared: [group_shared_bytes_max]u8 = undefined;
        const from_alice = try keyShareShared(group, alice[0..private_bytes], bob_share, &alice_shared);
        const from_bob = try keyShareShared(group, bob[0..private_bytes], alice_share, &bob_shared);
        try std.testing.expectEqualSlices(u8, from_alice, from_bob);
        try std.testing.expectEqual(@as(usize, group.sharedBytes()), from_alice.len);

        // And §7.4.2's own arithmetic, taken from std: the shared secret
        // is the x-coordinate of the product point, nothing more.
        const peer = try Curve.fromSec1(bob_share);
        const product = try peer.mul(alice[0..private_bytes].*, .big);
        try std.testing.expectEqualSlices(
            u8,
            &product.affineCoordinates().x.toBytes(.big),
            from_alice,
        );

        // Negative space: a point that is not on the curve, a compressed
        // point, and a truncated one are all refused at the boundary
        // rather than reaching the key schedule.
        var bogus: [group_client_share_bytes_max]u8 = undefined;
        @memcpy(bogus[0..alice_share.len], alice_share);
        bogus[alice_share.len - 1] ^= 0xff;
        try std.testing.expectError(error.IdentityElement, keyShareShared(
            group,
            bob[0..private_bytes],
            bogus[0..alice_share.len],
            &bob_shared,
        ));
        @memcpy(bogus[0..alice_share.len], alice_share);
        bogus[0] = 0x02; // compressed form, which §4.2.8.2 forbids
        try std.testing.expectError(error.IdentityElement, keyShareShared(
            group,
            bob[0..private_bytes],
            bogus[0..alice_share.len],
            &bob_shared,
        ));
        try std.testing.expectError(error.IdentityElement, keyShareShared(
            group,
            bob[0..private_bytes],
            alice_share[0 .. alice_share.len - 1],
            &bob_shared,
        ));
    }
}

test "x25519 matches RFC 8448 and refuses the identity" {
    const vectors = @import("../rfc8448_vectors.zig");
    var shared: [32]u8 = undefined;
    try x25519Shared(&vectors.client_x25519_private, &vectors.server_x25519_public, &shared);
    try std.testing.expectEqualSlices(u8, &vectors.ecdhe_shared_secret, &shared);
    // The same agreement from the server's side.
    try x25519Shared(&vectors.server_x25519_private, &vectors.client_x25519_public, &shared);
    try std.testing.expectEqualSlices(u8, &vectors.ecdhe_shared_secret, &shared);
    // Public-key recovery agrees with the trace.
    var public: [32]u8 = undefined;
    try x25519Public(&vectors.client_x25519_private, &public);
    try std.testing.expectEqualSlices(u8, &vectors.client_x25519_public, &public);
    // Negative space: the all-zero point is an abort, not a shared secret.
    const zero_point: [32]u8 = @splat(0);
    try std.testing.expectError(
        error.IdentityElement,
        x25519Shared(&vectors.client_x25519_private, &zero_point, &shared),
    );
}

// The drain needs a gate or it is one refactor from being deleted as
// dead code. `ERR_peek_error` answers 0 for an empty queue, so the
// property is directly observable: force a failure through each entry
// point that can fail without a live key, and the queue is empty after.
test "libcrypto's error queue is empty after a failure" {
    // Start from a known state: an earlier test in this process may have
    // left entries, and what is under test is what *these* calls leave.
    c.ERR_clear_error();
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());

    // A key that is not a key. `fromPem` fails inside PEM_read_bio_*,
    // which is one of libcrypto's chattier error paths.
    try std.testing.expectError(
        error.UnsupportedKey,
        Signer.fromPem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n", false),
    );
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());

    // The all-zero peer point: EVP_PKEY_derive refuses it, which is the
    // §7.4.2 abort and also an error-queue entry.
    const private_key = @as([31]u8, @splat(0x11)) ++ [_]u8{0x42};
    const zero_point: [32]u8 = @splat(0);
    var shared: [32]u8 = undefined;
    try std.testing.expectError(
        error.IdentityElement,
        x25519Shared(&private_key, &zero_point, &shared),
    );
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());

    // A tag that does not authenticate — the one failure a peer can
    // cause at will, so the one whose residue would accumulate fastest.
    const key: [16]u8 = @splat(0x33);
    var aead = try AeadKey.init(.aes_128_gcm_sha256, &key);
    defer aead.deinit();
    const nonce: [nonce_bytes]u8 = @splat(0x44);
    var sealed: [8]u8 = undefined;
    var tag: [tag_bytes]u8 = undefined;
    try aead.seal(&nonce, "aad", "12345678", &sealed, &tag);
    tag[0] ^= 1;
    var opened: [8]u8 = undefined;
    try std.testing.expectError(
        error.AuthenticationFailed,
        aead.open(&nonce, "aad", &sealed, &tag, &opened),
    );
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}

test "KeyShare bundles both halves and agrees exactly as the one-shot does" {
    const groups = [_]Group{ .x25519, .secp256r1, .secp384r1 };
    for (groups) |group| {
        const private_bytes = group.clientPrivateBytes();
        var alice: [group_client_private_bytes_max]u8 = undefined;
        var bob: [group_client_private_bytes_max]u8 = undefined;
        for (0..private_bytes) |i| {
            alice[i] = @intCast((i * 7 + 3) & 0x7f);
            bob[i] = @intCast((i * 11 + 5) & 0x7f);
        }

        var alice_share = try KeyShare.init(group, alice[0..private_bytes]);
        defer alice_share.deinit();
        var bob_share = try KeyShare.init(group, bob[0..private_bytes]);
        defer bob_share.deinit();

        // The bundled public half is the same value the standalone
        // multiplication produces — the bundle is an accounting change,
        // not an arithmetic one.
        var expected_public: [group_client_share_bytes_max]u8 = undefined;
        try std.testing.expectEqualSlices(
            u8,
            try keySharePublic(group, alice[0..private_bytes], &expected_public),
            alice_share.publicValue(),
        );

        // Both directions reach one secret, which is what the key
        // schedule rests on.
        var from_alice: [group_shared_bytes_max]u8 = undefined;
        var from_bob: [group_shared_bytes_max]u8 = undefined;
        const alice_secret = try alice_share.agree(bob_share.publicValue(), &from_alice);
        const bob_secret = try bob_share.agree(alice_share.publicValue(), &from_bob);
        try std.testing.expectEqualSlices(u8, alice_secret, bob_secret);

        // And the same secret the one-shot wrapper reaches, which is the
        // path that still re-derives the public half. Skipping that
        // multiplication must not change the answer.
        var one_shot: [group_shared_bytes_max]u8 = undefined;
        try std.testing.expectEqualSlices(u8, alice_secret, try keyShareShared(
            group,
            alice[0..private_bytes],
            bob_share.publicValue(),
            &one_shot,
        ));

        // Negative space: a peer value of the wrong length is refused at
        // the boundary, before libcrypto sees it.
        try std.testing.expectError(
            error.IdentityElement,
            alice_share.agree(bob_share.publicValue()[0 .. group.clientShareBytes() - 1], &from_alice),
        );
    }
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}

test "verifyEcdsa accepts a std.crypto signature and keeps its two refusals apart" {
    // The differential that matters: `std.crypto` signs, libcrypto
    // verifies, and the two share no line of code. This is the oracle
    // for moving `ClientHandshake.verifyEcdsa` across the boundary.
    const curves = .{
        .{ SignatureScheme.ecdsa_secp256r1_sha256, std.crypto.sign.ecdsa.EcdsaP256Sha256 },
        .{ SignatureScheme.ecdsa_secp384r1_sha384, std.crypto.sign.ecdsa.EcdsaP384Sha384 },
    };
    inline for (curves) |pair| {
        const scheme: SignatureScheme = pair[0];
        const Ecdsa = pair[1];

        const seed: [Ecdsa.KeyPair.seed_length]u8 = @splat(0x5c);
        const keys = try Ecdsa.KeyPair.generateDeterministic(seed);
        const sec1 = keys.public_key.toUncompressedSec1();
        // A CertificateVerify content structure's shape and length; the
        // bytes themselves do not matter to a signature check.
        const content: [130]u8 = @splat(0x20);
        var der_storage: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
        const der = (try keys.sign(&content, null)).toDer(&der_storage);

        try verifyEcdsa(scheme, &sec1, &content, der);

        // A signature over other content, and a mangled one. Both are
        // `SignatureInvalid` — libcrypto's ASN.1 decoder rejecting the
        // encoding and its verifier rejecting the maths are the same
        // answer to the peer, exactly as `std.crypto`'s were.
        const other: [130]u8 = @splat(0x21);
        try std.testing.expectError(
            error.SignatureInvalid,
            verifyEcdsa(scheme, &sec1, &other, der),
        );
        var mangled = der_storage;
        mangled[der.len - 1] ^= 0xff;
        try std.testing.expectError(
            error.SignatureInvalid,
            verifyEcdsa(scheme, &sec1, &content, mangled[0..der.len]),
        );
        // §4.4.3 framing is exact: a trailing byte is not a signature
        // that failed, and libcrypto's canonical re-encode catches it.
        var trailing: [Ecdsa.Signature.der_encoded_length_max + 1]u8 = undefined;
        @memcpy(trailing[0..der.len], der);
        trailing[der.len] = 0x00;
        try std.testing.expectError(
            error.SignatureInvalid,
            verifyEcdsa(scheme, &sec1, &content, trailing[0 .. der.len + 1]),
        );

        // A leaf we cannot use is a *different* answer from a signature
        // that failed: `ClientHandshake` maps this one to bad_certificate
        // and the three above to decrypt_error, and that split is the
        // whole reason `VerifyError` carries two names.
        var off_curve = sec1;
        off_curve[off_curve.len - 1] ^= 0xff;
        try std.testing.expectError(
            error.BadPublicKey,
            verifyEcdsa(scheme, &off_curve, &content, der),
        );
        try std.testing.expectError(
            error.BadPublicKey,
            verifyEcdsa(scheme, sec1[0 .. sec1.len - 1], &content, der),
        );
        // A point for the other curve, which is the shape a peer gets by
        // naming a scheme its leaf does not carry.
        const other_scheme: SignatureScheme = if (scheme == .ecdsa_secp256r1_sha256)
            .ecdsa_secp384r1_sha384
        else
            .ecdsa_secp256r1_sha256;
        try std.testing.expectError(
            error.BadPublicKey,
            verifyEcdsa(other_scheme, &sec1, &content, der),
        );
    }
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}

test "ML-KEM-768 through libcrypto agrees with std.crypto: key generation, encapsulation, decapsulation" {
    // std's ML-KEM shares no code with libcrypto's, so the same seed giving
    // the same encapsulation key, and the same `m` the same ciphertext and
    // secret, is the oracle that "seed" and "ikme" are honoured: a
    // provider quietly using its own RNG would agree on nothing here.
    const MlKem = std.crypto.kem.ml_kem.MLKem768;
    for ([_]u8{ 0x00, 0x5a, 0xff }) |fill| {
        var seed: [ml_kem_768.seed_bytes]u8 = undefined;
        for (&seed, 0..) |*byte, index| byte.* = @truncate(index *% 13 +% fill);
        var randomness: [ml_kem_768.encapsulation_seed_bytes]u8 = undefined;
        for (&randomness, 0..) |*byte, index| byte.* = @truncate(index *% 29 +% fill +% 1);

        const theirs = try MlKem.KeyPair.generateDeterministic(seed);
        var encapsulation_key: [ml_kem_768.encapsulation_key_bytes]u8 = undefined;
        try mlKemPublic(&seed, &encapsulation_key);
        try std.testing.expectEqualSlices(u8, &theirs.public_key.toBytes(), &encapsulation_key);

        const expected = theirs.public_key.encapsDeterministic(&randomness);
        var ciphertext: [ml_kem_768.ciphertext_bytes]u8 = undefined;
        var shared: [ml_kem_768.shared_bytes]u8 = undefined;
        try mlKemEncapsulate(&encapsulation_key, &randomness, &ciphertext, &shared);
        try std.testing.expectEqualSlices(u8, &expected.ciphertext, &ciphertext);
        try std.testing.expectEqualSlices(u8, &expected.shared_secret, &shared);

        // Decapsulation, in both directions across the boundary.
        var decapsulated: [ml_kem_768.shared_bytes]u8 = undefined;
        try mlKemDecapsulate(&seed, &expected.ciphertext, &decapsulated);
        try std.testing.expectEqualSlices(u8, &expected.shared_secret, &decapsulated);
        const std_decapsulated = try theirs.secret_key.decaps(&ciphertext);
        try std.testing.expectEqualSlices(u8, &shared, &std_decapsulated);

        // FIPS 203's implicit rejection: a forged ciphertext decapsulates
        // to a secret nobody else holds rather than to a refusal, and the
        // two implementations agree on which secret that is.
        ciphertext[0] ^= 0x01;
        try mlKemDecapsulate(&seed, &ciphertext, &decapsulated);
        try std.testing.expect(!std.mem.eql(u8, &shared, &decapsulated));
        const std_rejected = try theirs.secret_key.decaps(&ciphertext);
        try std.testing.expectEqualSlices(u8, &std_rejected, &decapsulated);
    }
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}

test "X25519MLKEM768 lays its halves out as RFC 10024 §4 and std's TLS client do" {
    const MlKem = std.crypto.kem.ml_kem.MLKem768;
    const X25519 = std.crypto.dh.X25519;
    const group: Group = .x25519_mlkem768;
    var client_private: [group_client_private_bytes_max]u8 = undefined;
    for (&client_private, 0..) |*byte, index| byte.* = @truncate(index *% 7 +% 3);
    var server_private: [group_server_private_bytes_max]u8 = undefined;
    for (&server_private, 0..) |*byte, index| byte.* = @truncate(index *% 11 +% 5);
    const seed = client_private[0..ml_kem_768.seed_bytes].*;
    const client_scalar = client_private[ml_kem_768.seed_bytes..][0..x25519_key_bytes].*;
    const randomness = server_private[0..ml_kem_768.encapsulation_seed_bytes].*;
    const server_scalar = server_private[ml_kem_768.encapsulation_seed_bytes..][0..x25519_key_bytes].*;

    var client = try KeyShare.init(group, &client_private);
    defer client.deinit();
    // §4.1: the encapsulation key, then the X25519 share — the order std's
    // TLS client writes them in its own ClientHello.
    const std_keys = try MlKem.KeyPair.generateDeterministic(seed);
    const std_client_x25519 = X25519.KeyPair.generateDeterministic(client_scalar);
    try std.testing.expectEqualSlices(
        u8,
        &(std_keys.public_key.toBytes() ++ std_client_x25519.public_key),
        client.publicValue(),
    );

    var share_buffer: [group_server_share_bytes_max]u8 = undefined;
    var server_shared_buffer: [group_shared_bytes_max]u8 = undefined;
    const answer = try encapsulate(group, &server_private, client.publicValue(), &share_buffer, &server_shared_buffer);
    try std.testing.expectEqual(@as(usize, group.serverShareBytes()), answer.share.len);
    // §4.2: the ciphertext, then the X25519 share — std's encapsulation
    // under the same `m`, and std's multiplication of the same scalar.
    const std_encapsulated = std_keys.public_key.encapsDeterministic(&randomness);
    const std_server_x25519 = X25519.KeyPair.generateDeterministic(server_scalar);
    try std.testing.expectEqualSlices(
        u8,
        &(std_encapsulated.ciphertext ++ std_server_x25519.public_key),
        answer.share,
    );
    // §4.3: the ML-KEM secret first, then X25519's — the reverse of the
    // group's name, which is exactly the slip this line is here to catch.
    const server_x25519_secret = try X25519.scalarmult(server_scalar, std_client_x25519.public_key);
    try std.testing.expectEqualSlices(
        u8,
        &(std_encapsulated.shared_secret ++ server_x25519_secret),
        answer.shared,
    );

    // The client reaches the same 64 bytes from the server's share, and so
    // does std's own client arithmetic (`tls/Client.zig`'s `exchange`).
    var client_shared_buffer: [group_shared_bytes_max]u8 = undefined;
    const client_shared = try client.agree(answer.share, &client_shared_buffer);
    try std.testing.expectEqualSlices(u8, answer.shared, client_shared);
    const std_secret = try std_keys.secret_key.decaps(answer.share[0..ml_kem_768.ciphertext_bytes]);
    const std_x25519_secret = try X25519.scalarmult(
        client_scalar,
        answer.share[ml_kem_768.ciphertext_bytes..][0..x25519_key_bytes].*,
    );
    try std.testing.expectEqualSlices(u8, &(std_secret ++ std_x25519_secret), client_shared);
    // And the one-shot wrapper, which rebuilds everything from the seed.
    var one_shot: [group_shared_bytes_max]u8 = undefined;
    try std.testing.expectEqualSlices(
        u8,
        client_shared,
        try keyShareShared(group, &client_private, answer.share, &one_shot),
    );
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}

test "X25519MLKEM768 refuses what RFC 10024 §4.2 refuses, at the boundary" {
    const group: Group = .x25519_mlkem768;
    const client_private: [group_client_private_bytes_max]u8 = @splat(0x21);
    const server_private: [group_server_private_bytes_max]u8 = @splat(0x43);
    var client = try KeyShare.init(group, &client_private);
    defer client.deinit();
    var share_buffer: [group_server_share_bytes_max]u8 = undefined;
    var server_shared: [group_shared_bytes_max]u8 = undefined;
    const answer = try encapsulate(group, &server_private, client.publicValue(), &share_buffer, &server_shared);
    // Copies, because the refusals below reuse both buffers — and a
    // refused encapsulation wipes the secret buffer it was handed.
    const honest_share: [group_server_share_bytes_max]u8 = answer.share[0..group_server_share_bytes_max].*;
    const honest_shared: [group_shared_bytes_max]u8 = answer.shared[0..group_shared_bytes_max].*;
    var client_shared: [group_shared_bytes_max]u8 = undefined;

    // A server share of any length but the server's is refused before
    // decapsulation sees it — the client's own share size included, which
    // is what a peer confusing the two sides of the KEM would send.
    var padded: [group_client_share_bytes_max + 1]u8 = @splat(0x42);
    @memcpy(padded[0..honest_share.len], &honest_share);
    for ([_]usize{ 0, honest_share.len - 1, honest_share.len + 1, group.clientShareBytes() }) |length| {
        try std.testing.expectError(error.IdentityElement, client.agree(padded[0..length], &client_shared));
    }
    // And a client share of any length but the client's, the server's
    // share size included.
    @memcpy(padded[0..group.clientShareBytes()], client.publicValue());
    for ([_]usize{ 0, group.clientShareBytes() - 1, group.clientShareBytes() + 1, group.serverShareBytes() }) |length| {
        try std.testing.expectError(
            error.IdentityElement,
            encapsulate(group, &server_private, padded[0..length], &share_buffer, &server_shared),
        );
    }

    // FIPS 203 §7.2's encapsulation key check: a first coefficient of q
    // itself (3329, 0xd01) is not reduced, so the key is not a key.
    // ByteEncode_12 packs two coefficients into three bytes, low first.
    // BoGo's MLKEMEncapKeyNotReduced sends exactly this shape.
    var unreduced: [group_client_share_bytes_max]u8 = client.publicValue()[0..group_client_share_bytes_max].*;
    unreduced[0] = 0x01;
    unreduced[1] = (unreduced[1] & 0xf0) | 0x0d;
    try std.testing.expectError(
        error.IdentityElement,
        encapsulate(group, &server_private, &unreduced, &share_buffer, &server_shared),
    );

    // §7.4.2 through the X25519 half, from both sides: the all-zero
    // u-coordinate is low order, and the result it forces is refused.
    var zero_client_x25519: [group_client_share_bytes_max]u8 = client.publicValue()[0..group_client_share_bytes_max].*;
    @memset(zero_client_x25519[ml_kem_768.encapsulation_key_bytes..], 0);
    try std.testing.expectError(
        error.IdentityElement,
        encapsulate(group, &server_private, &zero_client_x25519, &share_buffer, &server_shared),
    );
    var zero_server_x25519: [group_server_share_bytes_max]u8 = honest_share;
    @memset(zero_server_x25519[ml_kem_768.ciphertext_bytes..], 0);
    @memset(&client_shared, 0xee);
    try std.testing.expectError(error.IdentityElement, client.agree(&zero_server_x25519, &client_shared));
    // A refused agreement leaves no half-secret behind in the caller's buffer.
    try std.testing.expect(std.mem.allEqual(u8, &client_shared, 0));

    // A forged ciphertext is *not* refused: implicit rejection gives a
    // secret the server does not hold, and the X25519 half still agrees.
    var forged: [group_server_share_bytes_max]u8 = honest_share;
    forged[0] ^= 0x01;
    const rejected = try client.agree(&forged, &client_shared);
    try std.testing.expect(!std.mem.eql(u8, rejected[0..ml_kem_768.shared_bytes], honest_shared[0..ml_kem_768.shared_bytes]));
    try std.testing.expectEqualSlices(u8, honest_shared[ml_kem_768.shared_bytes..], rejected[ml_kem_768.shared_bytes..]);
    try std.testing.expectEqual(@as(c_ulong, 0), c.ERR_peek_error());
}
