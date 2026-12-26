# TLS decisions

Choices the user made where the RFC does not decide and rustls alone is not enough to settle it.
Follow them, and reopen one only when its reason no longer holds. The `compare-tls` skill adds
entries, newest first, in this form:

```md
## <The question> (YYYY-MM-DD)

**Decision:** what tls-ts does.
**Why:** the user's reason.
**Rejected:** each other option, and who does it that way.
```

## Whether a server asks a client for a certificate, and who decides trust (2026-12-26)

**Decision:** An optional `clientAuthentication` connection option, `{ verify, required? }`, with
`required` defaulting to `true`. The package checks the message structure, that every certificate is
one DER X.509 v3 value, the leaf's usage and key, and that the client holds the key. `verify` decides
trust and receives the chain only after possession is proved. There is no built-in trust store and no
path building.
**Why:** RFC 8446 §4.3.2 lets a server request a certificate, §4.4.2.4 leaves chain validation to the
application, and RFC 9001 §4.4 permits client authentication in the handshake but forbids
post-handshake authentication in QUIC. rustls also delegates trust to a verifier
(`rustls/src/server/tls13.rs:894`, `rustls/src/verify.rs:60`). Supervisor, delegated by the user.
**Rejected:** a built-in trust store or path builder, which would need names, dates, revocation and a
root list this package has no I/O to read; and post-handshake authentication, which RFC 9001 §4.4
forbids.

## When the caller's verifier runs relative to CertificateVerify (2026-12-26)

**Decision:** After the client's CertificateVerify verifies.
**Why:** RFC 8446 §4.4.3 makes CertificateVerify the proof that the client holds the leaf key, and a
caller should never act on a chain the client has not proved it holds. rustls runs its identity
verifier before CertificateVerify (`rustls/src/server/tls13.rs:1260`, `:1318`), so this is a deliberate
difference. Supervisor, delegated by the user.
**Rejected:** rustls's order, which lets path building run before possession is proved.

## What CertificateRequest carries (2026-12-26)

**Decision:** An empty certificate_request_context and one extension, signature_algorithms, listing
ecdsa_secp256r1_sha256, ed25519 and rsa_pss_rsae_sha256 in that order. No certificate_authorities or
other extensions.
**Why:** RFC 8446 §4.3.2 requires signature_algorithms and a zero-length context outside post-handshake
authentication; the other extensions are optional. The list is the schemes this server verifies, in
its preference order. rustls sends its verifier's schemes and adds authority_names only when the
verifier supplies root hints (`rustls/src/server/tls13.rs:905`); this package has no trust store to
hint from. Supervisor, delegated by the user.
**Rejected:** certificate_authorities, which would need a root list the caller did not give; and
signature_algorithms_cert, which would add a second policy this package does not have.

## Which alert a client certificate failure gets (2026-12-26)

**Decision:** A non-empty context is `illegal_parameter`; an extension in any entry is
`unsupported_extension`; an empty list when required is `certificate_required`; a certificate that
does not parse or repeats an extension is `bad_certificate`; a leaf whose key type, curve, size or
usage is unacceptable is `unsupported_certificate`; a CertificateVerify scheme not offered or not
fitting the leaf is `illegal_parameter`; a bad signature, including a badly encoded ECDSA one, is
`decrypt_error`; a message out of order is `unexpected_message`; the server's own cryptography
failing is `internal_error`.
**Why:** RFC 8446 §6.2 defines each description; §4.2 makes an unrequested extension response
`unsupported_extension`, §4.4.3 makes a failed signature `decrypt_error`, and §4.4.2.4 allows
`certificate_required` for an empty list. rustls differs on two: a non-empty context is `decode_error`
(`rustls/src/server/tls13.rs:1189`, mapped at `rustls/src/error/mod.rs:1214`) and an entry extension
falls through to `illegal_parameter` (`rustls/src/server/tls13.rs:1200`,
`rustls/src/error/mod.rs:1396`); the RFC text decides both here. Supervisor, delegated by the user.
**Rejected:** continuing unauthenticated after an unacceptable chain, which §4.4.2.4 permits but which
would make `required: false` mean two different things; and rustls's `decode_error` for the context.

## How large an RSA client key may be (2026-12-26)

**Decision:** rsaEncryption SPKI keys from 2048 to 8192 bits, with the modulus size read before the
key is imported.
**Why:** an unauthenticated client chooses the key, and verification cost grows with the modulus, so
the upper bound limits the work one CertificateVerify can demand. Go's crypto/tls uses the same
8192-bit bound. The lower bound keeps a weak key out. rustls leaves the bound to its verifier and
webpki. Supervisor, delegated by the user.
**Rejected:** importing the key first and reading its size from WebCrypto, which does the work the
bound is meant to prevent; and no upper bound, which lets one CertificateVerify demand unbounded RSA
work.

## Whether a connection with client authentication can resume (2026-12-26)

**Decision:** No. A connection with `clientAuthentication` accepts no PSK and issues no ticket, and the
options type makes `tickets` and `clientAuthentication` mutually exclusive with `never`. At run time
`clientAuthentication` wins.
**Why:** RFC 8446 §4.4 says certificate-based client authentication is not available in PSK handshake
flows, so a resumed connection would skip `verify`; §4.3.2 also forbids CertificateRequest in a PSK
handshake. rustls likewise sets `doing_client_auth` only on a full handshake
(`rustls/src/server/tls13.rs:443`). Supervisor, delegated by the user.
**Rejected:** resuming and asking for the certificate again, which TLS 1.3 cannot express; and a
warning at run time, which would leave a connection that silently skips authentication.

## What Complete reports for a client certificate (2026-12-26)

**Decision:** `Complete` gains `clientCertificateChain`, an `Option` in the Effect API and `undefined`
in the native API, carrying copies of the DER chain leaf first. It is absent without client
authentication and for an anonymous client. No other event carries a chain.
**Why:** the chain is authenticated only once the client Finished verifies, and the events already
express an absent value as `Option` in Effect and `undefined` in native. Supervisor, delegated by the
user.
**Rejected:** reporting the chain on the server flight, which would hand the caller an unauthenticated
chain; and a separate event, which would add a step the handshake does not have.

## Whether a server runs X25519MLKEM768 by default (2026-12-26)

**Decision:** Only when the caller names it in `namedGroups`. Without the option a server negotiates
X25519, then secp256r1, and never selects or requests group 4588.
**Why:** RFC 10024 §7.1 registers the group and marks it Recommended, but nothing requires a server to
enable it. rustls puts it first in its default groups (`rustls-aws-lc-rs/src/kx.rs:19`). This package's
`engines` include Node versions whose WebCrypto has no ML-KEM-768, so a default would fail
`makeServerIdentity` on every such runtime. Supervisor, delegated by the user.
**Rejected:** on by default, which is what rustls does and which would break callers on Node 20 and 22
who never asked for the group; and a separate connection option, which would split the key exchange
policy away from the rest of the identity.

## What a server does when the runtime has no ML-KEM-768 (2026-12-26)

**Decision:** `makeServerIdentity` fails with `InvalidServerIdentity`, naming the group and ML-KEM-768,
before any connection exists. A handshake never falls back to a classical group because ML-KEM is
missing.
**Why:** RFC 10024 §4.2 requires the encapsulation key check of FIPS 203 §7.2 and `illegal_parameter`
when it fails, so a runtime that cannot encapsulate cannot serve the group at all. Failing at startup
says so once, and a silent downgrade would leave the caller believing it negotiated a post-quantum
group. Supervisor, delegated by the user.
**Rejected:** choosing a classical group at handshake time, which hides a configuration mistake behind
a successful connection; and reporting it as `internal_error` during the handshake, which blames one
connection instead of the configuration.

## Which group a server picks when the client shares more than one (2026-12-26)

**Decision:** The first group in the server's `namedGroups` order for which the client sent a share that
fits. Only when there is none does the server send a HelloRetryRequest, and it asks for the first group
in server order that the client lists.
**Why:** RFC 8446 §4.2.8 lets the server pick any group the client listed, and §4.1.4 allows the retry,
so the RFC does not say whether a usable share or the client's order wins. A usable share saves a round
trip, which is what a client that lists the hybrid and shares only X25519 is offering. rustls's default
selector prefers the client's order and retries even when a later group has a share
(`rustls/src/server/config.rs:809`, `:840`), so this is a deliberate difference. Supervisor, delegated
by the user.
**Rejected:** rustls's client-order rule, which adds a round trip to the common ClientHello that lists
the hybrid group and shares only a classical one.

## Which ticket a server resumes with (2026-12-26)

**Decision:** The cipher suite is chosen first, as it always is, and then the first identity in the
client's order whose ticket this server can use. Usable means the ticket opens, its format version is
one this server wrote, its state parses, its suite is the one just chosen, its hostname is the one the
credentials matched, its PSK is the chosen suite's hash length, its lifetime has not passed, and the
client offered `psk_dhe_ke`. Every other identity is skipped, and the handshake falls back to a full
one.
**Why:** RFC 8446 §4.2.11 tells implementors to negotiate the cipher suite first and then exclude
incompatible PSKs, and to ignore unknown ones. Client order is what the client asked for and what
rustls does (`rustls/src/server/tls13.rs:619`). Supervisor, delegated by the user.
**Rejected:** trying identities in server order, which would need a preference the ticket does not
carry; and `psk_ke`, which drops forward secrecy, so a client offering only that mode gets a full
handshake.

## Whether resumption needs the same cipher suite or the same hash (2026-12-26)

**Decision:** The same cipher suite.
**Why:** RFC 8446 §4.6.1 only requires the same KDF hash, so two suites could share a ticket. Requiring
the suite keeps one rule for the client and the server, and rustls does the same
(`rustls/src/server/mod.rs:164`), noting the RFCs underspecify the case. Supervisor, delegated by the
user.
**Rejected:** accepting any suite with the same hash, which would let a client resume
AES-128-GCM into ChaCha20-Poly1305. No implementation read here does that.

## How many identities one handshake tries to open (2026-12-26)

**Decision:** Eight. Only the first eight identities are considered, and one whose length cannot be
one this server sealed is skipped without decrypting.
**Why:** Opening a ticket is the only expensive work a ClientHello can ask for, and RFC 8446 §4.2.11
leaves the server free to ignore identities. Eight is a fixed bound a caller cannot raise, and a real
client sends one or two. Supervisor, delegated by the user.
**Rejected:** trying every identity, which lets one ClientHello spend unbounded AES-GCM work; and a
caller setting, which no ticket format here needs.

## Whether a ticket at exactly its lifetime still resumes (2026-12-26)

**Decision:** Yes. A ticket is expired once the server's clock is past its issue time by more than its
lifetime, and an issue time in the future counts as age zero.
**Why:** RFC 8446 §4.2.11.1 forbids a client to use a ticket whose age is _greater_ than the lifetime,
so an age equal to it is allowed. rustls compares the same way (`rustls/src/server/mod.rs:145`).
Reading a future issue time as age zero keeps two servers whose clocks differ by a little from
refusing each other's tickets. Supervisor, delegated by the user.
**Rejected:** expiring at the lifetime itself, which refuses the last millisecond the client may use.

## Whether the client's ticket age is checked for 1-RTT resumption (2026-12-26)

**Decision:** No. `obfuscated_ticket_age` is parsed and otherwise ignored.
**Why:** RFC 8446 §8.3 exists to bound 0-RTT replay, and this server accepts no early data. A wrong age
is not a reason to refuse a 1-RTT resumption. Supervisor, delegated by the user.
**Rejected:** rejecting a ticket whose age looks stale, which would refuse a resumption the RFC allows
and rustls allows too (`rustls/src/server/tls13.rs:626` only records freshness for 0-RTT).

## How long chained resumption may extend keying material (2026-12-26)

**Decision:** Seven days from the full handshake that first derived it. The ticket seals that
handshake's time and passes it on, and each new ticket's lifetime is cut to what is left of the seven
days. Once nothing is left, the connection issues none.
**Why:** RFC 8446 §4.6.1 RECOMMENDS a limit on the total lifetime of keying material extended through
repeated resumption, and names the peer's certificate and the age of its CertificateVerify signature
as the reasons. rustls does not carry the original time (`rustls/src/server/tls13.rs:1563`), so it
leaves this to the caller. Supervisor, delegated by the user.
**Rejected:** counting seven days per ticket, which would let a client chain resumptions forever.

## How a caller turns on resumption (2026-12-26)

**Decision:** The `tickets` connection option, which already made the server issue tickets, now also
lets it accept them. Without it the server parses a `pre_shared_key` offer and answers with a full
handshake.
**Why:** A caller that hands over ticket keys and a lifetime has said it wants resumption, and a
separate option would let one be set without the other. Supervisor, delegated by the user.
**Rejected:** a second `resumption` option, which could be set with no keys to open a ticket.

## How many tickets a handshake sends (2026-12-26)

**Decision:** Two by default, and a caller may ask for 1 to 8. `makeSessionTickets` refuses anything else
with `InvalidSessionTickets`.
**Why:** Two matches rustls's `Tls13Tickets::default()` (`rustls/src/server/config.rs:370`), which notes
that TLS 1.3 tickets are single-use, so two allow two resumptions. Eight is the largest count rustls's
own tests configure (`rustls-test/tests/api/resume.rs:1290`), and it keeps a typo from flooding the
flight. Supervisor, delegated by the user.
**Rejected:** sending one ticket, which forces a fresh handshake per parallel connection; and an
unbounded count, which lets a wrong number fill the 1-RTT flight with tickets.

## What a ticket's ticket_nonce holds (2026-12-26)

**Decision:** One byte holding the ticket's position in the flight, so the tickets of one connection
carry 0, 1, 2 and so on.
**Why:** RFC 8446 §4.6.1 asks for a per-ticket value "unique across all tickets issued on this
connection", and a position cannot collide. Supervisor, delegated by the user.
**Rejected:** 32 random bytes, which rustls uses (`rustls/src/server/tls13.rs:1547`). Random values are
unique only with overwhelming probability, cost 31 more bytes per ticket, and add a draw the server does
not need.

## How a caller configures tickets on a connection (2026-12-26)

**Decision:** `createServerConnection(identity, transportParameters, options?)`, where
`options.tickets` holds the checked `SessionTickets` value. Without it, nothing is issued.
**Why:** it follows the existing optional setting, `cipherSuites` on the identity options, and leaves
room for later connection settings without a second entrypoint. Supervisor, delegated by the user.
**Rejected:** a third positional argument, which does not say what it is; and a builder method on the
connection, which would let a caller change policy mid-handshake.

## How ticket keys rotate (2026-12-26)

**Decision:** `makeSessionTickets` takes an ordered list of 32-byte AES-256-GCM keys. The first seals
every ticket and all of them open one, so rotation builds a new value with the new key first.
**Why:** a server must keep opening tickets sealed before a rotation, and the order says which key seals
without a separate "current" setting. Supervisor, delegated by the user.
**Rejected:** one key per value, which would make rotation a cutover that strands every ticket in
flight; and a key identifier in the ticket, which the caller can already express by ordering the list.

## How many ways there are to run a handshake (2026-12-25)

**Decision:** One. `createServerConnection` is the only handshake API, and `accept` is removed.
**Why:** `accept` could not answer a ClientHello that needs a HelloRetryRequest, and keeping it meant a
second check that a client sends one Finished. rustls also has one QUIC driver, `read_hs`
(`rustls/src/quic.rs:292`).
**Rejected:** keeping `accept` for a caller that holds one ClientHello and drives the handshake itself.

## How callers choose an SDK (2026-12-25)

**Decision:** Publish one package. Import the native TypeScript API from `@natewong1313/tls-ts`
and the Effect API from `@natewong1313/tls-ts/effect`.
**Why:** Both APIs share the safety checks in the Effect core. Native callers work with plain values
and promises, and the package installs Effect for them.
**Rejected:** Removing Effect from the core or asking native callers to supply it as a peer dependency.

## How a caller drives a handshake that may need HelloRetryRequest (2026-12-25)

**Decision:** `createServerConnection(identity, transportParameters)` returns a connection directly. The
caller passes each complete handshake message to `connection.read(message)` and drains
`connection.output` for events. Effect SDK events are tagged. Native events and errors carry no
`_tag`, so native callers narrow events by field and errors with `instanceof`. The connection tracks
the retry itself and exposes no continuation, as rustls's QUIC connection does.
**Why:** the caller feeds messages without having to understand the retry sequence.
**Rejected:** an explicit `retry.resume` continuation returned to the caller, which asks the caller to
hold and resume handshake state. Also rejected a separate retry entrypoint such as `acceptRetry`, which
asks the caller to choose the path before it knows whether a retry is needed. Neither shape appears in
rustls, whose QUIC connection keeps the retry in its own state (`rustls/src/quic.rs:26`, `:292`).
