import { Effect } from "effect";
import { Alert, alert, type TlsAlert } from "../errors";
import { CLIENT_CERTIFICATE_SCHEMES } from "../identity/signature-scheme";
import { ExtensionType, HandshakeType } from "../wire/codes";
import { extension, message, u16, vector } from "../wire/writer";

/** The certificate alerts a caller's verifier may name (RFC 8446 §6.2). */
export type ClientCertificateRejection =
  | "bad_certificate"
  | "certificate_revoked"
  | "certificate_expired"
  | "certificate_unknown"
  | "unknown_ca"
  | "access_denied";

/** What a caller's verifier decides about a client's certificate chain. */
export type ClientCertificateVerdict = "trusted" | ClientCertificateRejection;

/**
 * How a caller authenticates a client's certificate chain.
 *
 * The package checks the message structure, that each certificate is one DER X.509 v3 value, the
 * leaf's usage and key, and that the client holds the key. It does not build a path, check names,
 * dates or revocation, or consult a trust store: `verify` owns all of that.
 */
export interface ClientAuthentication {
  /**
   * Decides whether the chain is trusted.
   *
   * It receives the DER chain, leaf first, as copies, and runs only after the client has proved it
   * holds the leaf key. Only exactly `"trusted"` accepts the client; another verdict fails the
   * handshake with the alert it names.
   */
  readonly verify: (chain: readonly Uint8Array[]) => Effect.Effect<ClientCertificateVerdict>;
  /**
   * Whether a client that sends no certificate is refused.
   *
   * Omit it for `true`.
   */
  readonly required?: boolean;
}

const REJECTIONS = {
  bad_certificate: Alert.BadCertificate,
  certificate_revoked: Alert.CertificateRevoked,
  certificate_expired: Alert.CertificateExpired,
  certificate_unknown: Alert.CertificateUnknown,
  unknown_ca: Alert.UnknownCa,
  access_denied: Alert.AccessDenied,
} satisfies Record<ClientCertificateRejection, Alert>;

const isRejection = (verdict: string): verdict is ClientCertificateRejection =>
  Object.hasOwn(REJECTIONS, verdict);

/**
 * Fails with the alert a verdict names.
 *
 * A verdict this package does not define, which only an untyped caller can return, is
 * `internal_error`: the peer must not learn why the server's own check failed.
 */
export const checkVerdict = (verdict: string): Effect.Effect<void, TlsAlert> =>
  verdict === "trusted"
    ? Effect.void
    : isRejection(verdict)
      ? Effect.fail(alert(REJECTIONS[verdict], `The client certificate was rejected: ${verdict}.`))
      : Effect.fail(
          alert(Alert.InternalError, "The client certificate verifier returned no verdict."),
        );

/** The CertificateRequest this server sends, which asks only for a signature (RFC 8446 §4.3.2). */
export const certificateRequest = () =>
  message(
    HandshakeType.CertificateRequest,
    vector(1),
    vector(
      2,
      extension(
        ExtensionType.SignatureAlgorithms,
        vector(2, ...CLIENT_CERTIFICATE_SCHEMES.map(({ scheme }) => u16(scheme.id))),
      ),
    ),
  );
