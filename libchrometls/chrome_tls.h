#ifndef CHROMETLS_CHROME_TLS_H_
#define CHROMETLS_CHROME_TLS_H_

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32)
#define CHROME_TLS_EXPORT __declspec(dllexport)
#else
#define CHROME_TLS_EXPORT __attribute__((visibility("default")))
#endif

// Return codes for handshake / read / write / shutdown.
#define CHROME_TLS_OK            0
#define CHROME_TLS_WANT_READ    -1
#define CHROME_TLS_WANT_WRITE   -2
#define CHROME_TLS_WANT_VERIFY  -3
#define CHROME_TLS_ERR          -4
#define CHROME_TLS_ECH_REJECTED -5
#define CHROME_TLS_UNAVAILABLE  -6
#define CHROME_TLS_WANT_CERT    -7

// Configuration flags for chrome_tls_conn_new.
#define CHROME_TLS_FLAG_NO_POST_QUANTUM  (1u << 0)
#define CHROME_TLS_FLAG_NO_ALPS          (1u << 1)
#define CHROME_TLS_FLAG_NO_ECH_GREASE    (1u << 2)
#define CHROME_TLS_FLAG_NO_PERMUTE_EXT   (1u << 3)
#define CHROME_TLS_FLAG_SKIP_VERIFY      (1u << 4)
#define CHROME_TLS_FLAG_TLS13_ONLY       (1u << 5)
#define CHROME_TLS_FLAG_USE_OLD_ALPS     (1u << 6)
#define CHROME_TLS_FLAG_NO_SESSIONS      (1u << 7)

// Packed option bits for chrome_tls_conn_set_server_params (params[0]).
//   bits  0..15: min_version (0 = default TLS 1.2)
//   bits 16..31: max_version (0 = default TLS 1.3)
//   bits 32..39: alert_code (reserved for future alert customization)
#define CHROME_TLS_SERVER_OPT_REJECT                (1ull << 40)
#define CHROME_TLS_SERVER_OPT_PREFER_SERVER_CIPHERS (1ull << 41)
#define CHROME_TLS_SERVER_OPT_PREFER_CHACHA20       (1ull << 42)
#define CHROME_TLS_SERVER_OPT_NO_POST_QUANTUM       (1ull << 43)
#define CHROME_TLS_SERVER_OPT_DISABLE_TICKETS       (1ull << 44)

// Context lifecycle (thread-safe to share across connections).
CHROME_TLS_EXPORT uintptr_t chrome_tls_ctx_new(void);
CHROME_TLS_EXPORT uintptr_t chrome_tls_server_ctx_new(void);
CHROME_TLS_EXPORT void chrome_tls_ctx_free(uintptr_t ctx_handle);

// Server credential lifecycle (immutable once configured, thread-safe to share).
// cert_chain_buf uses [uint32_le len][der bytes]... starting with the leaf cert.
// key_pkcs8_der is a PKCS#8 DER-encoded private key.
CHROME_TLS_EXPORT uintptr_t chrome_tls_cred_new(uint32_t flags,
                                                const uint8_t* cert_chain_buf,
                                                int32_t cert_chain_len,
                                                const uint8_t* key_pkcs8_der,
                                                int32_t key_len);
CHROME_TLS_EXPORT int32_t chrome_tls_cred_set_extensions(
    uintptr_t cred_handle,
    const uint8_t* ocsp_staple,
    int32_t ocsp_len,
    const uint8_t* sct_list,
    int32_t sct_len);
CHROME_TLS_EXPORT void chrome_tls_cred_free(uintptr_t cred_handle);

// Connection lifecycle (single connection must be externally synchronized).
// alpn_wire uses TLS wire format: length-prefixed strings (e.g. "\x02h2\x08http/1.1").
CHROME_TLS_EXPORT uintptr_t chrome_tls_conn_new(uintptr_t ctx_handle,
                                                const char* sni,
                                                const uint8_t* alpn_wire,
                                                int32_t alpn_len,
                                                uint32_t flags);
CHROME_TLS_EXPORT uintptr_t chrome_tls_server_conn_new(uintptr_t ctx_handle,
                                                       uint32_t flags);
// Create a server connection and apply static server parameters in one call.
// Returns 0 on failure.
CHROME_TLS_EXPORT uintptr_t chrome_tls_server_conn_new_params(
    uintptr_t ctx_handle,
    const uint8_t* alpn_wire,
    int32_t alpn_len,
    const uint64_t* params,
    int32_t params_count);
CHROME_TLS_EXPORT void chrome_tls_conn_free(uintptr_t conn_handle);

// Optionally emit close_notify into wire_out (when wire_out != NULL and
// wire_cap > 0) and destroy conn_handle in a single call. Returns the number
// of wire bytes written to wire_out.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_close(uintptr_t conn_handle,
                                                uint8_t* wire_out,
                                                int32_t wire_cap);

// Replace the post-handshake BIO pair with direct read/write BIOs that use
// caller-provided buffers without an intermediate ring buffer.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_enable_direct_io(
    uintptr_t conn_handle);
// Seal application data directly without SSL_write's intermediate write
// buffer. Returns CHROME_TLS_UNAVAILABLE when SSL_write is required.
CHROME_TLS_EXPORT uint64_t chrome_tls_conn_seal_app_data(
    uintptr_t conn_handle,
    const uint8_t* plain_in,
    int32_t len,
    uint8_t* wire_out,
    int32_t wire_cap);

// Optional pre-handshake configuration.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_set_ech_config(uintptr_t conn_handle,
                                                         const uint8_t* ech,
                                                         int32_t ech_len);
// If ECH was rejected, returns the ECH public name used to authenticate the
// fallback handshake. Otherwise returns 0.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_ech_name_override(
    uintptr_t conn_handle,
    char* out_buf,
    int32_t cap);
// Returns authenticated ECH retry configs after CHROME_TLS_ECH_REJECTED.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_ech_retry_configs(
    uintptr_t conn_handle,
    uint8_t* out_buf,
    int32_t cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_set_session(uintptr_t conn_handle,
                                                      const uint8_t* data,
                                                      int32_t len);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_set_trust_anchors(uintptr_t conn_handle,
                                                            const uint8_t* data,
                                                            int32_t len);

// Handshake state machine.
// Returns 1 when complete, or negative CHROME_TLS_WANT_* / CHROME_TLS_ERR.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_handshake(uintptr_t conn_handle);

// Combined handshake I/O state for chrome_tls_conn_handshake_io.
// Feeds wire_in directly into BoringSSL, runs SSL_do_handshake, drains output
// directly into wire_out, and on completion (return == 1) populates negotiated
// connection metadata in the same call. On CHROME_TLS_WANT_CERT, copies raw
// ClientHello body bytes into wire_out when it fits (setting client_hello_len).
typedef struct chrome_tls_handshake_io {
  const uint8_t* wire_in;
  uint8_t* wire_out;
  int32_t wire_in_len;
  int32_t wire_in_consumed;
  int32_t wire_out_cap;
  int32_t wire_out_len;
  int32_t out_pending;
  int32_t client_hello_len;
  uint16_t version;
  uint16_t cipher_id;
  uint16_t group_id;
  uint16_t alpn_len;
  uint16_t server_name_len;
  uint16_t pad0;
  uint8_t did_resume;
  uint8_t used_hrr;
  uint8_t has_sessions;
  uint8_t has_pending_read;
  uint8_t alpn[256];
  char server_name[256];
} chrome_tls_handshake_io;

CHROME_TLS_EXPORT int32_t chrome_tls_conn_handshake_io(
    uintptr_t conn_handle,
    chrome_tls_handshake_io* io);

// Resume server handshake after CHROME_TLS_WANT_CERT.
// Returns raw ClientHello body bytes captured in select_certificate_cb.
// If out_buf is NULL or cap < required, returns required size without copying.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_client_hello(
    uintptr_t conn_handle,
    uint8_t* out_buf,
    int32_t cap);

// Configure server handshake parameters and resume after CHROME_TLS_WANT_CERT.
// params[0] holds packed CHROME_TLS_SERVER_OPT_* and version bounds;
// params[1..params_count-1] hold zero or more chrome_tls_cred_new handles.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_set_server_params(
    uintptr_t conn_handle,
    const uint8_t* alpn_wire,
    int32_t alpn_len,
    const uint64_t* params,
    int32_t params_count);

// Returns the client SNI hostname received by a server connection.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_servername(uintptr_t conn_handle,
                                                         char* out_buf,
                                                         int32_t cap);

// Resume handshake after CHROME_TLS_WANT_VERIFY.
// If ok != 0, verification succeeded. Otherwise BoringSSL sends alert_code
// (e.g. 42 = bad_certificate, 48 = unknown_ca, 45 = certificate_expired).
CHROME_TLS_EXPORT void chrome_tls_conn_set_verify_result(uintptr_t conn_handle,
                                                         int32_t ok,
                                                         uint32_t alert_code);

// Serialize peer DER certificate chain as [uint32_le len][der bytes]...
// Returns total required bytes. If out_buf is NULL or out_cap < required,
// nothing is written and required size is returned.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_peer_certs(uintptr_t conn_handle,
                                                         uint8_t* out_buf,
                                                         int32_t out_cap);

// Memory BIO wire I/O (never blocks).
// bio_write feeds ciphertext read from the underlying transport into BoringSSL.
// bio_read drains ciphertext produced by BoringSSL to send to the transport.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_bio_write(uintptr_t conn_handle,
                                                    const uint8_t* wire_in,
                                                    int32_t len);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_bio_read(uintptr_t conn_handle,
                                                   uint8_t* wire_out,
                                                   int32_t cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_bio_pending(uintptr_t conn_handle);

// Application plaintext I/O (never blocks).
// Returns >0 bytes, 0 on clean close_notify EOF (for read), or negative CHROME_TLS_*.
CHROME_TLS_EXPORT int32_t chrome_tls_conn_read(uintptr_t conn_handle,
                                               uint8_t* plain_out,
                                               int32_t cap);
// Combined read path. Consumes already-buffered TLS records until plain_out is
// full or another network read is required. The return value packs:
//   bits 0-31: plaintext bytes or CHROME_TLS_* status
//   bits 32-51: ciphertext bytes consumed from wire_in
//   bit 52: network BIO has pending output to drain
//   bit 53: a serialized session is ready to take
//   bit 54: SSL has buffered plaintext that can be read without more input
CHROME_TLS_EXPORT uint64_t chrome_tls_conn_read_io(uintptr_t conn_handle,
                                                   const uint8_t* wire_in,
                                                   int32_t wire_len,
                                                   uint8_t* plain_out,
                                                   int32_t plain_cap);
// Direct application-data read path. Decrypts complete TLS records in-place in
// wire_in and copies plaintext to plain_out without copying through SSL's
// internal read buffer, seamlessly falling back to SSL_read for control
// records, post-handshake messages, or partial-buffer cases.
// Consumed bytes in wire_in may be modified in place.
// Uses the same packed uint64_t return format as chrome_tls_conn_read_io.
CHROME_TLS_EXPORT uint64_t chrome_tls_conn_open_app_data(
    uintptr_t conn_handle,
    uint8_t* wire_in,
    int32_t wire_len,
    uint8_t* plain_out,
    int32_t plain_cap);
// Shared-lock-safe application-data read fast path. Safe to run concurrently
// with chrome_tls_conn_seal_app_data on the same connection when reads are
// serialized with each other and writes are serialized with each other.
// Returns CHROME_TLS_UNAVAILABLE (with consumed bytes in bits 32-51) whenever
// an exclusive lock and chrome_tls_conn_open_app_data fallback are required.
CHROME_TLS_EXPORT uint64_t chrome_tls_conn_open_app_data_fast(
    uintptr_t conn_handle,
    uint8_t* wire_in,
    int32_t wire_len,
    uint8_t* plain_out,
    int32_t plain_cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_write(uintptr_t conn_handle,
                                                const uint8_t* plain_in,
                                                int32_t len);
// Combined write path. The low 32 bits contain the SSL_write result / status
// and the high 32 bits contain the number of ciphertext bytes written to
// wire_out.
CHROME_TLS_EXPORT uint64_t chrome_tls_conn_write_bio(uintptr_t conn_handle,
                                                     const uint8_t* plain_in,
                                                     int32_t len,
                                                     uint8_t* wire_out,
                                                     int32_t wire_cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_shutdown(uintptr_t conn_handle);

// Connection inspection & session tickets.
CHROME_TLS_EXPORT uint32_t chrome_tls_conn_version(uintptr_t conn_handle);
CHROME_TLS_EXPORT uint32_t chrome_tls_conn_cipher_id(uintptr_t conn_handle);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_get_alpn(uintptr_t conn_handle,
                                                   uint8_t* out_buf,
                                                   int32_t cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_did_resume(uintptr_t conn_handle);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_take_session(uintptr_t conn_handle,
                                                       uint8_t* out_buf,
                                                       int32_t cap);
CHROME_TLS_EXPORT int32_t chrome_tls_conn_last_error(uintptr_t conn_handle,
                                                     char* out_buf,
                                                     int32_t cap);

#ifdef __cplusplus
}  // extern "C"
#endif

#endif  // CHROMETLS_CHROME_TLS_H_
