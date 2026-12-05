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

// Configuration flags for chrome_tls_conn_new.
#define CHROME_TLS_FLAG_NO_POST_QUANTUM  (1u << 0)
#define CHROME_TLS_FLAG_NO_ALPS          (1u << 1)
#define CHROME_TLS_FLAG_NO_ECH_GREASE    (1u << 2)
#define CHROME_TLS_FLAG_NO_PERMUTE_EXT   (1u << 3)
#define CHROME_TLS_FLAG_SKIP_VERIFY      (1u << 4)
#define CHROME_TLS_FLAG_TLS13_ONLY       (1u << 5)
#define CHROME_TLS_FLAG_USE_OLD_ALPS     (1u << 6)

// Context lifecycle (thread-safe to share across connections).
CHROME_TLS_EXPORT uintptr_t chrome_tls_ctx_new(void);
CHROME_TLS_EXPORT void chrome_tls_ctx_free(uintptr_t ctx_handle);

// Connection lifecycle (single connection must be externally synchronized).
// alpn_wire uses TLS wire format: length-prefixed strings (e.g. "\x02h2\x08http/1.1").
CHROME_TLS_EXPORT uintptr_t chrome_tls_conn_new(uintptr_t ctx_handle,
                                                const char* sni,
                                                const uint8_t* alpn_wire,
                                                int32_t alpn_len,
                                                uint32_t flags);
CHROME_TLS_EXPORT void chrome_tls_conn_free(uintptr_t conn_handle);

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
