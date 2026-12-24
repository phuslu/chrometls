#include "chrome_tls.h"

#include <algorithm>
#include <climits>
#include <cstring>
#include <deque>
#include <iterator>
#include <memory>
#include <string>
#include <vector>

#include <brotli/decode.h>
#include <openssl/aead.h>
#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>
#include <openssl/pool.h>
#include <openssl/ssl.h>
#include <openssl/stack.h>

// The direct application-record fast path depends on the pinned BoringSSL
// snapshot. Keep it behind runtime symbol detection and fall back to SSL_write
// whenever the internal record state is not in the fast-path shape.
#include <ssl/internal.h>

// Dependency review gate
// ----------------------
// Keep CHROMIUM_VERSION, boringssl, and brotli aligned with the same Chromium
// release (via libchrometls/sync_chromium.py). Moving these pins can silently change
// the ClientHello wire shape.
//
// Last audited snapshot:
//   Chromium   158.0.8127.108
//   BoringSSL  ea9f3a34c3977144c45d272be81842fd891a0bdb
//   Brotli     cfa184a997ac19454d5a3ae97f6d600aac2445a6
//
// Before accepting a Chromium/BoringSSL update, re-audit these compatibility
// anchors in upstream Chromium (chromium/src):
//   1. SSLClientSocketImpl::SSLContext::SSLContext() and
//      SSLClientSocketImpl::Init() in
//      net/socket/ssl_client_socket_impl.cc.
//   2. SSLContextConfig defaults in
//      net/ssl/ssl_config_service.cc and the feature defaults
//      for kAlpsForHttp2, kUseNewAlpsCodepointHttp2, and
//      kTLSTrustAnchorIDs in net/base/features.cc.
//   3. The empty HTTP/2 ALPS settings in
//      net/http/http_network_session.cc.
//   4. ConfigureCertificateCompression() in
//      net/ssl/cert_compression.cc and the Brotli/BoringSSL APIs
//      used by this wrapper.
//   5. Regenerate chrome_defaults.go and chrome_trust_anchors.go from
//      net/data/ssl/chrome_root_store/ when the Chrome Root Store changes.
//   6. Update http2.ChromeFingerprintVersion (User-Agent and Sec-CH-UA GREASE
//      derive from it automatically) and audit components/embedder_support/
//      user_agent_utils.cc and net/spdy/spdy_session.cc via --diff-audit.
//   7. Rebuild every embedded target (`cd libchrometls && zig build embed`)
//      and run `python3 libchrometls/sync_chromium.py --verify`,
//      TestChromiumVersionSync, and TestClientHelloChromeFingerprint.
//   8. Revalidate the internal SSLImpl record-state fields (including
//      read_traffic_secret/write_traffic_secret and read_sequence/write_sequence),
//      the direct TLS 1.3 EVP_AEAD_CTX_sealv()/EVP_AEAD_CTX_openv_detached()
//      paths, bssl::tls_seal_record() used by chrome_tls_conn_seal_app_data(),
//      and bssl::tls_open_app_data() used by chrome_tls_conn_open_app_data(),
//      including TLS 1.2/1.3 round trips and fallback after post-handshake
//      state changes.
//
// Treat changes to groups, cipher exclusions, signature preferences, ALPS,
// extension permutation, or feature defaults as deliberate fingerprint changes,
// not as routine build maintenance.

namespace {

constexpr size_t kMaxPendingSessions = 4;

constexpr char kChaCha20CipherList[] =
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:"
    "ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:"
    "AES128-GCM-SHA256:AES256-GCM-SHA384:AES128-SHA:AES256-SHA";

constexpr uint16_t kTLS13ChaChaFirst[] = {
    SSL_CIPHER_CHACHA20_POLY1305_SHA256,
    SSL_CIPHER_AES_128_GCM_SHA256,
    SSL_CIPHER_AES_256_GCM_SHA384,
};

constexpr uint32_t kTLS13ChaChaFlags[] = {
    0,
    SSL_CIPHER_FLAG_EQUAL_PREFERENCE_WITH_NEXT,
    0,
};

// Mirrors DecompressBrotliCert() in
// chromium/src/net/ssl/cert_compression.cc.
int DecompressBrotliCert(SSL* /*ssl*/,
                         CRYPTO_BUFFER** out,
                         size_t uncompressed_len,
                         const uint8_t* in,
                         size_t in_len) {
  uint8_t* data = nullptr;
  bssl::UniquePtr<CRYPTO_BUFFER> decompressed(
      CRYPTO_BUFFER_alloc(&data, uncompressed_len));
  if (!decompressed) {
    return 0;
  }

  size_t output_size = uncompressed_len;
  if (BrotliDecoderDecompress(in_len, in, &output_size, data) !=
          BROTLI_DECODER_RESULT_SUCCESS ||
      output_size != uncompressed_len) {
    return 0;
  }

  *out = decompressed.release();
  return 1;
}

bool AlpnWireContains(const uint8_t* wire, int32_t len, const char* target) {
  if (!wire || len <= 0 || !target) {
    return false;
  }
  const size_t target_len = std::strlen(target);
  int32_t pos = 0;
  while (pos < len) {
    uint8_t plen = wire[pos++];
    if (pos + plen > len) {
      return false;
    }
    if (plen == target_len && std::memcmp(wire + pos, target, target_len) == 0) {
      return true;
    }
    pos += plen;
  }
  return false;
}

struct ChromeTLSContext {
  bssl::UniquePtr<SSL_CTX> ssl_ctx;
};

enum class VerifyState {
  kPending,
  kOk,
  kFailed,
};

enum class DeferredReadStatus {
  kNone,
  kEOF,
  kError,
};

struct DirectReadBioState {
  const uint8_t* in = nullptr;
  size_t in_len = 0;
  size_t in_off = 0;
  std::vector<uint8_t> pending;
  size_t pending_off = 0;
};

struct DirectWriteBioState {
  uint8_t* out = nullptr;
  size_t out_cap = 0;
  size_t out_len = 0;
  std::vector<uint8_t> pending;
  size_t pending_off = 0;
};

struct ChromeTLSConn {
  // Declared before |ssl| so SSL (and its BIOs referencing these embedded
  // states) is destroyed before these members.
  DirectReadBioState read_bio;
  DirectWriteBioState write_bio;

  bssl::UniquePtr<SSL> ssl;
  bool is_server = false;
  VerifyState verify_state = VerifyState::kPending;
  VerifyState cert_state = VerifyState::kPending;
  uint8_t verify_alert = SSL_AD_BAD_CERTIFICATE;
  bool skip_verify = false;
  bool capture_sessions = true;
  std::deque<std::vector<uint8_t>> pending_sessions;
  std::vector<uint8_t> client_hello_raw;
  uint8_t* ch_direct_out = nullptr;
  size_t ch_direct_cap = 0;
  size_t ch_direct_len = 0;
  std::vector<uint8_t> server_alpn_wire;
  std::string last_error;
  bool direct_read = false;
  bool direct_write = false;
  DeferredReadStatus deferred_read_status = DeferredReadStatus::kNone;

  // Read-side cached AEAD metadata & deferred alert state (touched only by the
  // serialized read path or under exclusive sslMu).
  uint8_t read_pad_[64] = {0};
  const bssl::SSLAEADContext* cached_read_aead = nullptr;
  size_t cached_read_min_overhead = 0;
  size_t cached_read_tag_len = 0;
  uint16_t cached_read_expected_ver = 0;
  bool cached_read_is_tls13 = false;
  bool cached_read_direct_aead = false;
  uint8_t fast_open_alert = 0;
  uint8_t fast_open_peer_alert[2] = {0, 0};
  bool has_fast_open_peer_alert = false;
  uint8_t cached_read_iv[12] = {0};
  uint64_t cached_read_secret_tag = 0;
  bssl::ScopedEVP_AEAD_CTX direct_read_aead_ctx;

  // Write-side cached AEAD metadata (touched only by the serialized write path
  // or under exclusive sslMu), separated onto its own cache line.
  uint8_t write_pad_[64] = {0};
  const bssl::SSLAEADContext* cached_write_aead = nullptr;
  size_t cached_seal_overhead = 0;
  size_t cached_write_tag_len = 0;
  bool cached_write_direct_aead = false;
  uint8_t cached_write_iv[12] = {0};
  uint64_t cached_write_secret_tag = 0;
  bssl::ScopedEVP_AEAD_CTX direct_write_aead_ctx;

  ~ChromeTLSConn() {
    OPENSSL_cleanse(cached_read_iv, sizeof(cached_read_iv));
    OPENSSL_cleanse(cached_write_iv, sizeof(cached_write_iv));
    OPENSSL_cleanse(&cached_read_secret_tag, sizeof(cached_read_secret_tag));
    OPENSSL_cleanse(&cached_write_secret_tag, sizeof(cached_write_secret_tag));
  }
};

inline uint64_t LoadSecretTag(bssl::Span<const uint8_t> secret) {
  if (secret.size() < sizeof(uint64_t)) {
    return 0;
  }
  uint64_t tag = 0;
  std::memcpy(&tag, secret.data(), sizeof(tag));
  return tag;
}

inline void MakeTLS13Nonce(uint8_t nonce[12],
                           const uint8_t iv[12],
                           uint64_t seq) {
  std::memcpy(nonce, iv, 12);
  nonce[4] ^= static_cast<uint8_t>(seq >> 56);
  nonce[5] ^= static_cast<uint8_t>(seq >> 48);
  nonce[6] ^= static_cast<uint8_t>(seq >> 40);
  nonce[7] ^= static_cast<uint8_t>(seq >> 32);
  nonce[8] ^= static_cast<uint8_t>(seq >> 24);
  nonce[9] ^= static_cast<uint8_t>(seq >> 16);
  nonce[10] ^= static_cast<uint8_t>(seq >> 8);
  nonce[11] ^= static_cast<uint8_t>(seq);
}

// Derives a direct EVP_AEAD_CTX and 12-byte static IV from BoringSSL's current
// TLS 1.3 traffic secret so the application-data fast path can decrypt directly
// into plain_out (EVP_AEAD_CTX_openv_detached) and seal directly into wire_out
// (EVP_AEAD_CTX_sealv) without intermediate in-place copies.
bool DeriveTLS13DirectAEAD(const bssl::SSLImpl* impl,
                           const bssl::SSLAEADContext* aead,
                           enum evp_aead_direction_t direction,
                           bssl::Span<const uint8_t> traffic_secret,
                           bssl::ScopedEVP_AEAD_CTX* out_ctx,
                           uint8_t out_iv[12],
                           size_t* out_tag_len) {
  out_ctx->Reset();
  *out_tag_len = 0;
  if (!impl || !aead || !aead->cipher() || traffic_secret.empty() ||
      bssl::CRYPTO_fuzzer_mode_enabled()) {
    return false;
  }
  const bssl::SSLSession* session = bssl::ssl_get_session(impl);
  if (!session) {
    return false;
  }
  const EVP_MD* digest = bssl::ssl_session_get_digest(session);
  if (!digest || traffic_secret.size() != EVP_MD_size(digest)) {
    return false;
  }
  const EVP_AEAD* evp_aead = nullptr;
  switch (SSL_CIPHER_get_protocol_id(aead->cipher())) {
    case SSL_CIPHER_AES_128_GCM_SHA256:
      evp_aead = EVP_aead_aes_128_gcm();
      break;
    case SSL_CIPHER_AES_256_GCM_SHA384:
      evp_aead = EVP_aead_aes_256_gcm();
      break;
    case SSL_CIPHER_CHACHA20_POLY1305_SHA256:
      evp_aead = EVP_aead_chacha20_poly1305();
      break;
    default:
      return false;
  }
  if (!evp_aead || EVP_AEAD_nonce_length(evp_aead) != 12) {
    return false;
  }
  const size_t key_len = EVP_AEAD_key_length(evp_aead);
  const size_t tag_len = EVP_AEAD_max_overhead(evp_aead);
  if (key_len == 0 || key_len > EVP_AEAD_MAX_KEY_LENGTH || tag_len == 0) {
    return false;
  }

  // RFC 8446 Section 7.1 & 7.3: HKDF-Expand-Label(Secret, "key"/"iv", "", L).
  const uint8_t key_info[13] = {
      static_cast<uint8_t>((key_len >> 8) & 0xffu),
      static_cast<uint8_t>(key_len & 0xffu),
      9,
      't', 'l', 's', '1', '3', ' ', 'k', 'e', 'y',
      0,
  };
  const uint8_t iv_info[12] = {
      0, 12,
      8,
      't', 'l', 's', '1', '3', ' ', 'i', 'v',
      0,
  };

  uint8_t key[EVP_AEAD_MAX_KEY_LENGTH];
  uint8_t iv[12];
  bool ok =
      HKDF_expand(key, key_len, digest, traffic_secret.data(),
                  traffic_secret.size(), key_info, sizeof(key_info)) == 1 &&
      HKDF_expand(iv, sizeof(iv), digest, traffic_secret.data(),
                  traffic_secret.size(), iv_info, sizeof(iv_info)) == 1 &&
      EVP_AEAD_CTX_init_with_direction(out_ctx->get(), evp_aead, key, key_len,
                                       EVP_AEAD_DEFAULT_TAG_LENGTH,
                                       direction) == 1;
  OPENSSL_cleanse(key, sizeof(key));
  if (!ok) {
    out_ctx->Reset();
    OPENSSL_cleanse(iv, sizeof(iv));
    return false;
  }
  std::memcpy(out_iv, iv, sizeof(iv));
  OPENSSL_cleanse(iv, sizeof(iv));
  *out_tag_len = tag_len;
  return true;
}

int DirectReadBioCreate(BIO* bio) {
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 1);
  return 1;
}

int DirectReadBioDestroy(BIO* bio) {
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 0);
  return 1;
}

int DirectReadBioRead(BIO* bio, char* out, int out_len) {
  auto* state = static_cast<DirectReadBioState*>(BIO_get_data(bio));
  if (!state || !out || out_len <= 0) {
    return 0;
  }
  BIO_clear_retry_flags(bio);

  size_t requested = static_cast<size_t>(out_len);
  if (state->pending_off < state->pending.size()) {
    size_t copied =
        std::min(state->pending.size() - state->pending_off, requested);
    std::memcpy(out, state->pending.data() + state->pending_off, copied);
    state->pending_off += copied;
    if (state->pending_off == state->pending.size()) {
      state->pending.clear();
      state->pending_off = 0;
    }
    return static_cast<int>(copied);
  }
  if (state->in_off < state->in_len) {
    size_t copied = std::min(state->in_len - state->in_off, requested);
    std::memcpy(out, state->in + state->in_off, copied);
    state->in_off += copied;
    return static_cast<int>(copied);
  }

  BIO_set_retry_read(bio);
  return -1;
}

long DirectReadBioCtrl(BIO* bio, int cmd, long /*num*/, void* /*ptr*/) {
  auto* state = static_cast<DirectReadBioState*>(BIO_get_data(bio));
  switch (cmd) {
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_PENDING:
      if (!state) {
        return 0;
      }
      return static_cast<long>((state->pending.size() - state->pending_off) +
                               (state->in_len - state->in_off));
    case BIO_CTRL_WPENDING:
      return 0;
    case BIO_CTRL_EOF:
      return 0;
    default:
      return 0;
  }
}

const BIO_METHOD* DirectReadBioMethod() {
  static const BIO_METHOD* method = [] {
    BIO_METHOD* created =
        BIO_meth_new(BIO_TYPE_SOURCE_SINK, "chrometls direct read");
    if (!created ||
        !BIO_meth_set_create(created, DirectReadBioCreate) ||
        !BIO_meth_set_destroy(created, DirectReadBioDestroy) ||
        !BIO_meth_set_read(created, DirectReadBioRead) ||
        !BIO_meth_set_ctrl(created, DirectReadBioCtrl)) {
      BIO_meth_free(created);
      return static_cast<const BIO_METHOD*>(nullptr);
    }
    return static_cast<const BIO_METHOD*>(created);
  }();
  return method;
}

int DirectWriteBioCreate(BIO* bio) {
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 1);
  return 1;
}

int DirectWriteBioDestroy(BIO* bio) {
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 0);
  return 1;
}

int DirectWriteBioWrite(BIO* bio,
                        const char* in,
                        size_t len,
                        size_t* out_written) {
  auto* state = static_cast<DirectWriteBioState*>(BIO_get_data(bio));
  if (!state || !out_written) {
    return 0;
  }
  BIO_clear_retry_flags(bio);
  *out_written = 0;

  if (state->out) {
    size_t available = state->out_cap - state->out_len;
    size_t copied = std::min(len, available);
    if (copied > 0) {
      std::memcpy(state->out + state->out_len, in, copied);
    }
    state->out_len += copied;
    if (copied < len) {
      state->pending.insert(state->pending.end(), in + copied, in + len);
    }
    *out_written = len;
    return 1;
  }

  state->pending.insert(state->pending.end(), in, in + len);
  *out_written = len;
  return 1;
}

long DirectWriteBioCtrl(BIO* bio, int cmd, long /*num*/, void* /*ptr*/) {
  auto* state = static_cast<DirectWriteBioState*>(BIO_get_data(bio));
  switch (cmd) {
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_PENDING:
    case BIO_CTRL_WPENDING:
      if (!state) {
        return 0;
      }
      return static_cast<long>(state->pending.size() - state->pending_off);
    case BIO_CTRL_EOF:
      return 0;
    default:
      return 0;
  }
}

const BIO_METHOD* DirectWriteBioMethod() {
  static const BIO_METHOD* method = [] {
    BIO_METHOD* created =
        BIO_meth_new(BIO_TYPE_SOURCE_SINK, "chrometls direct write");
    if (!created ||
        !BIO_meth_set_create(created, DirectWriteBioCreate) ||
        !BIO_meth_set_destroy(created, DirectWriteBioDestroy) ||
        !BIO_meth_set_write_ex(created, DirectWriteBioWrite) ||
        !BIO_meth_set_ctrl(created, DirectWriteBioCtrl)) {
      BIO_meth_free(created);
      return static_cast<const BIO_METHOD*>(nullptr);
    }
    return static_cast<const BIO_METHOD*>(created);
  }();
  return method;
}

bool AttachDirectBios(ChromeTLSConn* conn) {
  const BIO_METHOD* read_method = DirectReadBioMethod();
  const BIO_METHOD* write_method = DirectWriteBioMethod();
  if (!read_method || !write_method) {
    return false;
  }
  BIO* rbio = BIO_new(read_method);
  BIO* wbio = BIO_new(write_method);
  if (!rbio || !wbio) {
    BIO_free(rbio);
    BIO_free(wbio);
    return false;
  }
  BIO_set_data(rbio, &conn->read_bio);
  BIO_set_data(wbio, &conn->write_bio);
  SSL_set_bio(conn->ssl.get(), rbio, wbio);
  conn->direct_read = true;
  conn->direct_write = true;
  return true;
}

inline void BeginDirectInput(ChromeTLSConn* conn,
                             const uint8_t* wire_in,
                             size_t wire_len) {
  conn->read_bio.in = wire_in;
  conn->read_bio.in_len = wire_len;
  conn->read_bio.in_off = 0;
}

inline size_t EndDirectInput(ChromeTLSConn* conn) {
  size_t consumed = conn->read_bio.in_off;
  conn->read_bio.in = nullptr;
  conn->read_bio.in_len = 0;
  conn->read_bio.in_off = 0;
  return consumed;
}

inline void BeginDirectOutput(ChromeTLSConn* conn,
                              uint8_t* wire_out,
                              size_t wire_cap) {
  DirectWriteBioState& state = conn->write_bio;
  state.out = wire_out;
  state.out_cap = wire_cap;
  state.out_len = 0;

  if (state.pending_off < state.pending.size() && wire_cap > 0) {
    size_t copied = std::min(state.pending.size() - state.pending_off, wire_cap);
    std::memcpy(wire_out, state.pending.data() + state.pending_off, copied);
    state.pending_off += copied;
    state.out_len = copied;
    if (state.pending_off == state.pending.size()) {
      state.pending.clear();
      state.pending_off = 0;
    }
  }
}

inline size_t EndDirectOutput(ChromeTLSConn* conn) {
  DirectWriteBioState& state = conn->write_bio;
  size_t written = state.out_len;
  state.out = nullptr;
  state.out_cap = 0;
  state.out_len = 0;
  return written;
}

void FreeChaCha20Ctx(void* /*parent*/,
                     void* ptr,
                     CRYPTO_EX_DATA* /*ad*/,
                     int /*index*/,
                     long /*argl*/,
                     void* /*argp*/) {
  SSL_CTX_free(static_cast<SSL_CTX*>(ptr));
}

int GetChaCha20CtxExDataIndex() {
  static const int idx =
      SSL_CTX_get_ex_new_index(0, nullptr, nullptr, nullptr, FreeChaCha20Ctx);
  return idx;
}

int GetConnExDataIndex() {
  static const int idx =
      SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, nullptr);
  return idx;
}

ChromeTLSConn* GetConn(const SSL* ssl) {
  return static_cast<ChromeTLSConn*>(
      SSL_get_ex_data(ssl, GetConnExDataIndex()));
}

void CaptureLastError(ChromeTLSConn* conn, const char* fallback) {
  if (!conn) {
    return;
  }
  uint32_t err = ERR_get_error();
  if (err != 0) {
    char buf[256];
    ERR_error_string_n(err, buf, sizeof(buf));
    conn->last_error.assign(buf);
    ERR_clear_error();
  } else if (fallback) {
    conn->last_error.assign(fallback);
  }
}

enum ssl_verify_result_t CustomVerifyCallback(SSL* ssl, uint8_t* out_alert) {
  ChromeTLSConn* conn = GetConn(ssl);
  if (!conn || conn->skip_verify) {
    return ssl_verify_ok;
  }
  switch (conn->verify_state) {
    case VerifyState::kPending:
      return ssl_verify_retry;
    case VerifyState::kOk:
      return ssl_verify_ok;
    case VerifyState::kFailed:
      *out_alert = conn->verify_alert;
      return ssl_verify_invalid;
  }
  *out_alert = SSL_AD_INTERNAL_ERROR;
  return ssl_verify_invalid;
}

int NewSessionCallback(SSL* ssl, SSL_SESSION* session) {
  ChromeTLSConn* conn = GetConn(ssl);
  if (!conn || !session || !conn->capture_sessions) {
    return 0;
  }
  uint8_t* out_data = nullptr;
  size_t out_len = 0;
  if (SSL_SESSION_to_bytes(session, &out_data, &out_len) && out_data &&
      out_len > 0) {
    if (conn->pending_sessions.size() >= kMaxPendingSessions) {
      conn->pending_sessions.pop_front();
    }
    conn->pending_sessions.emplace_back(out_data, out_data + out_len);
    OPENSSL_free(out_data);
  }
  // Returning 0 tells BoringSSL we did not take ownership of |session|.
  return 0;
}

enum ssl_select_cert_result_t ServerSelectCertCallback(
    const SSL_CLIENT_HELLO* ch) {
  if (!ch || !ch->ssl) {
    return ssl_select_cert_error;
  }
  ChromeTLSConn* conn = GetConn(ch->ssl);
  if (!conn) {
    return ssl_select_cert_error;
  }
  switch (conn->cert_state) {
    case VerifyState::kPending:
      if (ch->client_hello && ch->client_hello_len > 0) {
        if (conn->ch_direct_out && conn->write_bio.out_len == 0 &&
            ch->client_hello_len <= conn->ch_direct_cap) {
          std::memcpy(conn->ch_direct_out, ch->client_hello,
                      ch->client_hello_len);
          conn->ch_direct_len = ch->client_hello_len;
          conn->client_hello_raw.clear();
        } else {
          conn->ch_direct_len = 0;
          conn->client_hello_raw.assign(
              ch->client_hello, ch->client_hello + ch->client_hello_len);
        }
      } else {
        conn->ch_direct_len = 0;
        conn->client_hello_raw.clear();
      }
      return ssl_select_cert_retry;
    case VerifyState::kOk:
      return ssl_select_cert_success;
    case VerifyState::kFailed:
      return ssl_select_cert_error;
  }
  return ssl_select_cert_error;
}

int ServerAlpnSelectCallback(SSL* ssl,
                             const uint8_t** out,
                             uint8_t* out_len,
                             const uint8_t* in,
                             unsigned in_len,
                             void* /*arg*/) {
  ChromeTLSConn* conn = GetConn(ssl);
  if (!conn || conn->server_alpn_wire.empty()) {
    return SSL_TLSEXT_ERR_NOACK;
  }
  unsigned char* selected = nullptr;
  unsigned char selected_len = 0;
  if (SSL_select_next_proto(
          &selected, &selected_len, conn->server_alpn_wire.data(),
          static_cast<unsigned>(conn->server_alpn_wire.size()), in, in_len) ==
      OPENSSL_NPN_NEGOTIATED) {
    *out = selected;
    *out_len = selected_len;
    return SSL_TLSEXT_ERR_OK;
  }
  return SSL_TLSEXT_ERR_NOACK;
}

int32_t MapSSLError(ChromeTLSConn* conn, int ret) {
  int ssl_err = SSL_get_error(conn->ssl.get(), ret);
  switch (ssl_err) {
    case SSL_ERROR_WANT_READ:
      return CHROME_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE:
      return CHROME_TLS_WANT_WRITE;
    case SSL_ERROR_WANT_CERTIFICATE_VERIFY:
      return CHROME_TLS_WANT_VERIFY;
    case SSL_ERROR_PENDING_CERTIFICATE:
      return CHROME_TLS_WANT_CERT;
    case SSL_ERROR_ZERO_RETURN:
      return CHROME_TLS_OK;
    default:
      uint32_t queued_error = ERR_peek_error();
      if (queued_error != 0 && ERR_GET_LIB(queued_error) == ERR_LIB_SSL &&
          ERR_GET_REASON(queued_error) == SSL_R_ECH_REJECTED) {
        CaptureLastError(conn, "ECH rejected");
        return CHROME_TLS_ECH_REJECTED;
      }
      CaptureLastError(conn, "boringssl error");
      return CHROME_TLS_ERR;
  }
}

}  // namespace

extern "C" {

uintptr_t chrome_tls_ctx_new(void) {
  auto ctx = std::make_unique<ChromeTLSContext>();
  // Chromium uses TLS_with_buffers_method() here. TLS_client_method() is
  // intentional: CustomVerifyCallback() delegates certificate verification to
  // Go before Client Finished is sent.
  ctx->ssl_ctx.reset(SSL_CTX_new(TLS_client_method()));
  if (!ctx->ssl_ctx) {
    return 0;
  }

  // Mirror the SSL_CTX defaults established by
  // SSLClientSocketImpl::SSLContext::SSLContext() in
  // chromium/src/net/socket/ssl_client_socket_impl.cc and
  // ConfigureCertificateCompression() in
  // chromium/src/net/ssl/cert_compression.cc, using Chromium 158 defaults.
  SSL_CTX_set_grease_enabled(ctx->ssl_ctx.get(), 1);
  SSL_CTX_set_reverify_on_resume(ctx->ssl_ctx.get(), 1);
  SSL_CTX_set_session_cache_mode(
      ctx->ssl_ctx.get(), SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
  SSL_CTX_set_timeout(ctx->ssl_ctx.get(), 3600);
  SSL_CTX_sess_set_new_cb(ctx->ssl_ctx.get(), NewSessionCallback);
  SSL_CTX_set_custom_verify(ctx->ssl_ctx.get(), SSL_VERIFY_PEER,
                            CustomVerifyCallback);

  if (!SSL_CTX_add_cert_compression_alg(ctx->ssl_ctx.get(),
                                        TLSEXT_cert_compression_brotli,
                                        nullptr, DecompressBrotliCert)) {
    return 0;
  }

  // Move static Chrome client defaults onto SSL_CTX so per-connection creation
  // avoids re-parsing cipher strings and copying static preference arrays.
  static const uint16_t kGroupsChrome[] = {
      SSL_GROUP_X25519_MLKEM768,
      SSL_GROUP_X25519,
      SSL_GROUP_SECP256R1,
      SSL_GROUP_SECP384R1,
  };
  static const uint16_t kVerifyPrefs[] = {
      SSL_SIGN_ML_DSA_44,
      SSL_SIGN_ML_DSA_65,
      SSL_SIGN_ML_DSA_87,
      SSL_SIGN_ECDSA_SECP256R1_SHA256,
      SSL_SIGN_RSA_PSS_RSAE_SHA256,
      SSL_SIGN_RSA_PKCS1_SHA256,
      SSL_SIGN_ECDSA_SECP384R1_SHA384,
      SSL_SIGN_RSA_PSS_RSAE_SHA384,
      SSL_SIGN_RSA_PKCS1_SHA384,
      SSL_SIGN_RSA_PSS_RSAE_SHA512,
      SSL_SIGN_RSA_PKCS1_SHA512,
  };
  if (!SSL_CTX_set_min_proto_version(ctx->ssl_ctx.get(), TLS1_2_VERSION) ||
      !SSL_CTX_set_max_proto_version(ctx->ssl_ctx.get(), TLS1_3_VERSION) ||
      !SSL_CTX_set_strict_cipher_list(ctx->ssl_ctx.get(),
                                      "ALL:!aPSK:!ECDSA+SHA1:!3DES") ||
      !SSL_CTX_set_verify_algorithm_prefs(ctx->ssl_ctx.get(), kVerifyPrefs,
                                          std::size(kVerifyPrefs)) ||
      !SSL_CTX_set1_group_ids(ctx->ssl_ctx.get(), kGroupsChrome,
                              std::size(kGroupsChrome))) {
    ERR_clear_error();
    return 0;
  }
  SSL_CTX_set_options(ctx->ssl_ctx.get(), SSL_OP_LEGACY_SERVER_CONNECT);
  SSL_CTX_set_mode(ctx->ssl_ctx.get(),
                   SSL_MODE_CBC_RECORD_SPLITTING |
                       SSL_MODE_ENABLE_FALSE_START |
                       SSL_MODE_ENABLE_PARTIAL_WRITE |
                       SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
  SSL_CTX_enable_signed_cert_timestamps(ctx->ssl_ctx.get());
  SSL_CTX_enable_ocsp_stapling(ctx->ssl_ctx.get());
  SSL_CTX_set_permute_extensions(ctx->ssl_ctx.get(), 1);

  return reinterpret_cast<uintptr_t>(ctx.release());
}

uintptr_t chrome_tls_server_ctx_new(void) {
  auto ctx = std::make_unique<ChromeTLSContext>();
  ctx->ssl_ctx.reset(SSL_CTX_new(TLS_server_method()));
  if (!ctx->ssl_ctx) {
    return 0;
  }

  // Stateless session tickets (TLS 1.2 + TLS 1.3) work lock-free without
  // BoringSSL's internal stateful session-ID table.
  SSL_CTX_set_session_cache_mode(
      ctx->ssl_ctx.get(), SSL_SESS_CACHE_SERVER | SSL_SESS_CACHE_NO_INTERNAL);
  SSL_CTX_set_timeout(ctx->ssl_ctx.get(), 7200);
  if (!SSL_CTX_set_min_proto_version(ctx->ssl_ctx.get(), TLS1_2_VERSION) ||
      !SSL_CTX_set_max_proto_version(ctx->ssl_ctx.get(), TLS1_3_VERSION) ||
      !SSL_CTX_set_strict_cipher_list(ctx->ssl_ctx.get(), "ALL:!aPSK:!3DES")) {
    ERR_clear_error();
    return 0;
  }
  SSL_CTX_set_mode(ctx->ssl_ctx.get(),
                   SSL_MODE_ENABLE_PARTIAL_WRITE |
                       SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  SSL_CTX_set_select_certificate_cb(ctx->ssl_ctx.get(),
                                    ServerSelectCertCallback);
  SSL_CTX_set_alpn_select_cb(ctx->ssl_ctx.get(), ServerAlpnSelectCallback,
                             nullptr);

  // Pre-build a sibling SSL_CTX with ChaCha20 cipher lists already parsed so
  // PreferChaCha20 connections can switch via SSL_set_SSL_CTX (keeping
  // ssl->session_ctx pointing to ctx->ssl_ctx for shared session tickets and
  // automatic 48h ticket key rotation) without re-parsing the cipher string.
  bssl::UniquePtr<SSL_CTX> chacha_ctx(SSL_CTX_new(TLS_server_method()));
  if (chacha_ctx &&
      SSL_CTX_set_min_proto_version(chacha_ctx.get(), TLS1_2_VERSION) &&
      SSL_CTX_set_max_proto_version(chacha_ctx.get(), TLS1_3_VERSION) &&
      SSL_CTX_set1_tls13_ciphers(chacha_ctx.get(), kTLS13ChaChaFirst,
                                 kTLS13ChaChaFlags,
                                 std::size(kTLS13ChaChaFirst)) &&
      SSL_CTX_set_strict_cipher_list(chacha_ctx.get(), kChaCha20CipherList)) {
    SSL_CTX_set_options(chacha_ctx.get(), SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(chacha_ctx.get(),
                     SSL_MODE_ENABLE_PARTIAL_WRITE |
                         SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    SSL_CTX_set_select_certificate_cb(chacha_ctx.get(),
                                      ServerSelectCertCallback);
    SSL_CTX_set_alpn_select_cb(chacha_ctx.get(), ServerAlpnSelectCallback,
                               nullptr);
    if (SSL_CTX_set_ex_data(ctx->ssl_ctx.get(), GetChaCha20CtxExDataIndex(),
                            chacha_ctx.get())) {
      chacha_ctx.release();
    }
  } else {
    ERR_clear_error();
  }

  return reinterpret_cast<uintptr_t>(ctx.release());
}

void chrome_tls_ctx_free(uintptr_t ctx_handle) {
  delete reinterpret_cast<ChromeTLSContext*>(ctx_handle);
}

uintptr_t chrome_tls_cred_new(uint32_t /*flags*/,
                              const uint8_t* cert_chain_buf,
                              int32_t cert_chain_len,
                              const uint8_t* key_pkcs8_der,
                              int32_t key_len) {
  if (!cert_chain_buf || cert_chain_len <= 0 || !key_pkcs8_der ||
      key_len <= 0) {
    return 0;
  }

  std::vector<bssl::UniquePtr<CRYPTO_BUFFER>> owned_certs;
  std::vector<CRYPTO_BUFFER*> raw_certs;
  size_t off = 0;
  const size_t total = static_cast<size_t>(cert_chain_len);
  while (off < total) {
    if (off + 4 > total) {
      return 0;
    }
    uint32_t der_len =
        static_cast<uint32_t>(cert_chain_buf[off + 0]) |
        (static_cast<uint32_t>(cert_chain_buf[off + 1]) << 8) |
        (static_cast<uint32_t>(cert_chain_buf[off + 2]) << 16) |
        (static_cast<uint32_t>(cert_chain_buf[off + 3]) << 24);
    off += 4;
    if (der_len == 0 || off + der_len > total) {
      return 0;
    }
    bssl::UniquePtr<CRYPTO_BUFFER> buf(
        CRYPTO_BUFFER_new(cert_chain_buf + off, der_len, nullptr));
    if (!buf) {
      return 0;
    }
    raw_certs.push_back(buf.get());
    owned_certs.push_back(std::move(buf));
    off += der_len;
  }
  if (raw_certs.empty()) {
    return 0;
  }

  CBS key_cbs;
  CBS_init(&key_cbs, key_pkcs8_der, static_cast<size_t>(key_len));
  bssl::UniquePtr<EVP_PKEY> pkey(EVP_parse_private_key(&key_cbs));
  if (!pkey || CBS_len(&key_cbs) != 0) {
    ERR_clear_error();
    return 0;
  }

  bssl::UniquePtr<SSL_CREDENTIAL> cred(SSL_CREDENTIAL_new_x509());
  if (!cred ||
      !SSL_CREDENTIAL_set1_cert_chain(cred.get(), raw_certs.data(),
                                      raw_certs.size()) ||
      !SSL_CREDENTIAL_set1_private_key(cred.get(), pkey.get())) {
    ERR_clear_error();
    return 0;
  }

  return reinterpret_cast<uintptr_t>(cred.release());
}

int32_t chrome_tls_cred_set_extensions(uintptr_t cred_handle,
                                       const uint8_t* ocsp_staple,
                                       int32_t ocsp_len,
                                       const uint8_t* sct_list,
                                       int32_t sct_len) {
  auto* cred = reinterpret_cast<SSL_CREDENTIAL*>(cred_handle);
  if (!cred) {
    return CHROME_TLS_ERR;
  }
  if (ocsp_staple && ocsp_len > 0) {
    bssl::UniquePtr<CRYPTO_BUFFER> ocsp_buf(
        CRYPTO_BUFFER_new(ocsp_staple, static_cast<size_t>(ocsp_len), nullptr));
    if (!ocsp_buf ||
        !SSL_CREDENTIAL_set1_ocsp_response(cred, ocsp_buf.get())) {
      ERR_clear_error();
      return CHROME_TLS_ERR;
    }
  }
  if (sct_list && sct_len > 0) {
    bssl::UniquePtr<CRYPTO_BUFFER> sct_buf(
        CRYPTO_BUFFER_new(sct_list, static_cast<size_t>(sct_len), nullptr));
    if (!sct_buf ||
        !SSL_CREDENTIAL_set1_signed_cert_timestamp_list(cred, sct_buf.get())) {
      ERR_clear_error();
      return CHROME_TLS_ERR;
    }
  }
  return CHROME_TLS_OK;
}

void chrome_tls_cred_free(uintptr_t cred_handle) {
  SSL_CREDENTIAL_free(reinterpret_cast<SSL_CREDENTIAL*>(cred_handle));
}

uintptr_t chrome_tls_conn_new(uintptr_t ctx_handle,
                              const char* sni,
                              const uint8_t* alpn_wire,
                              int32_t alpn_len,
                              uint32_t flags) {
  auto* ctx = reinterpret_cast<ChromeTLSContext*>(ctx_handle);
  if (!ctx || !ctx->ssl_ctx) {
    return 0;
  }

  auto conn = std::make_unique<ChromeTLSConn>();
  conn->skip_verify = (flags & CHROME_TLS_FLAG_SKIP_VERIFY) != 0;
  conn->capture_sessions = (flags & CHROME_TLS_FLAG_NO_SESSIONS) == 0;
  conn->ssl.reset(SSL_new(ctx->ssl_ctx.get()));
  if (!conn->ssl) {
    return 0;
  }

  SSL* ssl = conn->ssl.get();
  SSL_set_ex_data(ssl, GetConnExDataIndex(), conn.get());

  if (!AttachDirectBios(conn.get())) {
    return 0;
  }

  if (sni && sni[0] != '\0') {
    if (!SSL_set_tlsext_host_name(ssl, sni)) {
      return 0;
    }
  }

  // In normal mode, SSL_CTX already carries kGroupsChrome. NO_POST_QUANTUM
  // overrides supported groups and key shares to drop X25519MLKEM768.
  if ((flags & CHROME_TLS_FLAG_NO_POST_QUANTUM) != 0) {
    static const uint16_t kGroupsNoPQ[] = {
        SSL_GROUP_X25519,
        SSL_GROUP_SECP256R1,
        SSL_GROUP_SECP384R1,
    };
    static const uint16_t kKeySharesNoPQ[] = {
        SSL_GROUP_X25519,
    };
    if (!SSL_set1_group_ids(ssl, kGroupsNoPQ, std::size(kGroupsNoPQ)) ||
        !SSL_set1_client_key_shares(ssl, kKeySharesNoPQ,
                                    std::size(kKeySharesNoPQ))) {
      return 0;
    }
  } else {
    static const uint16_t kKeySharesChrome[] = {
        SSL_GROUP_X25519_MLKEM768,
        SSL_GROUP_X25519,
    };
    if (!SSL_set1_client_key_shares(ssl, kKeySharesChrome,
                                    std::size(kKeySharesChrome))) {
      return 0;
    }
  }

  // Static version, cipher list, verify prefs, options, modes, SCT, OCSP, and
  // extension permutation defaults are inherited from SSL_CTX.
  if ((flags & CHROME_TLS_FLAG_TLS13_ONLY) != 0) {
    if (!SSL_set_min_proto_version(ssl, TLS1_3_VERSION)) {
      return 0;
    }
  }

  SSL_set_alps_use_new_codepoint(
      ssl, (flags & CHROME_TLS_FLAG_USE_OLD_ALPS) == 0 ? 1 : 0);

  if (alpn_wire && alpn_len > 0) {
    if (SSL_set_alpn_protos(ssl, alpn_wire, static_cast<size_t>(alpn_len)) !=
        0) {
      return 0;
    }
    if ((flags & CHROME_TLS_FLAG_NO_ALPS) == 0 &&
        AlpnWireContains(alpn_wire, alpn_len, "h2")) {
      static const uint8_t kH2[] = {'h', '2'};
      if (!SSL_add_application_settings(ssl, kH2, sizeof(kH2), nullptr, 0)) {
        return 0;
      }
    }
  }

  SSL_set_renegotiate_mode(ssl, ssl_renegotiate_explicit);
  SSL_set_shed_handshake_config(ssl, 1);

  if ((flags & CHROME_TLS_FLAG_NO_ECH_GREASE) == 0) {
    SSL_set_enable_ech_grease(ssl, 1);
  }
  if ((flags & CHROME_TLS_FLAG_NO_PERMUTE_EXT) != 0) {
    SSL_set_permute_extensions(ssl, 0);
  }

  SSL_set_connect_state(ssl);
  return reinterpret_cast<uintptr_t>(conn.release());
}

static int32_t ApplyServerParams(ChromeTLSConn* conn,
                                 const uint8_t* alpn_wire,
                                 int32_t alpn_len,
                                 const uint64_t* params,
                                 int32_t params_count) {
  if (!conn || !conn->ssl || !conn->is_server || !params || params_count < 1 ||
      (alpn_len > 0 && !alpn_wire) || alpn_len < 0) {
    return CHROME_TLS_ERR;
  }

  std::vector<uint8_t>().swap(conn->client_hello_raw);

  const uint64_t opts = params[0];
  if ((opts & CHROME_TLS_SERVER_OPT_REJECT) != 0) {
    conn->cert_state = VerifyState::kFailed;
    return CHROME_TLS_OK;
  }

  SSL* ssl = conn->ssl.get();
  ERR_clear_error();

  uint16_t min_ver = static_cast<uint16_t>(opts & 0xffffu);
  uint16_t max_ver = static_cast<uint16_t>((opts >> 16) & 0xffffu);
  if (min_ver == 0) {
    min_ver = TLS1_2_VERSION;
  }
  if (max_ver == 0) {
    max_ver = TLS1_3_VERSION;
  }
  if (min_ver > max_ver) {
    conn->last_error = "invalid server protocol version range";
    conn->cert_state = VerifyState::kFailed;
    return CHROME_TLS_ERR;
  }
  if (min_ver != TLS1_2_VERSION && !SSL_set_min_proto_version(ssl, min_ver)) {
    CaptureLastError(conn, "invalid server min protocol version");
    conn->cert_state = VerifyState::kFailed;
    return CHROME_TLS_ERR;
  }
  if (max_ver != TLS1_3_VERSION && !SSL_set_max_proto_version(ssl, max_ver)) {
    CaptureLastError(conn, "invalid server max protocol version");
    conn->cert_state = VerifyState::kFailed;
    return CHROME_TLS_ERR;
  }

  if ((opts & CHROME_TLS_SERVER_OPT_DISABLE_TICKETS) != 0) {
    SSL_set_options(ssl, SSL_OP_NO_TICKET);
  }

  if ((opts & CHROME_TLS_SERVER_OPT_NO_POST_QUANTUM) != 0) {
    static const uint16_t kGroupsNoPQ[] = {
        SSL_GROUP_X25519,
        SSL_GROUP_SECP256R1,
        SSL_GROUP_SECP384R1,
    };
    if (!SSL_set1_group_ids(ssl, kGroupsNoPQ, std::size(kGroupsNoPQ))) {
      CaptureLastError(conn, "SSL_set1_group_ids failed");
      conn->cert_state = VerifyState::kFailed;
      return CHROME_TLS_ERR;
    }
  }

  if ((opts & CHROME_TLS_SERVER_OPT_PREFER_CHACHA20) != 0) {
    auto* chacha_ctx = static_cast<SSL_CTX*>(
        SSL_CTX_get_ex_data(SSL_get_SSL_CTX(ssl), GetChaCha20CtxExDataIndex()));
    if (chacha_ctx) {
      if (!SSL_set_SSL_CTX(ssl, chacha_ctx) ||
          !SSL_set1_tls13_ciphers(ssl, kTLS13ChaChaFirst, kTLS13ChaChaFlags,
                                  std::size(kTLS13ChaChaFirst))) {
        CaptureLastError(conn, "configure chacha20 cipher preference failed");
        conn->cert_state = VerifyState::kFailed;
        return CHROME_TLS_ERR;
      }
      SSL_set_options(ssl, SSL_OP_CIPHER_SERVER_PREFERENCE);
    } else if (!SSL_set1_tls13_ciphers(ssl, kTLS13ChaChaFirst,
                                       kTLS13ChaChaFlags,
                                       std::size(kTLS13ChaChaFirst)) ||
               !SSL_set_strict_cipher_list(ssl, kChaCha20CipherList)) {
      CaptureLastError(conn, "configure chacha20 cipher preference failed");
      conn->cert_state = VerifyState::kFailed;
      return CHROME_TLS_ERR;
    } else {
      SSL_set_options(ssl, SSL_OP_CIPHER_SERVER_PREFERENCE);
    }
  } else if ((opts & CHROME_TLS_SERVER_OPT_PREFER_SERVER_CIPHERS) != 0) {
    SSL_set_options(ssl, SSL_OP_CIPHER_SERVER_PREFERENCE);
  }

  if (alpn_wire && alpn_len > 0) {
    conn->server_alpn_wire.assign(alpn_wire, alpn_wire + alpn_len);
  } else {
    conn->server_alpn_wire.clear();
  }

  for (int32_t i = 1; i < params_count; ++i) {
    if (params[i] == 0) {
      continue;
    }
    auto* cred = reinterpret_cast<const SSL_CREDENTIAL*>(
        static_cast<uintptr_t>(params[i]));
    if (!SSL_add1_credential(ssl, cred)) {
      CaptureLastError(conn, "SSL_add1_credential failed");
      conn->cert_state = VerifyState::kFailed;
      return CHROME_TLS_ERR;
    }
  }

  conn->cert_state = VerifyState::kOk;
  return CHROME_TLS_OK;
}

uintptr_t chrome_tls_server_conn_new(uintptr_t ctx_handle, uint32_t /*flags*/) {
  auto* ctx = reinterpret_cast<ChromeTLSContext*>(ctx_handle);
  if (!ctx || !ctx->ssl_ctx) {
    return 0;
  }

  auto conn = std::make_unique<ChromeTLSConn>();
  conn->is_server = true;
  conn->ssl.reset(SSL_new(ctx->ssl_ctx.get()));
  if (!conn->ssl) {
    return 0;
  }

  SSL* ssl = conn->ssl.get();
  SSL_set_ex_data(ssl, GetConnExDataIndex(), conn.get());

  if (!AttachDirectBios(conn.get())) {
    return 0;
  }

  SSL_set_shed_handshake_config(ssl, 1);
  SSL_set_accept_state(ssl);

  return reinterpret_cast<uintptr_t>(conn.release());
}

uintptr_t chrome_tls_server_conn_new_params(uintptr_t ctx_handle,
                                            const uint8_t* alpn_wire,
                                            int32_t alpn_len,
                                            const uint64_t* params,
                                            int32_t params_count) {
  auto* ctx = reinterpret_cast<ChromeTLSContext*>(ctx_handle);
  if (!ctx || !ctx->ssl_ctx || !params || params_count < 1 ||
      (alpn_len > 0 && !alpn_wire) || alpn_len < 0) {
    return 0;
  }

  auto conn = std::make_unique<ChromeTLSConn>();
  conn->is_server = true;
  conn->ssl.reset(SSL_new(ctx->ssl_ctx.get()));
  if (!conn->ssl) {
    return 0;
  }

  SSL* ssl = conn->ssl.get();
  SSL_set_ex_data(ssl, GetConnExDataIndex(), conn.get());

  if (!AttachDirectBios(conn.get())) {
    return 0;
  }

  SSL_set_shed_handshake_config(ssl, 1);
  SSL_set_accept_state(ssl);

  if (ApplyServerParams(conn.get(), alpn_wire, alpn_len, params,
                        params_count) != CHROME_TLS_OK) {
    return 0;
  }

  return reinterpret_cast<uintptr_t>(conn.release());
}

void chrome_tls_conn_free(uintptr_t conn_handle) {
  delete reinterpret_cast<ChromeTLSConn*>(conn_handle);
}

int32_t chrome_tls_conn_close(uintptr_t conn_handle,
                              uint8_t* wire_out,
                              int32_t wire_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn) {
    return 0;
  }
  int32_t written = 0;
  if (conn->ssl && wire_out && wire_cap > 0) {
    ERR_clear_error();
    BeginDirectOutput(conn, wire_out, static_cast<size_t>(wire_cap));
    (void)SSL_shutdown(conn->ssl.get());
    written = static_cast<int32_t>(EndDirectOutput(conn));
  }
  delete conn;
  return written;
}

int32_t chrome_tls_conn_enable_direct_io(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return CHROME_TLS_ERR;
  }
  return (conn->direct_read && conn->direct_write) ? CHROME_TLS_OK
                                                   : CHROME_TLS_ERR;
}

uint64_t chrome_tls_conn_seal_app_data(uintptr_t conn_handle,
                                       const uint8_t* plain_in,
                                       int32_t len,
                                       uint8_t* wire_out,
                                       int32_t wire_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl ||
      (!plain_in && len > 0) || len <= 0 || !wire_out || wire_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_ERR);
  }
  if (!conn->direct_write) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  auto* impl = static_cast<bssl::SSLImpl*>(conn->ssl.get());
  // Control records, pending retries, pending handshake data, pending alerts,
  // KeyUpdate ACKs, and shutdown must keep using SSL_write so that BoringSSL
  // owns their ordering and state updates.
  if (!impl->s3 || !bssl::ssl_can_write(impl) ||
      !impl->s3->aead_write_ctx ||
      impl->s3->aead_write_ctx->is_null_cipher() ||
      impl->s3->write_shutdown != bssl::ssl_shutdown_none ||
      !impl->s3->write_buffer.empty() ||
      impl->s3->unreported_bytes_written != 0 ||
      !impl->s3->pending_write.empty() || impl->s3->pending_flight ||
      (impl->s3->pending_hs_data && impl->s3->pending_hs_data->length > 0) ||
      impl->s3->alert_dispatch ||
      impl->s3->key_update_pending ||
      conn->write_bio.pending_off < conn->write_bio.pending.size()) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  size_t max_fragment = impl->max_send_fragment;
  if (max_fragment == 0 ||
      max_fragment > SSL3_RT_MAX_PLAIN_LENGTH) {
    max_fragment = SSL3_RT_MAX_PLAIN_LENGTH;
  }

  const bssl::SSLAEADContext* write_aead = impl->s3->aead_write_ctx.get();
  const uint64_t write_secret_tag = LoadSecretTag(impl->s3->write_traffic_secret);
  if (conn->cached_write_aead != write_aead ||
      (conn->cached_write_direct_aead &&
       conn->cached_write_secret_tag != write_secret_tag)) {
    conn->cached_seal_overhead = SSL_max_seal_overhead(conn->ssl.get());
    const bool is_tls13 = bssl::ssl_protocol_version(impl) >= TLS1_3_VERSION;
    if (is_tls13) {
      conn->cached_write_direct_aead = DeriveTLS13DirectAEAD(
          impl, write_aead, evp_aead_seal, impl->s3->write_traffic_secret,
          &conn->direct_write_aead_ctx, conn->cached_write_iv,
          &conn->cached_write_tag_len);
      conn->cached_write_secret_tag = write_secret_tag;
    } else {
      conn->direct_write_aead_ctx.Reset();
      conn->cached_write_direct_aead = false;
      conn->cached_write_tag_len = 0;
      conn->cached_write_secret_tag = 0;
    }
    conn->cached_write_aead = write_aead;
  }
  const size_t seal_overhead = conn->cached_seal_overhead;
  const bool buffers_disjoint =
      (plain_in + static_cast<size_t>(len) <= wire_out) ||
      (wire_out + static_cast<size_t>(wire_cap) <= plain_in);
  // Let BoringSSL's own aead_write_ctx seal sequence 0 of each key epoch so
  // EVP_aead_aes_*_gcm_tls13 initializes its internal IV mask correctly in case
  // a later control record (alert, KeyUpdate, close_notify) uses SSL_write.
  const bool use_direct_write =
      conn->cached_write_direct_aead && !impl->msg_callback &&
      buffers_disjoint && impl->s3->write_sequence > 0;

  const uint8_t* input = plain_in;
  size_t input_left = static_cast<size_t>(len);
  size_t output_off = 0;
  size_t plain_written = 0;
  if (use_direct_write) {
    const size_t tag_len = conn->cached_write_tag_len;
    uint64_t write_seq = impl->s3->write_sequence;
    while (input_left > 0) {
      size_t fragment = std::min(input_left, max_fragment);
      size_t output_cap = static_cast<size_t>(wire_cap) - output_off;
      const size_t record_body_len = fragment + 1 + tag_len;
      const size_t record_len = SSL3_RT_HEADER_LENGTH + record_body_len;
      if (record_len > output_cap) {
        if (plain_written == 0) {
          impl->s3->write_sequence = write_seq;
          return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
        }
        break;
      }
      if (write_seq + 1 == 0) {
        impl->s3->write_sequence = write_seq;
        if (plain_written == 0) {
          return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
        }
        return static_cast<uint32_t>(CHROME_TLS_ERR) |
               (static_cast<uint64_t>(output_off) << 32);
      }

      uint8_t* out_rec = wire_out + output_off;
      out_rec[0] = SSL3_RT_APPLICATION_DATA;
      out_rec[1] = static_cast<uint8_t>(TLS1_2_VERSION >> 8);
      out_rec[2] = static_cast<uint8_t>(TLS1_2_VERSION & 0xffu);
      out_rec[3] = static_cast<uint8_t>(record_body_len >> 8);
      out_rec[4] = static_cast<uint8_t>(record_body_len & 0xffu);

      uint8_t nonce[12];
      MakeTLS13Nonce(nonce, conn->cached_write_iv, write_seq);
      const uint8_t content_type = SSL3_RT_APPLICATION_DATA;
      const CRYPTO_IOVEC iov[2] = {
          {out_rec + SSL3_RT_HEADER_LENGTH, input, fragment},
          {out_rec + SSL3_RT_HEADER_LENGTH + fragment, &content_type, 1},
      };
      const CRYPTO_IVEC aad = {out_rec, SSL3_RT_HEADER_LENGTH};
      size_t out_tag_len = 0;
      if (!EVP_AEAD_CTX_sealv(conn->direct_write_aead_ctx.get(), iov, 2,
                              out_rec + SSL3_RT_HEADER_LENGTH + fragment + 1,
                              &out_tag_len, tag_len, nonce, sizeof(nonce), &aad,
                              1) ||
          out_tag_len != tag_len) {
        ERR_clear_error();
        impl->s3->write_sequence = write_seq;
        if (plain_written == 0) {
          return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
        }
        return static_cast<uint32_t>(CHROME_TLS_ERR) |
               (static_cast<uint64_t>(output_off) << 32);
      }
      write_seq++;
      input += fragment;
      input_left -= fragment;
      output_off += record_len;
      plain_written += fragment;
    }
    impl->s3->write_sequence = write_seq;
    return static_cast<uint32_t>(plain_written) |
           (static_cast<uint64_t>(output_off) << 32);
  }

  while (input_left > 0) {
    size_t fragment = std::min(input_left, max_fragment);
    size_t output_cap = static_cast<size_t>(wire_cap) - output_off;
    if (fragment + seal_overhead > output_cap) {
      if (plain_written == 0) {
        return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
      }
      break;
    }

    size_t record_len = 0;
    if (!bssl::tls_seal_record(impl, wire_out + output_off, &record_len,
                               output_cap, SSL3_RT_APPLICATION_DATA, input,
                               fragment)) {
      ERR_clear_error();
      if (plain_written == 0) {
        // Fall back to SSL_write under exclusive lock to report the error.
        return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
      }
      return static_cast<uint32_t>(CHROME_TLS_ERR) |
             (static_cast<uint64_t>(output_off) << 32);
    }
    input += fragment;
    input_left -= fragment;
    output_off += record_len;
    plain_written += fragment;
  }

  return static_cast<uint32_t>(plain_written) |
         (static_cast<uint64_t>(output_off) << 32);
}

int32_t chrome_tls_conn_set_ech_config(uintptr_t conn_handle,
                                       const uint8_t* ech,
                                       int32_t ech_len) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !ech || ech_len <= 0) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  if (!SSL_set1_ech_config_list(conn->ssl.get(), ech,
                                static_cast<size_t>(ech_len))) {
    CaptureLastError(conn, "invalid ECH config list");
    return CHROME_TLS_ERR;
  }
  return CHROME_TLS_OK;
}

int32_t chrome_tls_conn_get_ech_name_override(uintptr_t conn_handle,
                                              char* out_buf,
                                              int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  const char* name = nullptr;
  size_t len = 0;
  SSL_get0_ech_name_override(conn->ssl.get(), &name, &len);
  if (!name || len == 0) {
    return 0;
  }
  if (len > static_cast<size_t>(INT32_MAX)) {
    return CHROME_TLS_ERR;
  }
  int32_t needed = static_cast<int32_t>(len);
  if (!out_buf || cap < needed) {
    return needed;
  }
  std::memcpy(out_buf, name, len);
  return needed;
}

int32_t chrome_tls_conn_get_ech_retry_configs(uintptr_t conn_handle,
                                              uint8_t* out_buf,
                                              int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  const uint8_t* retry_configs = nullptr;
  size_t len = 0;
  SSL_get0_ech_retry_configs(conn->ssl.get(), &retry_configs, &len);
  if (!retry_configs || len == 0) {
    return 0;
  }
  if (len > static_cast<size_t>(INT32_MAX)) {
    return CHROME_TLS_ERR;
  }
  int32_t needed = static_cast<int32_t>(len);
  if (!out_buf || cap < needed) {
    return needed;
  }
  std::memcpy(out_buf, retry_configs, len);
  return needed;
}

int32_t chrome_tls_conn_set_session(uintptr_t conn_handle,
                                    const uint8_t* data,
                                    int32_t len) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !data || len <= 0) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  bssl::UniquePtr<SSL_SESSION> sess(SSL_SESSION_from_bytes(
      data, static_cast<size_t>(len), SSL_get_SSL_CTX(conn->ssl.get())));
  if (!sess) {
    CaptureLastError(conn, "invalid serialized session");
    return CHROME_TLS_ERR;
  }
  if (!SSL_set_session(conn->ssl.get(), sess.get())) {
    CaptureLastError(conn, "SSL_set_session failed");
    return CHROME_TLS_ERR;
  }
  return CHROME_TLS_OK;
}

int32_t chrome_tls_conn_set_trust_anchors(uintptr_t conn_handle,
                                          const uint8_t* data,
                                          int32_t len) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !data || len <= 0) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  if (!SSL_set1_requested_trust_anchors(conn->ssl.get(), data,
                                        static_cast<size_t>(len))) {
    CaptureLastError(conn, "invalid trust anchor ids");
    return CHROME_TLS_ERR;
  }
  return CHROME_TLS_OK;
}

int32_t chrome_tls_conn_handshake(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  int ret = SSL_do_handshake(conn->ssl.get());
  if (ret == 1) {
    // Mirror SSLClientSocketImpl::DoHandshakeComplete(): disallow
    // post-handshake renegotiation once the initial handshake completes.
    SSL_set_renegotiate_mode(conn->ssl.get(), ssl_renegotiate_never);
    if (conn->is_server) {
      std::vector<uint8_t>().swap(conn->client_hello_raw);
      std::vector<uint8_t>().swap(conn->server_alpn_wire);
    }
    return 1;
  }
  return MapSSLError(conn, ret);
}

int32_t chrome_tls_conn_handshake_io(uintptr_t conn_handle,
                                     chrome_tls_handshake_io* io) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !io ||
      (io->wire_in_len > 0 && !io->wire_in) || io->wire_in_len < 0 ||
      (io->wire_out_cap > 0 && !io->wire_out) || io->wire_out_cap < 0) {
    return CHROME_TLS_ERR;
  }

  io->wire_in_consumed = 0;
  io->wire_out_len = 0;
  io->out_pending = 0;
  io->client_hello_len = 0;

  BeginDirectInput(conn, io->wire_in, static_cast<size_t>(io->wire_in_len));
  BeginDirectOutput(conn, io->wire_out, static_cast<size_t>(io->wire_out_cap));

  // If the output buffer is currently empty, allow ServerSelectCertCallback to
  // copy raw ClientHello bytes directly into wire_out without allocating
  // client_hello_raw or needing a second FFI call.
  if (conn->is_server && conn->cert_state == VerifyState::kPending &&
      conn->write_bio.out_len == 0 && io->wire_out && io->wire_out_cap > 0) {
    conn->ch_direct_out = io->wire_out;
    conn->ch_direct_cap = static_cast<size_t>(io->wire_out_cap);
    conn->ch_direct_len = 0;
  } else {
    conn->ch_direct_out = nullptr;
    conn->ch_direct_cap = 0;
    conn->ch_direct_len = 0;
  }

  SSL* ssl = conn->ssl.get();
  ERR_clear_error();
  int ret = SSL_do_handshake(ssl);

  size_t ch_direct_len = conn->ch_direct_len;
  conn->ch_direct_out = nullptr;
  conn->ch_direct_cap = 0;
  conn->ch_direct_len = 0;

  io->wire_in_consumed = static_cast<int32_t>(EndDirectInput(conn));
  io->wire_out_len = static_cast<int32_t>(EndDirectOutput(conn));
  io->out_pending =
      (conn->write_bio.pending_off < conn->write_bio.pending.size()) ? 1 : 0;

  if (ret == 1) {
    SSL_set_renegotiate_mode(ssl, ssl_renegotiate_never);
    if (conn->is_server) {
      std::vector<uint8_t>().swap(conn->client_hello_raw);
      std::vector<uint8_t>().swap(conn->server_alpn_wire);
    }

    io->version = static_cast<uint16_t>(SSL_version(ssl));
    const SSL_CIPHER* cipher = SSL_get_current_cipher(ssl);
    io->cipher_id =
        cipher ? static_cast<uint16_t>(SSL_CIPHER_get_protocol_id(cipher)) : 0;
    io->group_id = SSL_get_group_id(ssl);
    io->did_resume = SSL_session_reused(ssl) ? 1 : 0;
    io->used_hrr = SSL_used_hello_retry_request(ssl) ? 1 : 0;
    io->has_sessions = conn->pending_sessions.empty() ? 0 : 1;
    auto* impl = static_cast<bssl::SSLImpl*>(ssl);
    bool pending_read =
        SSL_pending(ssl) > 0 ||
        (impl->s3 && (!impl->s3->read_buffer.empty() ||
                      !impl->s3->pending_app_data.empty() ||
                      bssl::tls_has_unprocessed_handshake_data(impl))) ||
        conn->read_bio.pending_off < conn->read_bio.pending.size();
    io->has_pending_read = pending_read ? 1 : 0;

    const uint8_t* alpn_data = nullptr;
    unsigned alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn_data, &alpn_len);
    if (alpn_data && alpn_len > 0) {
      if (alpn_len <= sizeof(io->alpn)) {
        std::memcpy(io->alpn, alpn_data, alpn_len);
        io->alpn_len = static_cast<uint16_t>(alpn_len);
      } else {
        io->alpn_len = 0xffffu;
      }
    } else {
      io->alpn_len = 0;
    }

    if (conn->is_server) {
      const char* sni = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
      if (sni && sni[0] != '\0') {
        size_t sni_len = std::strlen(sni);
        if (sni_len <= sizeof(io->server_name)) {
          std::memcpy(io->server_name, sni, sni_len);
          io->server_name_len = static_cast<uint16_t>(sni_len);
        } else {
          io->server_name_len = 0xffffu;
        }
      } else {
        io->server_name_len = 0;
      }
    } else {
      io->server_name_len = 0;
    }
    return 1;
  }

  int32_t status = MapSSLError(conn, ret);
  if (status == CHROME_TLS_WANT_CERT && ch_direct_len > 0 &&
      io->wire_out_len == 0) {
    io->client_hello_len = static_cast<int32_t>(ch_direct_len);
  }
  return status;
}

int32_t chrome_tls_conn_get_client_hello(uintptr_t conn_handle,
                                         uint8_t* out_buf,
                                         int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || conn->client_hello_raw.empty()) {
    return 0;
  }
  if (conn->client_hello_raw.size() > static_cast<size_t>(INT32_MAX)) {
    return CHROME_TLS_ERR;
  }
  int32_t needed = static_cast<int32_t>(conn->client_hello_raw.size());
  if (!out_buf || cap < needed) {
    return needed;
  }
  std::memcpy(out_buf, conn->client_hello_raw.data(),
              conn->client_hello_raw.size());
  return needed;
}

int32_t chrome_tls_conn_set_server_params(uintptr_t conn_handle,
                                          const uint8_t* alpn_wire,
                                          int32_t alpn_len,
                                          const uint64_t* params,
                                          int32_t params_count) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  return ApplyServerParams(conn, alpn_wire, alpn_len, params, params_count);
}

int32_t chrome_tls_conn_get_servername(uintptr_t conn_handle,
                                       char* out_buf,
                                       int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  const char* name = SSL_get_servername(conn->ssl.get(), TLSEXT_NAMETYPE_host_name);
  if (!name || name[0] == '\0') {
    return 0;
  }
  size_t len = std::strlen(name);
  if (len > static_cast<size_t>(INT32_MAX)) {
    return CHROME_TLS_ERR;
  }
  int32_t needed = static_cast<int32_t>(len);
  if (!out_buf || cap < needed) {
    return needed;
  }
  std::memcpy(out_buf, name, len);
  return needed;
}

void chrome_tls_conn_set_verify_result(uintptr_t conn_handle,
                                       int32_t ok,
                                       uint32_t alert_code) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn) {
    return;
  }
  if (ok != 0) {
    conn->verify_state = VerifyState::kOk;
  } else {
    conn->verify_state = VerifyState::kFailed;
    conn->verify_alert = static_cast<uint8_t>(alert_code & 0xffu);
  }
}

int32_t chrome_tls_conn_get_peer_certs(uintptr_t conn_handle,
                                       uint8_t* out_buf,
                                       int32_t out_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return CHROME_TLS_ERR;
  }
  const STACK_OF(CRYPTO_BUFFER)* chain =
      SSL_get0_peer_certificates(conn->ssl.get());
  if (!chain) {
    return 0;
  }

  size_t count = sk_CRYPTO_BUFFER_num(chain);
  size_t total = 0;
  for (size_t i = 0; i < count; ++i) {
    const CRYPTO_BUFFER* cert = sk_CRYPTO_BUFFER_value(chain, i);
    total += 4 + CRYPTO_BUFFER_len(cert);
  }
  if (total > static_cast<size_t>(INT32_MAX)) {
    return CHROME_TLS_ERR;
  }
  if (!out_buf || out_cap < static_cast<int32_t>(total)) {
    return static_cast<int32_t>(total);
  }

  size_t offset = 0;
  for (size_t i = 0; i < count; ++i) {
    const CRYPTO_BUFFER* cert = sk_CRYPTO_BUFFER_value(chain, i);
    uint32_t len = static_cast<uint32_t>(CRYPTO_BUFFER_len(cert));
    out_buf[offset + 0] = static_cast<uint8_t>(len & 0xffu);
    out_buf[offset + 1] = static_cast<uint8_t>((len >> 8) & 0xffu);
    out_buf[offset + 2] = static_cast<uint8_t>((len >> 16) & 0xffu);
    out_buf[offset + 3] = static_cast<uint8_t>((len >> 24) & 0xffu);
    offset += 4;
    if (len > 0) {
      std::memcpy(out_buf + offset, CRYPTO_BUFFER_data(cert), len);
      offset += len;
    }
  }
  return static_cast<int32_t>(total);
}

int32_t chrome_tls_conn_bio_write(uintptr_t conn_handle,
                                  const uint8_t* wire_in,
                                  int32_t len) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || (!wire_in && len > 0) || len < 0) {
    return CHROME_TLS_ERR;
  }
  if (len == 0) {
    return 0;
  }
  DirectReadBioState& state = conn->read_bio;
  if (state.pending_off == state.pending.size()) {
    state.pending.clear();
    state.pending_off = 0;
  }
  state.pending.insert(state.pending.end(), wire_in, wire_in + len);
  return len;
}

int32_t chrome_tls_conn_bio_read(uintptr_t conn_handle,
                                 uint8_t* wire_out,
                                 int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !wire_out || cap <= 0) {
    return CHROME_TLS_ERR;
  }
  DirectWriteBioState& direct = conn->write_bio;
  if (direct.pending_off < direct.pending.size()) {
    size_t copied = std::min(direct.pending.size() - direct.pending_off,
                             static_cast<size_t>(cap));
    std::memcpy(wire_out, direct.pending.data() + direct.pending_off, copied);
    direct.pending_off += copied;
    if (direct.pending_off == direct.pending.size()) {
      direct.pending.clear();
      direct.pending_off = 0;
    }
    return static_cast<int32_t>(copied);
  }
  return 0;
}

int32_t chrome_tls_conn_bio_pending(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  size_t pending = conn->write_bio.pending.size() - conn->write_bio.pending_off;
  if (pending > static_cast<size_t>(INT32_MAX)) {
    return INT32_MAX;
  }
  return static_cast<int32_t>(pending);
}

static inline uint64_t PackReadIOResult(ChromeTLSConn* conn,
                                        int32_t result,
                                        uint32_t consumed) {
  uint64_t packed = static_cast<uint32_t>(result);
  packed |= static_cast<uint64_t>(consumed) << 32;
  packed |= static_cast<uint64_t>(
                conn->write_bio.pending_off < conn->write_bio.pending.size())
            << 52;
  packed |= static_cast<uint64_t>(!conn->pending_sessions.empty()) << 53;
  bool more_read_ready =
      SSL_pending(conn->ssl.get()) > 0 ||
      conn->deferred_read_status != DeferredReadStatus::kNone ||
      conn->read_bio.pending_off < conn->read_bio.pending.size();
  packed |= static_cast<uint64_t>(more_read_ready) << 54;
  return packed;
}

static uint64_t ReadIOSlowPath(ChromeTLSConn* conn,
                               const uint8_t* wire_in,
                               size_t wire_len,
                               uint8_t* plain_out,
                               int32_t plain_cap,
                               int32_t plain_total,
                               size_t base_consumed) {
  BeginDirectInput(conn, wire_in, wire_len);
  ERR_clear_error();
  int32_t result = CHROME_TLS_WANT_READ;
  while (plain_total < plain_cap) {
    int n = SSL_read(conn->ssl.get(), plain_out + plain_total,
                     plain_cap - plain_total);
    if (n > 0) {
      plain_total += n;
      if (plain_total < plain_cap &&
          (SSL_pending(conn->ssl.get()) > 0 ||
           conn->read_bio.in_off < conn->read_bio.in_len ||
           conn->read_bio.pending_off < conn->read_bio.pending.size())) {
        continue;
      }
      break;
    }
    int32_t status = MapSSLError(conn, n);
    if (status == CHROME_TLS_OK) {
      conn->deferred_read_status = DeferredReadStatus::kEOF;
    } else if (status == CHROME_TLS_ERR) {
      conn->deferred_read_status = DeferredReadStatus::kError;
    }
    if (plain_total == 0) {
      result = status;
    }
    break;
  }
  if (plain_total > 0) {
    result = plain_total;
  }
  size_t total_consumed = base_consumed + EndDirectInput(conn);
  return PackReadIOResult(conn, result, static_cast<uint32_t>(total_consumed));
}

int32_t chrome_tls_conn_read(uintptr_t conn_handle,
                             uint8_t* plain_out,
                             int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !plain_out || cap <= 0) {
    return CHROME_TLS_ERR;
  }
  if (conn->deferred_read_status == DeferredReadStatus::kEOF) {
    return CHROME_TLS_OK;
  }
  if (conn->deferred_read_status == DeferredReadStatus::kError) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  int n = SSL_read(conn->ssl.get(), plain_out, cap);
  if (n > 0) {
    return n;
  }
  int32_t status = MapSSLError(conn, n);
  if (status == CHROME_TLS_OK) {
    conn->deferred_read_status = DeferredReadStatus::kEOF;
  } else if (status == CHROME_TLS_ERR) {
    conn->deferred_read_status = DeferredReadStatus::kError;
  }
  return status;
}

uint64_t chrome_tls_conn_read_io(uintptr_t conn_handle,
                                 const uint8_t* wire_in,
                                 int32_t wire_len,
                                 uint8_t* plain_out,
                                 int32_t plain_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl ||
      (!wire_in && wire_len > 0) || wire_len < 0 || wire_len > 0xfffff ||
      !plain_out || plain_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_ERR);
  }
  if (conn->deferred_read_status == DeferredReadStatus::kEOF) {
    return PackReadIOResult(conn, CHROME_TLS_OK, 0);
  }
  if (conn->deferred_read_status == DeferredReadStatus::kError) {
    return PackReadIOResult(conn, CHROME_TLS_ERR, 0);
  }
  return ReadIOSlowPath(conn, wire_in, static_cast<size_t>(wire_len), plain_out,
                        plain_cap, 0, 0);
}

uint64_t chrome_tls_conn_open_app_data(uintptr_t conn_handle,
                                       uint8_t* wire_in,
                                       int32_t wire_len,
                                       uint8_t* plain_out,
                                       int32_t plain_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl ||
      (!wire_in && wire_len > 0) || wire_len < 0 || wire_len > 0xfffff ||
      !plain_out || plain_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_ERR);
  }
  if (conn->deferred_read_status == DeferredReadStatus::kEOF) {
    return PackReadIOResult(conn, CHROME_TLS_OK, 0);
  }
  if (conn->deferred_read_status == DeferredReadStatus::kError) {
    return PackReadIOResult(conn, CHROME_TLS_ERR, 0);
  }

  auto* impl = static_cast<bssl::SSLImpl*>(conn->ssl.get());
  if (conn->fast_open_alert != 0) {
    uint8_t alert = conn->fast_open_alert;
    conn->fast_open_alert = 0;
    bssl::ssl_send_alert(impl, SSL3_AL_FATAL, alert);
    CaptureLastError(conn, "tls open app data failed");
    conn->deferred_read_status = DeferredReadStatus::kError;
    return PackReadIOResult(conn, CHROME_TLS_ERR, 0);
  }
  if (conn->has_fast_open_peer_alert) {
    conn->has_fast_open_peer_alert = false;
    uint8_t alert = SSL_AD_DECODE_ERROR;
    auto alert_ret = bssl::ssl_process_alert(
        impl, &alert,
        bssl::Span<const uint8_t>(conn->fast_open_peer_alert,
                                  sizeof(conn->fast_open_peer_alert)));
    switch (alert_ret) {
      case bssl::ssl_open_record_close_notify:
        impl->s3->read_shutdown = bssl::ssl_shutdown_close_notify;
        impl->s3->rwstate = SSL_ERROR_ZERO_RETURN;
        conn->deferred_read_status = DeferredReadStatus::kEOF;
        return PackReadIOResult(conn, CHROME_TLS_OK, 0);
      case bssl::ssl_open_record_error:
        if (alert != 0) {
          bssl::ssl_send_alert(impl, SSL3_AL_FATAL, alert);
        }
        CaptureLastError(conn, "tls alert received");
        conn->deferred_read_status = DeferredReadStatus::kError;
        return PackReadIOResult(conn, CHROME_TLS_ERR, 0);
      default:
        break;
    }
  }
  const bool can_fast_open =
      conn->direct_read && wire_len > 0 &&
      impl->s3 && bssl::ssl_can_read(impl) && !SSL_in_init(conn->ssl.get()) &&
      impl->s3->aead_read_ctx && !impl->s3->aead_read_ctx->is_null_cipher() &&
      !impl->s3->read_error &&
      impl->s3->pending_app_data.empty() &&
      impl->s3->read_buffer.empty() &&
      !impl->s3->renegotiate_pending &&
      !bssl::tls_has_unprocessed_handshake_data(impl) &&
      impl->s3->read_shutdown == bssl::ssl_shutdown_none &&
      !impl->s3->skip_early_data &&
      conn->read_bio.pending_off == conn->read_bio.pending.size();
  if (!can_fast_open) {
    return ReadIOSlowPath(conn, wire_in, static_cast<size_t>(wire_len),
                          plain_out, plain_cap, 0, 0);
  }

  const bssl::SSLAEADContext* aead = impl->s3->aead_read_ctx.get();
  const bool is_block = SSL_CIPHER_is_block_cipher(aead->cipher());
  const bool is_tls13 = bssl::ssl_protocol_version(impl) >= TLS1_3_VERSION;
  const size_t min_overhead =
      is_block ? 0 : (aead->MaxOverhead() + (is_tls13 ? 1 : 0));

  size_t off = 0;
  const size_t total_in = static_cast<size_t>(wire_len);
  int32_t plain_total = 0;
  int32_t result = CHROME_TLS_WANT_READ;
  bool need_fallback = false;
  ERR_clear_error();

  while (plain_total < plain_cap && total_in - off >= SSL3_RT_HEADER_LENGTH) {
    const uint16_t rec_len =
        (static_cast<uint16_t>(wire_in[off + 3]) << 8) | wire_in[off + 4];
    if (rec_len > SSL3_RT_MAX_ENCRYPTED_LENGTH) {
      need_fallback = true;
      break;
    }
    const size_t total_rec =
        SSL3_RT_HEADER_LENGTH + static_cast<size_t>(rec_len);
    if (total_rec > total_in - off) {
      break;  // Incomplete record; leave untouched for next network read.
    }
    const size_t max_plain =
        rec_len > min_overhead
            ? std::min<size_t>(rec_len - min_overhead, SSL3_RT_MAX_PLAIN_LENGTH)
            : 0;
    const size_t rem_cap = static_cast<size_t>(plain_cap - plain_total);
    if (max_plain > rem_cap) {
      if (plain_total == 0) {
        need_fallback = true;
      }
      break;
    }

    bssl::Span<uint8_t> body;
    size_t rec_consumed = 0;
    uint8_t alert = SSL_AD_DECODE_ERROR;
    auto open_ret = bssl::tls_open_app_data(
        impl, &body, &rec_consumed, &alert,
        bssl::Span<uint8_t>(wire_in + off, total_rec));
    switch (open_ret) {
      case bssl::ssl_open_record_success:
        off += rec_consumed;
        impl->s3->key_update_count = 0;
        std::memcpy(plain_out + plain_total, body.data(), body.size());
        plain_total += static_cast<int32_t>(body.size());
        break;
      case bssl::ssl_open_record_discard:
        off += rec_consumed;
        if (bssl::tls_has_unprocessed_handshake_data(impl)) {
          need_fallback = true;
        }
        break;
      case bssl::ssl_open_record_close_notify:
        off += rec_consumed;
        impl->s3->read_shutdown = bssl::ssl_shutdown_close_notify;
        impl->s3->rwstate = SSL_ERROR_ZERO_RETURN;
        conn->deferred_read_status = DeferredReadStatus::kEOF;
        if (plain_total == 0) {
          result = CHROME_TLS_OK;
        }
        goto fast_done;
      case bssl::ssl_open_record_error:
        off += rec_consumed;
        if (alert != 0) {
          bssl::ssl_send_alert(impl, SSL3_AL_FATAL, alert);
        }
        CaptureLastError(conn, "tls open app data failed");
        conn->deferred_read_status = DeferredReadStatus::kError;
        if (plain_total == 0) {
          result = CHROME_TLS_ERR;
        }
        goto fast_done;
      case bssl::ssl_open_record_partial:
        goto fast_done;
    }
    if (need_fallback) {
      break;
    }
  }

  if (need_fallback) {
    return ReadIOSlowPath(conn, wire_in + off, total_in - off, plain_out,
                          plain_cap, plain_total, off);
  }

fast_done:
  if (plain_total > 0) {
    result = plain_total;
  }
  return PackReadIOResult(conn, result, static_cast<uint32_t>(off));
}

uint64_t chrome_tls_conn_open_app_data_fast(uintptr_t conn_handle,
                                            uint8_t* wire_in,
                                            int32_t wire_len,
                                            uint8_t* plain_out,
                                            int32_t plain_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || !wire_in || wire_len <= 0 || wire_len > 0xfffff ||
      !plain_out || plain_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }
  if (conn->deferred_read_status != DeferredReadStatus::kNone ||
      conn->fast_open_alert != 0 || conn->has_fast_open_peer_alert) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  auto* impl = static_cast<bssl::SSLImpl*>(conn->ssl.get());
  const bool can_fast_open =
      conn->direct_read && impl->s3 && bssl::ssl_can_read(impl) &&
      !SSL_in_init(conn->ssl.get()) && impl->s3->aead_read_ctx &&
      !impl->s3->aead_read_ctx->is_null_cipher() && !impl->s3->read_error &&
      impl->s3->pending_app_data.empty() && impl->s3->read_buffer.empty() &&
      !impl->s3->renegotiate_pending &&
      !bssl::tls_has_unprocessed_handshake_data(impl) &&
      impl->s3->read_shutdown == bssl::ssl_shutdown_none &&
      !impl->s3->skip_early_data &&
      !(impl->server && SSL_in_early_data(conn->ssl.get())) &&
      conn->read_bio.pending_off == conn->read_bio.pending.size() &&
      conn->write_bio.pending_off == conn->write_bio.pending.size() &&
      conn->pending_sessions.empty();
  if (!can_fast_open) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  bssl::SSLAEADContext* aead = impl->s3->aead_read_ctx.get();
  const uint64_t read_secret_tag = LoadSecretTag(impl->s3->read_traffic_secret);
  if (conn->cached_read_aead != aead ||
      (conn->cached_read_direct_aead &&
       conn->cached_read_secret_tag != read_secret_tag)) {
    const bool is_block = SSL_CIPHER_is_block_cipher(aead->cipher());
    const bool is_tls13 = bssl::ssl_protocol_version(impl) >= TLS1_3_VERSION;
    conn->cached_read_is_tls13 = is_tls13;
    conn->cached_read_expected_ver =
        is_tls13 ? TLS1_2_VERSION : impl->s3->version;
    conn->cached_read_min_overhead =
        is_block ? 0 : (aead->MaxOverhead() + (is_tls13 ? 1 : 0));
    if (is_tls13) {
      conn->cached_read_direct_aead = DeriveTLS13DirectAEAD(
          impl, aead, evp_aead_open, impl->s3->read_traffic_secret,
          &conn->direct_read_aead_ctx, conn->cached_read_iv,
          &conn->cached_read_tag_len);
      conn->cached_read_secret_tag = read_secret_tag;
    } else {
      conn->direct_read_aead_ctx.Reset();
      conn->cached_read_direct_aead = false;
      conn->cached_read_tag_len = 0;
      conn->cached_read_secret_tag = 0;
    }
    conn->cached_read_aead = aead;
  }

  const bool is_tls13 = conn->cached_read_is_tls13;
  const uint16_t expected_ver = conn->cached_read_expected_ver;
  const size_t min_overhead = conn->cached_read_min_overhead;
  const size_t plaintext_limit =
      is_tls13 ? (SSL3_RT_MAX_PLAIN_LENGTH + 1) : SSL3_RT_MAX_PLAIN_LENGTH;
  const bool buffers_disjoint =
      (plain_out + static_cast<size_t>(plain_cap) <= wire_in) ||
      (wire_in + static_cast<size_t>(wire_len) <= plain_out);
  const bool use_direct_open =
      conn->cached_read_direct_aead && !impl->msg_callback && buffers_disjoint;
  const size_t direct_tag_len = conn->cached_read_tag_len;

  size_t off = 0;
  const size_t total_in = static_cast<size_t>(wire_len);
  int32_t plain_total = 0;
  bool need_slow = false;
  uint64_t read_seq = impl->s3->read_sequence;

  while (plain_total < plain_cap && total_in - off >= SSL3_RT_HEADER_LENGTH) {
    const uint8_t rec_type = wire_in[off];
    const uint16_t rec_ver =
        (static_cast<uint16_t>(wire_in[off + 1]) << 8) | wire_in[off + 2];
    const uint16_t rec_len =
        (static_cast<uint16_t>(wire_in[off + 3]) << 8) | wire_in[off + 4];
    if (rec_type != SSL3_RT_APPLICATION_DATA || rec_ver != expected_ver ||
        rec_len > SSL3_RT_MAX_ENCRYPTED_LENGTH) {
      need_slow = true;
      break;
    }
    const size_t total_rec =
        SSL3_RT_HEADER_LENGTH + static_cast<size_t>(rec_len);
    if (total_rec > total_in - off) {
      break;  // Incomplete record; leave untouched for next network read.
    }
    const size_t rem_cap = static_cast<size_t>(plain_cap - plain_total);
    if (read_seq + 1 == 0) {
      need_slow = true;
      break;
    }

    // Zero-copy TLS 1.3 AEAD decrypt directly from wire_in into plain_out.
    if (use_direct_open && rec_len >= direct_tag_len + 1) {
      const size_t raw_plain_len =
          static_cast<size_t>(rec_len) - direct_tag_len;
      const size_t body_cap = raw_plain_len - 1;
      if (raw_plain_len <= plaintext_limit && body_cap <= rem_cap) {
        uint8_t nonce[12];
        MakeTLS13Nonce(nonce, conn->cached_read_iv, read_seq);
        uint8_t inner_type = 0;
        uint8_t* dst = plain_out + plain_total;
        const uint8_t* ct = wire_in + off + SSL3_RT_HEADER_LENGTH;
        const CRYPTO_IVEC aad = {wire_in + off, SSL3_RT_HEADER_LENGTH};
        CRYPTO_IOVEC iov[2];
        size_t num_iov = 0;
        if (body_cap > 0) {
          iov[num_iov++] = {dst, ct, body_cap};
        }
        iov[num_iov++] = {&inner_type, ct + body_cap, 1};
        if (!EVP_AEAD_CTX_openv_detached(
                conn->direct_read_aead_ctx.get(), iov, num_iov, nonce,
                sizeof(nonce), ct + raw_plain_len, direct_tag_len, &aad, 1)) {
          ERR_clear_error();
          off += total_rec;
          conn->fast_open_alert = SSL_AD_BAD_RECORD_MAC;
          need_slow = true;
          break;
        }
        read_seq++;
        off += total_rec;

        size_t body_len = body_cap;
        while (inner_type == 0) {
          if (body_len == 0) {
            conn->fast_open_alert = SSL_AD_DECRYPT_ERROR;
            need_slow = true;
            break;
          }
          body_len--;
          inner_type = dst[body_len];
        }
        if (need_slow) {
          if (body_cap > 0) {
            OPENSSL_cleanse(dst, body_cap);
          }
          break;
        }

        if (inner_type == SSL3_RT_APPLICATION_DATA) {
          if (body_len < body_cap) {
            dst[body_len] = 0;
          }
          if (body_len == 0) {
            impl->s3->empty_record_count++;
            if (impl->s3->empty_record_count > 32) {
              conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
              need_slow = true;
              break;
            }
            continue;
          }
          if (impl->s3->empty_record_count != 0) {
            impl->s3->empty_record_count = 0;
          }
          if (impl->s3->warning_alert_count != 0) {
            impl->s3->warning_alert_count = 0;
          }
          if (impl->s3->key_update_count != 0) {
            impl->s3->key_update_count = 0;
          }
          plain_total += static_cast<int32_t>(body_len);
          continue;
        }

        if (inner_type == SSL3_RT_HANDSHAKE) {
          if (body_len == 0) {
            if (body_cap > 0) {
              OPENSSL_cleanse(dst, body_cap);
            }
            impl->s3->empty_record_count++;
            if (impl->s3->empty_record_count > 32) {
              conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
              need_slow = true;
              break;
            }
            continue;
          }
          if (impl->s3->empty_record_count != 0) {
            impl->s3->empty_record_count = 0;
          }
          if (impl->s3->warning_alert_count != 0) {
            impl->s3->warning_alert_count = 0;
          }
          if (!bssl::tls_append_handshake_data(
                  impl, bssl::Span<const uint8_t>(dst, body_len))) {
            conn->fast_open_alert = SSL_AD_INTERNAL_ERROR;
          }
          if (body_cap > 0) {
            OPENSSL_cleanse(dst, body_cap);
          }
          need_slow = true;
          break;
        }

        if (inner_type == SSL3_RT_ALERT) {
          if (body_len == 2) {
            conn->fast_open_peer_alert[0] = dst[0];
            conn->fast_open_peer_alert[1] = dst[1];
            conn->has_fast_open_peer_alert = true;
          } else {
            conn->fast_open_alert = SSL_AD_DECODE_ERROR;
          }
          if (body_cap > 0) {
            OPENSSL_cleanse(dst, body_cap);
          }
          need_slow = true;
          break;
        }

        if (body_cap > 0) {
          OPENSSL_cleanse(dst, body_cap);
        }
        conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
        need_slow = true;
        break;
      }
    }

    const size_t max_plain =
        rec_len > min_overhead
            ? std::min<size_t>(rec_len - min_overhead, SSL3_RT_MAX_PLAIN_LENGTH)
            : 0;
    if (max_plain > rem_cap) {
      if (plain_total == 0) {
        need_slow = true;
      }
      break;
    }

    bssl::Span<uint8_t> body;
    if (!aead->Open(
            &body, rec_type, rec_ver, read_seq,
            bssl::Span<const uint8_t>(wire_in + off, SSL3_RT_HEADER_LENGTH),
            bssl::Span<uint8_t>(wire_in + off + SSL3_RT_HEADER_LENGTH,
                                rec_len))) {
      ERR_clear_error();
      off += total_rec;
      conn->fast_open_alert = SSL_AD_BAD_RECORD_MAC;
      need_slow = true;
      break;
    }
    read_seq++;
    off += total_rec;

    if (body.size() > plaintext_limit) {
      conn->fast_open_alert = SSL_AD_RECORD_OVERFLOW;
      need_slow = true;
      break;
    }

    uint8_t inner_type = rec_type;
    if (is_tls13) {
      do {
        if (body.empty()) {
          conn->fast_open_alert = SSL_AD_DECRYPT_ERROR;
          need_slow = true;
          break;
        }
        inner_type = body.back();
        body = body.subspan(0, body.size() - 1);
      } while (inner_type == 0);
      if (need_slow) {
        break;
      }
    }

    if (inner_type == SSL3_RT_APPLICATION_DATA) {
      if (body.empty()) {
        impl->s3->empty_record_count++;
        if (impl->s3->empty_record_count > 32) {
          conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
          need_slow = true;
          break;
        }
        continue;
      }
      if (impl->s3->empty_record_count != 0) {
        impl->s3->empty_record_count = 0;
      }
      if (impl->s3->warning_alert_count != 0) {
        impl->s3->warning_alert_count = 0;
      }
      if (impl->s3->key_update_count != 0) {
        impl->s3->key_update_count = 0;
      }
      std::memcpy(plain_out + plain_total, body.data(), body.size());
      plain_total += static_cast<int32_t>(body.size());
      continue;
    }

    if (inner_type == SSL3_RT_HANDSHAKE) {
      if (body.empty()) {
        impl->s3->empty_record_count++;
        if (impl->s3->empty_record_count > 32) {
          conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
          need_slow = true;
          break;
        }
        continue;
      }
      if (impl->s3->empty_record_count != 0) {
        impl->s3->empty_record_count = 0;
      }
      if (impl->s3->warning_alert_count != 0) {
        impl->s3->warning_alert_count = 0;
      }
      if (impl->server && !is_tls13) {
        conn->fast_open_alert = SSL_AD_NO_RENEGOTIATION;
        need_slow = true;
        break;
      }
      if (!bssl::tls_append_handshake_data(impl, body)) {
        conn->fast_open_alert = SSL_AD_INTERNAL_ERROR;
        need_slow = true;
        break;
      }
      need_slow = true;
      break;
    }

    if (inner_type == SSL3_RT_ALERT) {
      if (body.size() == 2) {
        conn->fast_open_peer_alert[0] = body[0];
        conn->fast_open_peer_alert[1] = body[1];
        conn->has_fast_open_peer_alert = true;
      } else {
        conn->fast_open_alert = SSL_AD_DECODE_ERROR;
      }
      need_slow = true;
      break;
    }

    conn->fast_open_alert = SSL_AD_UNEXPECTED_MESSAGE;
    need_slow = true;
    break;
  }

  impl->s3->read_sequence = read_seq;

  if (plain_total > 0) {
    uint64_t packed = static_cast<uint32_t>(plain_total) |
                      (static_cast<uint64_t>(off) << 32);
    if (need_slow) {
      packed |= uint64_t{1} << 54;
    }
    return packed;
  }
  if (need_slow) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE) |
           (static_cast<uint64_t>(off) << 32);
  }
  return static_cast<uint32_t>(CHROME_TLS_WANT_READ) |
         (static_cast<uint64_t>(off) << 32);
}

int32_t chrome_tls_conn_write(uintptr_t conn_handle,
                              const uint8_t* plain_in,
                              int32_t len) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl || (!plain_in && len > 0) || len < 0) {
    return CHROME_TLS_ERR;
  }
  if (len == 0) {
    return 0;
  }
  ERR_clear_error();
  int n = SSL_write(conn->ssl.get(), plain_in, len);
  if (n > 0) {
    return n;
  }
  return MapSSLError(conn, n);
}

uint64_t chrome_tls_conn_write_bio(uintptr_t conn_handle,
                                   const uint8_t* plain_in,
                                   int32_t len,
                                   uint8_t* wire_out,
                                   int32_t wire_cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl ||
      (!plain_in && len > 0) || len < 0 || !wire_out || wire_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_ERR);
  }
  if (len == 0) {
    return 0;
  }

  ERR_clear_error();
  BeginDirectOutput(conn, wire_out, static_cast<size_t>(wire_cap));
  int n = SSL_write(conn->ssl.get(), plain_in, len);
  int32_t result = n > 0 ? n : MapSSLError(conn, n);
  size_t direct_written = EndDirectOutput(conn);
  return static_cast<uint32_t>(result) |
         (static_cast<uint64_t>(direct_written) << 32);
}

int32_t chrome_tls_conn_shutdown(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return CHROME_TLS_ERR;
  }
  ERR_clear_error();
  int ret = SSL_shutdown(conn->ssl.get());
  if (ret >= 0) {
    return ret;
  }
  return MapSSLError(conn, ret);
}

uint32_t chrome_tls_conn_version(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  return static_cast<uint32_t>(SSL_version(conn->ssl.get()));
}

uint32_t chrome_tls_conn_cipher_id(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  const SSL_CIPHER* cipher = SSL_get_current_cipher(conn->ssl.get());
  if (!cipher) {
    return 0;
  }
  return static_cast<uint32_t>(SSL_CIPHER_get_protocol_id(cipher));
}

int32_t chrome_tls_conn_get_alpn(uintptr_t conn_handle,
                                 uint8_t* out_buf,
                                 int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  const uint8_t* data = nullptr;
  unsigned len = 0;
  SSL_get0_alpn_selected(conn->ssl.get(), &data, &len);
  if (!data || len == 0) {
    return 0;
  }
  if (!out_buf || cap < static_cast<int32_t>(len)) {
    return static_cast<int32_t>(len);
  }
  std::memcpy(out_buf, data, len);
  return static_cast<int32_t>(len);
}

int32_t chrome_tls_conn_did_resume(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return 0;
  }
  return SSL_session_reused(conn->ssl.get()) ? 1 : 0;
}

int32_t chrome_tls_conn_take_session(uintptr_t conn_handle,
                                     uint8_t* out_buf,
                                     int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || conn->pending_sessions.empty()) {
    return 0;
  }
  const auto& front = conn->pending_sessions.front();
  int32_t len = static_cast<int32_t>(front.size());
  if (!out_buf || cap < len) {
    return len;
  }
  std::memcpy(out_buf, front.data(), front.size());
  conn->pending_sessions.pop_front();
  return len;
}

int32_t chrome_tls_conn_last_error(uintptr_t conn_handle,
                                   char* out_buf,
                                   int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || conn->last_error.empty()) {
    return 0;
  }
  int32_t len = static_cast<int32_t>(conn->last_error.size());
  if (!out_buf || cap <= 0) {
    return len;
  }
  int32_t copy_len = len < (cap - 1) ? len : (cap - 1);
  std::memcpy(out_buf, conn->last_error.data(), static_cast<size_t>(copy_len));
  out_buf[copy_len] = '\0';
  return copy_len;
}

}  // extern "C"
