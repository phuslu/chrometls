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
#include <openssl/bio.h>
#include <openssl/err.h>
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
//   8. Revalidate the internal SSLImpl record-state fields and
//      bssl::tls_seal_record() used by chrome_tls_conn_seal_app_data(), including
//      TLS 1.2/1.3 round trips and fallback after post-handshake state changes.
//
// Treat changes to groups, cipher exclusions, signature preferences, ALPS,
// extension permutation, or feature defaults as deliberate fingerprint changes,
// not as routine build maintenance.

namespace {

constexpr size_t kBioPairSize = 64 * 1024;
constexpr size_t kReadBatchThreshold = 16 * 1024;
constexpr size_t kMaxPendingSessions = 4;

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

struct ChromeTLSConn {
  bssl::UniquePtr<SSL> ssl;
  bssl::UniquePtr<BIO> network_bio;
  VerifyState verify_state = VerifyState::kPending;
  uint8_t verify_alert = SSL_AD_BAD_CERTIFICATE;
  bool skip_verify = false;
  std::deque<std::vector<uint8_t>> pending_sessions;
  std::string last_error;
  bool direct_read = false;
  bool direct_write = false;
  DeferredReadStatus deferred_read_status = DeferredReadStatus::kNone;
};

struct DirectReadBioState {
  const uint8_t *in = nullptr;
  size_t in_len = 0;
  size_t in_off = 0;
  std::vector<uint8_t> pending;
  size_t pending_off = 0;
};

int DirectReadBioCreate(BIO *bio) {
  auto state = std::make_unique<DirectReadBioState>();
  BIO_set_data(bio, state.release());
  BIO_set_init(bio, 1);
  return 1;
}

int DirectReadBioDestroy(BIO *bio) {
  delete static_cast<DirectReadBioState *>(BIO_get_data(bio));
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 0);
  return 1;
}

int DirectReadBioRead(BIO *bio, char *out, int out_len) {
  auto *state = static_cast<DirectReadBioState *>(BIO_get_data(bio));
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

long DirectReadBioCtrl(BIO * /*bio*/,
                       int cmd,
                       long /*num*/,
                       void * /*ptr*/) {
  switch (cmd) {
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_PENDING:
    case BIO_CTRL_WPENDING:
      return 0;
    case BIO_CTRL_EOF:
      return 0;
    default:
      return 0;
  }
}

const BIO_METHOD *DirectReadBioMethod() {
  static const BIO_METHOD *method = [] {
    BIO_METHOD *created =
        BIO_meth_new(BIO_TYPE_SOURCE_SINK, "chrometls direct read");
    if (!created ||
        !BIO_meth_set_create(created, DirectReadBioCreate) ||
        !BIO_meth_set_destroy(created, DirectReadBioDestroy) ||
        !BIO_meth_set_read(created, DirectReadBioRead) ||
        !BIO_meth_set_ctrl(created, DirectReadBioCtrl)) {
      BIO_meth_free(created);
      return static_cast<const BIO_METHOD *>(nullptr);
    }
    return static_cast<const BIO_METHOD *>(created);
  }();
  return method;
}

struct DirectWriteBioState {
  uint8_t *out = nullptr;
  size_t out_cap = 0;
  size_t out_len = 0;
  std::vector<uint8_t> pending;
  size_t pending_off = 0;
};

int DirectWriteBioCreate(BIO *bio) {
  auto state = std::make_unique<DirectWriteBioState>();
  BIO_set_data(bio, state.release());
  BIO_set_init(bio, 1);
  return 1;
}

int DirectWriteBioDestroy(BIO *bio) {
  delete static_cast<DirectWriteBioState *>(BIO_get_data(bio));
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 0);
  return 1;
}

int DirectWriteBioWrite(BIO *bio,
                        const char *in,
                        size_t len,
                        size_t *out_written) {
  auto *state = static_cast<DirectWriteBioState *>(BIO_get_data(bio));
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

long DirectWriteBioCtrl(BIO * /*bio*/,
                        int cmd,
                        long /*num*/,
                        void * /*ptr*/) {
  switch (cmd) {
    case BIO_CTRL_FLUSH:
      return 1;
    case BIO_CTRL_PENDING:
    case BIO_CTRL_WPENDING:
      return 0;
    case BIO_CTRL_EOF:
      return 0;
    default:
      return 0;
  }
}

const BIO_METHOD *DirectWriteBioMethod() {
  static const BIO_METHOD *method = [] {
    BIO_METHOD *created =
        BIO_meth_new(BIO_TYPE_SOURCE_SINK, "chrometls direct write");
    if (!created ||
        !BIO_meth_set_create(created, DirectWriteBioCreate) ||
        !BIO_meth_set_destroy(created, DirectWriteBioDestroy) ||
        !BIO_meth_set_write_ex(created, DirectWriteBioWrite) ||
        !BIO_meth_set_ctrl(created, DirectWriteBioCtrl)) {
      BIO_meth_free(created);
      return static_cast<const BIO_METHOD *>(nullptr);
    }
    return static_cast<const BIO_METHOD *>(created);
  }();
  return method;
}

DirectWriteBioState *GetDirectWriteState(ChromeTLSConn *conn) {
  if (!conn || !conn->direct_write || !conn->ssl) {
    return nullptr;
  }
  BIO *bio = SSL_get_wbio(conn->ssl.get());
  if (!bio) {
    return nullptr;
  }
  return static_cast<DirectWriteBioState *>(BIO_get_data(bio));
}

DirectReadBioState *GetDirectReadState(ChromeTLSConn *conn) {
  if (!conn || !conn->direct_read || !conn->ssl) {
    return nullptr;
  }
  BIO *bio = SSL_get_rbio(conn->ssl.get());
  if (!bio) {
    return nullptr;
  }
  return static_cast<DirectReadBioState *>(BIO_get_data(bio));
}

void BeginDirectInput(ChromeTLSConn *conn,
                      const uint8_t *wire_in,
                      size_t wire_len) {
  DirectReadBioState *state = GetDirectReadState(conn);
  if (!state) {
    return;
  }
  state->in = wire_in;
  state->in_len = wire_len;
  state->in_off = 0;
}

size_t EndDirectInput(ChromeTLSConn *conn) {
  DirectReadBioState *state = GetDirectReadState(conn);
  if (!state) {
    return 0;
  }
  size_t consumed = state->in_off;
  state->in = nullptr;
  state->in_len = 0;
  state->in_off = 0;
  return consumed;
}

void BeginDirectOutput(ChromeTLSConn *conn,
                       uint8_t *wire_out,
                       size_t wire_cap) {
  DirectWriteBioState *state = GetDirectWriteState(conn);
  if (!state) {
    return;
  }
  state->out = wire_out;
  state->out_cap = wire_cap;
  state->out_len = 0;

  if (state->pending_off < state->pending.size() && wire_cap > 0) {
    size_t copied = std::min(state->pending.size() - state->pending_off,
                             static_cast<size_t>(wire_cap));
    std::memcpy(wire_out, state->pending.data() + state->pending_off, copied);
    state->pending_off += copied;
    state->out_len = copied;
    if (state->pending_off == state->pending.size()) {
      state->pending.clear();
      state->pending_off = 0;
    }
  }
}

size_t EndDirectOutput(ChromeTLSConn *conn) {
  DirectWriteBioState *state = GetDirectWriteState(conn);
  if (!state) {
    return 0;
  }
  size_t written = state->out_len;
  state->out = nullptr;
  state->out_cap = 0;
  state->out_len = 0;
  return written;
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
  if (!conn || !session) {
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

int32_t MapSSLError(ChromeTLSConn* conn, int ret) {
  int ssl_err = SSL_get_error(conn->ssl.get(), ret);
  switch (ssl_err) {
    case SSL_ERROR_WANT_READ:
      return CHROME_TLS_WANT_READ;
    case SSL_ERROR_WANT_WRITE:
      return CHROME_TLS_WANT_WRITE;
    case SSL_ERROR_WANT_CERTIFICATE_VERIFY:
      return CHROME_TLS_WANT_VERIFY;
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

  return reinterpret_cast<uintptr_t>(ctx.release());
}

void chrome_tls_ctx_free(uintptr_t ctx_handle) {
  delete reinterpret_cast<ChromeTLSContext*>(ctx_handle);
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
  conn->ssl.reset(SSL_new(ctx->ssl_ctx.get()));
  if (!conn->ssl) {
    return 0;
  }

  SSL* ssl = conn->ssl.get();
  SSL_set_ex_data(ssl, GetConnExDataIndex(), conn.get());

  BIO* internal_bio = nullptr;
  BIO* network_bio = nullptr;
  if (!BIO_new_bio_pair(&internal_bio, kBioPairSize, &network_bio,
                        kBioPairSize)) {
    return 0;
  }
  SSL_set_bio(ssl, internal_bio, internal_bio);
  conn->network_bio.reset(network_bio);

  if (sni && sni[0] != '\0') {
    if (!SSL_set_tlsext_host_name(ssl, sni)) {
      return 0;
    }
  }

  // In normal mode, mirror kDefaultSSLSupportedGroups from
  // SSLContextConfig::SSLContextConfig() in
  // chromium/src/net/ssl/ssl_config_service.cc. NO_POST_QUANTUM is a
  // chrometls extension that removes X25519MLKEM768 from that list.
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
    static const uint16_t kGroupsChrome[] = {
        SSL_GROUP_X25519_MLKEM768,
        SSL_GROUP_X25519,
        SSL_GROUP_SECP256R1,
        SSL_GROUP_SECP384R1,
    };
    static const uint16_t kKeySharesChrome[] = {
        SSL_GROUP_X25519_MLKEM768,
        SSL_GROUP_X25519,
    };
    if (!SSL_set1_group_ids(ssl, kGroupsChrome, std::size(kGroupsChrome)) ||
        !SSL_set1_client_key_shares(ssl, kKeySharesChrome,
                                    std::size(kKeySharesChrome))) {
      return 0;
    }
  }

  // Mirror connection-level TLS setup from
  // chromium/src/net/socket/ssl_client_socket_impl.cc,
  // SSLClientSocketImpl::Init(). Chromium feature-gated choices affected by
  // the CHROME_TLS_FLAG_* options are documented in chrome_tls.h.
  uint16_t min_ver = (flags & CHROME_TLS_FLAG_TLS13_ONLY) ? TLS1_3_VERSION
                                                          : TLS1_2_VERSION;
  if (!SSL_set_min_proto_version(ssl, min_ver) ||
      !SSL_set_max_proto_version(ssl, TLS1_3_VERSION)) {
    return 0;
  }

  SSL_set_options(ssl, SSL_OP_LEGACY_SERVER_CONNECT);
  SSL_set_mode(ssl, SSL_MODE_CBC_RECORD_SPLITTING |
                        SSL_MODE_ENABLE_FALSE_START |
                        SSL_MODE_ENABLE_PARTIAL_WRITE |
                        SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

  // Mirror the default cipher exclusions in
  // chromium/src/net/socket/ssl_client_socket_impl.cc,
  // SSLClientSocketImpl::Init().
  if (!SSL_set_strict_cipher_list(ssl, "ALL:!aPSK:!ECDSA+SHA1:!3DES")) {
    return 0;
  }

  // Mirror kVerifyPrefs in
  // chromium/src/net/socket/ssl_client_socket_impl.cc,
  // SSLClientSocketImpl::Init().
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
  if (!SSL_set_verify_algorithm_prefs(ssl, kVerifyPrefs,
                                      std::size(kVerifyPrefs))) {
    return 0;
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

  SSL_enable_signed_cert_timestamps(ssl);
  SSL_enable_ocsp_stapling(ssl);
  SSL_set_renegotiate_mode(ssl, ssl_renegotiate_explicit);
  SSL_set_shed_handshake_config(ssl, 1);

  if ((flags & CHROME_TLS_FLAG_NO_ECH_GREASE) == 0) {
    SSL_set_enable_ech_grease(ssl, 1);
  }
  if ((flags & CHROME_TLS_FLAG_NO_PERMUTE_EXT) == 0) {
    SSL_set_permute_extensions(ssl, 1);
  }

  SSL_set_connect_state(ssl);
  return reinterpret_cast<uintptr_t>(conn.release());
}

void chrome_tls_conn_free(uintptr_t conn_handle) {
  delete reinterpret_cast<ChromeTLSConn*>(conn_handle);
}

int32_t chrome_tls_conn_enable_direct_io(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->ssl) {
    return CHROME_TLS_ERR;
  }
  if (conn->direct_read && conn->direct_write) {
    return CHROME_TLS_OK;
  }

  const BIO_METHOD* read_method = DirectReadBioMethod();
  const BIO_METHOD* write_method = DirectWriteBioMethod();
  if (!read_method || !write_method) {
    return CHROME_TLS_ERR;
  }
  BIO* direct_read_bio = BIO_new(read_method);
  BIO* direct_write_bio = BIO_new(write_method);
  if (!direct_read_bio || !direct_write_bio) {
    BIO_free(direct_read_bio);
    BIO_free(direct_write_bio);
    return CHROME_TLS_ERR;
  }

  auto* direct_read =
      static_cast<DirectReadBioState*>(BIO_get_data(direct_read_bio));
  auto* direct_write =
      static_cast<DirectWriteBioState*>(BIO_get_data(direct_write_bio));

  BIO* old_rbio = SSL_get_rbio(conn->ssl.get());
  BIO* old_wbio = SSL_get_wbio(conn->ssl.get());
  if (old_rbio) {
    size_t pending = BIO_ctrl_pending(old_rbio);
    if (pending > 0) {
      direct_read->pending.resize(pending);
      size_t off = 0;
      while (off < pending) {
        int n = BIO_read(old_rbio, direct_read->pending.data() + off,
                         static_cast<int>(pending - off));
        if (n <= 0) {
          break;
        }
        off += static_cast<size_t>(n);
      }
      direct_read->pending.resize(off);
    }
  }
  if (old_wbio == old_rbio && conn->network_bio) {
    size_t pending = BIO_ctrl_pending(conn->network_bio.get());
    if (pending > 0) {
      direct_write->pending.resize(pending);
      size_t off = 0;
      while (off < pending) {
        int n = BIO_read(conn->network_bio.get(),
                         direct_write->pending.data() + off,
                         static_cast<int>(pending - off));
        if (n <= 0) {
          break;
        }
        off += static_cast<size_t>(n);
      }
      direct_write->pending.resize(off);
    }
  }

  SSL_set_bio(conn->ssl.get(), direct_read_bio, direct_write_bio);
  conn->direct_read = true;
  conn->direct_write = true;
  return CHROME_TLS_OK;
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
      impl->s3->key_update_pending) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  DirectWriteBioState* direct = GetDirectWriteState(conn);
  if (!direct || direct->pending_off < direct->pending.size()) {
    return static_cast<uint32_t>(CHROME_TLS_UNAVAILABLE);
  }

  size_t max_fragment = impl->max_send_fragment;
  if (max_fragment == 0 ||
      max_fragment > SSL3_RT_MAX_PLAIN_LENGTH) {
    max_fragment = SSL3_RT_MAX_PLAIN_LENGTH;
  }

  const uint8_t* input = plain_in;
  size_t input_left = static_cast<size_t>(len);
  size_t output_off = 0;
  size_t plain_written = 0;
  const size_t seal_overhead = SSL_max_seal_overhead(conn->ssl.get());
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
    ERR_clear_error();
    if (!bssl::tls_seal_record(impl, wire_out + output_off, &record_len,
                               output_cap, SSL3_RT_APPLICATION_DATA, input,
                               fragment)) {
      CaptureLastError(conn, "failed to seal application data");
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
    return 1;
  }
  return MapSSLError(conn, ret);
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
  if (!conn || !conn->network_bio || (!wire_in && len > 0) || len < 0) {
    return CHROME_TLS_ERR;
  }
  if (len == 0) {
    return 0;
  }
  int n = BIO_write(conn->network_bio.get(), wire_in, len);
  if (n <= 0) {
    if (BIO_should_retry(conn->network_bio.get())) {
      return 0;
    }
    return CHROME_TLS_ERR;
  }
  return n;
}

int32_t chrome_tls_conn_bio_read(uintptr_t conn_handle,
                                 uint8_t* wire_out,
                                 int32_t cap) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->network_bio || !wire_out || cap <= 0) {
    return CHROME_TLS_ERR;
  }
  DirectWriteBioState* direct = GetDirectWriteState(conn);
  if (direct && direct->pending_off < direct->pending.size()) {
    size_t copied = std::min(direct->pending.size() - direct->pending_off,
                             static_cast<size_t>(cap));
    std::memcpy(wire_out, direct->pending.data() + direct->pending_off,
                copied);
    direct->pending_off += copied;
    if (direct->pending_off == direct->pending.size()) {
      direct->pending.clear();
      direct->pending_off = 0;
    }
    return static_cast<int32_t>(copied);
  }

  int n = BIO_read(conn->network_bio.get(), wire_out, cap);
  if (n <= 0) {
    if (BIO_should_retry(conn->network_bio.get())) {
      return 0;
    }
    return 0;
  }
  return n;
}

int32_t chrome_tls_conn_bio_pending(uintptr_t conn_handle) {
  auto* conn = reinterpret_cast<ChromeTLSConn*>(conn_handle);
  if (!conn || !conn->network_bio) {
    return 0;
  }
  size_t pending = BIO_ctrl_pending(conn->network_bio.get());
  DirectWriteBioState* direct = GetDirectWriteState(conn);
  if (direct) {
    pending += direct->pending.size() - direct->pending_off;
  }
  if (pending > static_cast<size_t>(INT32_MAX)) {
    return INT32_MAX;
  }
  return static_cast<int32_t>(pending);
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
  if (!conn || !conn->ssl || !conn->network_bio ||
      (!wire_in && wire_len > 0) || wire_len < 0 || wire_len > 0xfffff ||
      !plain_out || plain_cap <= 0) {
    return static_cast<uint32_t>(CHROME_TLS_ERR);
  }

  auto pack_result = [&](int32_t result, uint32_t consumed) -> uint64_t {
    uint64_t packed = static_cast<uint32_t>(result);
    packed |= static_cast<uint64_t>(consumed) << 32;
    DirectWriteBioState* direct_write = GetDirectWriteState(conn);
    packed |= static_cast<uint64_t>(
                  BIO_ctrl_pending(conn->network_bio.get()) > 0 ||
                  (direct_write &&
                   direct_write->pending_off < direct_write->pending.size()))
              << 52;
    packed |= static_cast<uint64_t>(!conn->pending_sessions.empty()) << 53;
    DirectReadBioState* direct_read = GetDirectReadState(conn);
    bool more_read_ready =
        SSL_pending(conn->ssl.get()) > 0 ||
        conn->deferred_read_status != DeferredReadStatus::kNone ||
        (direct_read &&
         direct_read->pending_off < direct_read->pending.size());
    packed |= static_cast<uint64_t>(more_read_ready) << 54;
    return packed;
  };

  if (conn->deferred_read_status == DeferredReadStatus::kEOF) {
    return pack_result(CHROME_TLS_OK, 0);
  }
  if (conn->deferred_read_status == DeferredReadStatus::kError) {
    return pack_result(CHROME_TLS_ERR, 0);
  }

  uint32_t consumed = 0;
  if (conn->direct_read) {
    BeginDirectInput(conn, wire_in, static_cast<size_t>(wire_len));
  } else if (wire_len > 0) {
    int fed = BIO_write(conn->network_bio.get(), wire_in, wire_len);
    if (fed < 0 ||
        (fed == 0 && !BIO_should_retry(conn->network_bio.get()))) {
      CaptureLastError(conn, "failed to feed network BIO");
      return static_cast<uint32_t>(CHROME_TLS_ERR);
    }
    consumed = static_cast<uint32_t>(fed);
  }

  ERR_clear_error();
  int32_t plain_total = 0;
  int32_t result = CHROME_TLS_WANT_READ;
  while (plain_total < plain_cap) {
    ERR_clear_error();
    int n = SSL_read(conn->ssl.get(), plain_out + plain_total,
                     plain_cap - plain_total);
    if (n > 0) {
      plain_total += n;
      DirectReadBioState* direct = GetDirectReadState(conn);
      if (plain_total < plain_cap &&
          (SSL_pending(conn->ssl.get()) > 0 ||
           BIO_ctrl_pending(conn->network_bio.get()) >= kReadBatchThreshold ||
           (direct && (direct->in_off < direct->in_len ||
                       direct->pending_off < direct->pending.size())))) {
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

  if (conn->direct_read) {
    consumed = static_cast<uint32_t>(EndDirectInput(conn));
  }

  return pack_result(result, consumed);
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
  if (!conn || !conn->ssl || !conn->network_bio ||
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
  if (conn->direct_write) {
    return static_cast<uint32_t>(result) |
           (static_cast<uint64_t>(direct_written) << 32);
  }

  // A single SSL_write may leave more output than the caller's buffer can
  // hold, particularly when control records were already pending. Drain what
  // fits and let Go drain the remainder before issuing the next SSL_write.
  size_t pending = BIO_ctrl_pending(conn->network_bio.get());
  size_t to_drain = pending < static_cast<size_t>(wire_cap)
                        ? pending
                        : static_cast<size_t>(wire_cap);

  size_t total = 0;
  while (total < to_drain) {
    int written = BIO_read(conn->network_bio.get(), wire_out + total,
                           static_cast<int>(to_drain - total));
    if (written <= 0) {
      CaptureLastError(conn, "failed to drain network BIO");
      return static_cast<uint32_t>(CHROME_TLS_ERR);
    }
    total += static_cast<size_t>(written);
  }
  return static_cast<uint32_t>(result) |
         (static_cast<uint64_t>(total) << 32);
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
