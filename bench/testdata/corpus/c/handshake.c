#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>

EVP_PKEY *make_rsa(void) {
    return EVP_RSA_gen(2048); // expect: RSA
}

EVP_PKEY *make_ec(void) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL); // expect: EC
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
    EVP_PKEY_keygen(ctx, &pkey);
    return pkey;
}

EVP_PKEY *make_mlkem(void) {
    return EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768"); // expect: ML-KEM-768
}

int configure_tls(SSL_CTX *ctx) {
    return SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519:P-256"); // expect: X25519MLKEM768, X25519, ECDH
}

void legacy(void) {
    const EVP_CIPHER *cipher = EVP_des_ede3_cbc(); // expect: 3DES
    const EVP_MD *md = EVP_md5(); // expect: MD5
    (void)cipher;
    (void)md;
}

RSA *old_api(void) {
    RSA *r = RSA_new();
    RSA_generate_key_ex(r, 1024, NULL, NULL); // expect: RSA
    return r;
}

/* RSA_generate_key_ex(r, 512, NULL, NULL); is commented out and not reported */
