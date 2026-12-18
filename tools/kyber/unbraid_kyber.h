#ifndef UNBRAID_KYBER_H
#define UNBRAID_KYBER_H

#include <stddef.h>
#include <stdint.h>

/* All proof and key functions return 0 with a result in *out, or 1 with an error message in *out.
   The caller frees every returned string with unbraid_kyber_free, which wipes it first. */

/* A new Round-3 Kyber-1024 key pair from cloudflare/circl, as "public|private", both base64. */
int unbraid_kyber_keypair(char **out);

/* The WireGuard preshared key for a base64 ciphertext and a base64 private key from unbraid_kyber_keypair:
   base64(SHA-256(decapsulated secret)). */
int unbraid_kyber_psk(const char *private_key, const char *cipher, char **out);

/* Verifies Proton's signed SRP modulus, then returns three base64 proof fields separated by newlines.
   The password buffer is borrowed for this call and zeroed before return. */
int unbraid_proton_sign_in_proof(int32_t version, const char *username, void *password, size_t password_len,
                                const char *salt, const char *modulus, const char *ephemeral, char **out);

void unbraid_kyber_free(char *p);

#endif
