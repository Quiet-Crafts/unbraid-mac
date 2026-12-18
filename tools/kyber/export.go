package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"encoding/base64"
	"errors"
	"strings"
	"unsafe"

	srp "github.com/ProtonMail/go-srp"
)

// The C interface, declared in headers/unbraid_kyber.h of the framework (tools/build-kyber.sh). Strings come back as
// malloc'd C strings: free them with unbraid_kyber_free.

// reply hands a Go string to C. An empty one is still a valid, empty C string.
func reply(s string) *C.char { return C.CString(s) }

//export unbraid_kyber_keypair
func unbraid_kyber_keypair(out **C.char) C.int {
	pair, err := keyPair()
	if err != nil {
		*out = reply(err.Error())
		return 1
	}
	*out = reply(pair)
	return 0
}

//export unbraid_kyber_psk
func unbraid_kyber_psk(private, cipher *C.char, out **C.char) C.int {
	key, err := psk(C.GoString(private), C.GoString(cipher))
	if err != nil {
		*out = reply(err.Error())
		return 1
	}
	*out = reply(key)
	return 0
}

//export unbraid_proton_sign_in_proof
func unbraid_proton_sign_in_proof(version C.int32_t, username *C.char, password unsafe.Pointer, passwordLen C.size_t,
	salt, modulus, ephemeral *C.char, out **C.char) C.int {
	proof, err := ProtonSignInProof(int32(version), C.GoString(username), unsafe.Slice((*byte)(password), int(passwordLen)),
		C.GoString(salt), C.GoString(modulus), C.GoString(ephemeral))
	if err != nil {
		*out = reply(err.Error())
		return 1
	}
	*out = reply(proof)
	return 0
}

// ProtonSignInProof verifies the signed SRP modulus and generates a one-time proof.
// The caller also clears its password bytes after this call.
func ProtonSignInProof(version int32, username string, password []byte, salt, modulus, ephemeral string) (string, error) {
	defer clear(password)
	if version != 3 && version != 4 {
		return "", errors.New("unsupported Proton authentication version")
	}
	auth, err := srp.NewAuth(int(version), username, password, salt, modulus, ephemeral)
	if err != nil {
		return "", errors.New("invalid Proton authentication parameters")
	}
	proof, err := auth.GenerateProofs(2048)
	if err != nil {
		return "", errors.New("could not generate Proton sign-in proof")
	}
	return strings.Join([]string{
		base64.StdEncoding.EncodeToString(proof.ClientEphemeral),
		base64.StdEncoding.EncodeToString(proof.ClientProof),
		base64.StdEncoding.EncodeToString(proof.ExpectedServerProof),
	}, "\n"), nil
}

//export unbraid_kyber_free
func unbraid_kyber_free(p *C.char) {
	if p == nil {
		return
	}
	// A result may hold a private key: wipe it before it goes back.
	C.memset(unsafe.Pointer(p), 0, C.strlen(p))
	C.free(unsafe.Pointer(p))
}

func main() {}
