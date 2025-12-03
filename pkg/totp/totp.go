package totp

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"fmt"
	"math"
	"strings"
	"time"
)

// GenerateTOTP generates 6-digits token (aka google authenticator) from secret.
// see QR-code for `otpauth://totp/<service>:<login>?secret=<secret>&issuer=<issuer>`.
func GenerateTOTP(secret string) (string, error) {
	secret = strings.ToUpper(strings.ReplaceAll(secret, " ", ""))
	key, err := base32.StdEncoding.DecodeString(secret)
	if err != nil {
		return "", err
	}

	epoch := time.Now().Unix() / 30

	message := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		message[i] = byte(epoch & 0xff)
		epoch >>= 8
	}

	mac := hmac.New(sha1.New, key)
	mac.Write(message)
	hash := mac.Sum(nil)

	offset := hash[len(hash)-1] & 0x0F
	binary := int64(
		((int(hash[offset]) & 0x7F) << 24) |
			((int(hash[offset+1]) & 0xFF) << 16) |
			((int(hash[offset+2]) & 0xFF) << 8) |
			(int(hash[offset+3]) & 0xFF),
	)

	otp := binary % int64(math.Pow10(6))
	return fmt.Sprintf("%06d", otp), nil
}
