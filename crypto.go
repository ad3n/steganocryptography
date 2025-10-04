package steganography

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"io"

	"github.com/segmentio/asm/base64"
)

type Crypto struct {
	key string
}

func NewCrypto(key string) *Crypto {
	return &Crypto{
		key: key,
	}
}

func (c *Crypto) EncryptWithKey(secret string, plainText []byte) string {
	if len(plainText) == 0 {
		return ""
	}

	block, err := aes.NewCipher(c.secret(secret))
	if err != nil {
		return ""
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}

	nonce := make([]byte, aesGCM.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return ""
	}

	cipherText := aesGCM.Seal(nonce, nonce, plainText, nil)

	return base64.RawStdEncoding.EncodeToString(cipherText)
}

func (c *Crypto) DecryptWithKey(secret string, encryptedText string) string {
	block, err := aes.NewCipher(c.secret(secret))
	if err != nil {
		return ""
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}

	cipherText, err := base64.RawStdEncoding.DecodeString(encryptedText)
	if err != nil {
		return ""
	}

	nonceSize := aesGCM.NonceSize()
	if len(cipherText) < nonceSize {
		return ""
	}

	nonce, cipherTextData := cipherText[:nonceSize], cipherText[nonceSize:]
	plainText, err := aesGCM.Open(nil, nonce, cipherTextData, nil)
	if err != nil {
		return ""
	}

	return string(plainText)
}

func (c *Crypto) secret(key string) []byte {
	if key == "" {
		key = c.key
	}

	secret := []byte(key)
	if l := len(secret); l < 32 {
		b := bytes.Buffer{}

		b.Write(secret)
		for i := 1; i <= 32; i++ {
			b.Write(secret)

			if l*i >= 32 {
				break
			}
		}

		secret = b.Bytes()
	}

	salt, err := pbkdf2.Key(sha256.New, string(secret), []byte(secret), 100_000, 32)
	if err != nil {
		return secret[:32]
	}

	return salt
}
