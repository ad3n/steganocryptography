package steganography

import (
	"bytes"
	"image/png"
	"io"
	"log"
	"os"

	"github.com/auyer/steganography"
)

var crypto = NewCrypto("f6901fb88efd5b85e2911850b822d783944f40b252fb74d8a77aa41a16dd702d")

func Encode(key string, message string) {
	input, err := os.Open("universitas_raharja.png")
	if err != nil {
		log.Printf("Error Opening file %v", err)

		return
	}
	defer input.Close()

	buffer := bytes.NewBuffer(nil)

	io.Copy(buffer, input)

	img, err := png.Decode(buffer)
	if err != nil {
		log.Printf("Error Decoding file %v", err)

		return
	}

	buffer.Reset()
	err = steganography.Encode(buffer, img, []byte(crypto.EncryptWithKey(key, []byte(message))))
	if err != nil {
		log.Printf("Error Encoding file %v", err)

		return
	}

	output, err := os.Create("universitas_raharja_with_message.png")
	if err != nil {
		log.Printf("Error Creating file %v", err)

		return
	}

	buffer.WriteTo(output)

	output.Sync()
	output.Close()
}

func Decode(key string) string {
	input, err := os.Open("universitas_raharja_with_message.png")
	if err != nil {
		log.Printf("Error Opening file %v", err)

		return ""
	}
	defer input.Close()

	buffer := bytes.NewBuffer(nil)

	io.Copy(buffer, input)

	img, err := png.Decode(buffer)
	if err != nil {
		log.Printf("Error Decoding file %v", err)

		return ""
	}

	return crypto.DecryptWithKey(key, string(steganography.Decode(steganography.GetMessageSizeFromImage(img), img)))
}
