package main

import (
	"time"

	"wcd/internal/decrypt"
)

func decryptFile(in, out string, key uint64) error {
	if err := decrypt.RestoreFile(in, out, key); err != nil {
		return err
	}
	return decrypt.VerifyMP4(out)
}

func sleepMS(ms int) { time.Sleep(time.Duration(ms) * time.Millisecond) }
