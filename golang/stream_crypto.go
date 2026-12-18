package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	gcmBlockSize     = 16
	gcmStreamBufSize = 1024 * 1024 // 1 MB verification buffer
	// NIST SP 800-38D limits plaintexts/ciphertexts to 2^39 - 256 bits = 2^36 - 32 bytes
	// per nonce because the 32-bit counter wraps after 2^32 blocks (counting J0=1 and data starting at 2).
	gcmMaxCiphertextBytes = (1 << 36) - 32
)

type ghashElement struct {
	hi uint64 // bytes 0..7 in big-endian (bits 0..63 in NIST order)
	lo uint64 // bytes 8..15 in big-endian (bits 64..127 in NIST order)
}

var ghashReductionTable = [16]uint64{
	0x0000 << 48, 0x1c20 << 48, 0x3840 << 48, 0x2460 << 48,
	0x7080 << 48, 0x6ca0 << 48, 0x48c0 << 48, 0x54e0 << 48,
	0xe100 << 48, 0xfd20 << 48, 0xd940 << 48, 0xc560 << 48,
	0x9180 << 48, 0x8da0 << 48, 0xa9c0 << 48, 0xb5e0 << 48,
}

type ghashState struct {
	productTable [16]ghashElement
	y            ghashElement
	partial      [gcmBlockSize]byte
	partialLen   int
}

func newGHASHState(block cipher.Block) ghashState {
	var hBytes [gcmBlockSize]byte
	block.Encrypt(hBytes[:], hBytes[:])

	h := ghashElement{
		hi: binary.BigEndian.Uint64(hBytes[:8]),
		lo: binary.BigEndian.Uint64(hBytes[8:]),
	}

	var s ghashState
	// productTable[8] = H, productTable[4] = H*x, productTable[2] = H*x^2, productTable[1] = H*x^3
	s.productTable[8] = h
	for i := 4; i > 0; i /= 2 {
		s.productTable[i] = ghashDouble(s.productTable[i*2])
	}
	for i := 2; i < 16; i *= 2 {
		for j := 1; j < i; j++ {
			s.productTable[i+j] = ghashElement{
				hi: s.productTable[i].hi ^ s.productTable[j].hi,
				lo: s.productTable[i].lo ^ s.productTable[j].lo,
			}
		}
	}
	return s
}

func ghashDouble(x ghashElement) ghashElement {
	lsb := x.lo & 1
	x.lo = (x.lo >> 1) | (x.hi << 63)
	x.hi >>= 1
	if lsb != 0 {
		x.hi ^= 0xe100000000000000
	}
	return x
}

func (s *ghashState) mul(y *ghashElement) {
	var z ghashElement
	// Process 16 bytes from byte 15 (LSB) down to byte 0 (MSB), low nibble then high nibble.
	words := [2]uint64{y.hi, y.lo}
	for w := 1; w >= 0; w-- {
		word := words[w]
		for shift := 0; shift < 64; shift += 4 {
			nibble := (word >> shift) & 0xf
			lsb4 := z.lo & 0xf
			z.lo = (z.lo >> 4) | (z.hi << 60)
			z.hi = (z.hi >> 4) ^ ghashReductionTable[lsb4]
			p := s.productTable[nibble]
			z.hi ^= p.hi
			z.lo ^= p.lo
		}
	}
	*y = z
}

func (s *ghashState) updateBlocks(data []byte) {
	for len(data) >= gcmBlockSize {
		s.y.hi ^= binary.BigEndian.Uint64(data[:8])
		s.y.lo ^= binary.BigEndian.Uint64(data[8:16])
		s.mul(&s.y)
		data = data[gcmBlockSize:]
	}
}

func (s *ghashState) Write(p []byte) {
	if len(p) == 0 {
		return
	}
	if s.partialLen > 0 {
		n := copy(s.partial[s.partialLen:], p)
		s.partialLen += n
		p = p[n:]
		if s.partialLen == gcmBlockSize {
			s.updateBlocks(s.partial[:])
			s.partialLen = 0
		}
	}
	if len(p) >= gcmBlockSize {
		full := len(p) &^ (gcmBlockSize - 1)
		s.updateBlocks(p[:full])
		p = p[full:]
	}
	if len(p) > 0 {
		copy(s.partial[:], p)
		s.partialLen = len(p)
	}
}

func (s *ghashState) Sum(ciphertextLenBytes uint64, tagMask [gcmBlockSize]byte) [gcmBlockSize]byte {
	y := s.y
	if s.partialLen > 0 {
		var padded [gcmBlockSize]byte
		copy(padded[:], s.partial[:s.partialLen])
		y.hi ^= binary.BigEndian.Uint64(padded[:8])
		y.lo ^= binary.BigEndian.Uint64(padded[8:])
		s.mul(&y)
	}
	// AAD is empty for G3FC, so len(A) = 0, len(C) = ciphertextLenBytes * 8.
	y.lo ^= ciphertextLenBytes * 8
	s.mul(&y)

	var tag [gcmBlockSize]byte
	binary.BigEndian.PutUint64(tag[:8], y.hi)
	binary.BigEndian.PutUint64(tag[8:], y.lo)
	for i := range tag {
		tag[i] ^= tagMask[i]
	}
	return tag
}

func deriveGCMMasks(block cipher.Block, nonce [AESNonceSize]byte) (tagMask [gcmBlockSize]byte, initialIV [gcmBlockSize]byte) {
	var j0 [gcmBlockSize]byte
	copy(j0[:AESNonceSize], nonce[:])
	j0[15] = 1
	block.Encrypt(tagMask[:], j0[:])

	copy(initialIV[:AESNonceSize], nonce[:])
	initialIV[15] = 2
	return tagMask, initialIV
}

// VerifyAESGCMStream verifies an AES-256-GCM payload laid out as
// [Nonce (12B)][Tag (16B)][Ciphertext (...)] without loading the full payload into RAM.
func VerifyAESGCMStream(r io.ReaderAt, offset, totalLen int64, key []byte) ([AESNonceSize]byte, error) {
	var nonce [AESNonceSize]byte
	if totalLen < AESNonceSize+AESTagSize {
		return nonce, errors.New("invalid encryption data: payload too short")
	}
	ciphertextLen := totalLen - AESNonceSize - AESTagSize
	if ciphertextLen > gcmMaxCiphertextBytes {
		return nonce, errors.New("invalid encryption data: payload exceeds AES-GCM maximum length")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nonce, err
	}

	var headerBuf [AESNonceSize + AESTagSize]byte
	if _, err := r.ReadAt(headerBuf[:], offset); err != nil {
		return nonce, fmt.Errorf("failed to read encrypted header: %w", err)
	}
	copy(nonce[:], headerBuf[:AESNonceSize])
	expectedTag := headerBuf[AESNonceSize:]

	tagMask, _ := deriveGCMMasks(block, nonce)
	gh := newGHASHState(block)

	buf := make([]byte, gcmStreamBufSize)
	pos := offset + AESNonceSize + AESTagSize
	remaining := ciphertextLen
	for remaining > 0 {
		chunk := int64(len(buf))
		if remaining < chunk {
			chunk = remaining
		}
		if _, err := r.ReadAt(buf[:chunk], pos); err != nil {
			return nonce, fmt.Errorf("failed to read encrypted data: %w", err)
		}
		gh.Write(buf[:chunk])
		pos += chunk
		remaining -= chunk
	}

	computedTag := gh.Sum(uint64(ciphertextLen), tagMask)
	if subtle.ConstantTimeCompare(computedTag[:], expectedTag) != 1 {
		return nonce, errors.New("decryption failed: the password may be incorrect or the data corrupted")
	}
	return nonce, nil
}

// NewAESGCMDecryptReader verifies the AES-256-GCM tag upfront in O(1) RAM and returns
// a streaming plaintext io.Reader over the authenticated ciphertext.
func NewAESGCMDecryptReader(r io.ReaderAt, offset, totalLen int64, key []byte) (io.Reader, error) {
	nonce, err := VerifyAESGCMStream(r, offset, totalLen, key)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	_, iv := deriveGCMMasks(block, nonce)
	ctr := cipher.NewCTR(block, iv[:])
	ciphertextLen := totalLen - AESNonceSize - AESTagSize
	sr := io.NewSectionReader(r, offset+AESNonceSize+AESTagSize, ciphertextLen)
	return &cipher.StreamReader{S: ctr, R: sr}, nil
}

// AESGCMEncryptWriter streams plaintext into an AES-256-GCM payload formatted as
// [Nonce (12B)][Tag (16B)][Ciphertext (...)] using random-access WriteAt for the tag on Close.
type AESGCMEncryptWriter struct {
	w          io.WriterAt
	startOff   int64
	writeOff   int64
	written    uint64
	ctr        cipher.Stream
	gh         ghashState
	tagMask    [gcmBlockSize]byte
	buf        []byte
	closed     bool
}

func NewAESGCMEncryptWriter(w io.WriterAt, startOffset int64, key []byte) (*AESGCMEncryptWriter, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	var nonce [AESNonceSize]byte
	if _, err := io.ReadFull(rand.Reader, nonce[:]); err != nil {
		return nil, err
	}
	var placeholder [AESNonceSize + AESTagSize]byte
	copy(placeholder[:AESNonceSize], nonce[:])
	if _, err := w.WriteAt(placeholder[:], startOffset); err != nil {
		return nil, fmt.Errorf("failed to write encryption header: %w", err)
	}

	tagMask, iv := deriveGCMMasks(block, nonce)
	return &AESGCMEncryptWriter{
		w:        w,
		startOff: startOffset,
		writeOff: startOffset + AESNonceSize + AESTagSize,
		ctr:      cipher.NewCTR(block, iv[:]),
		gh:       newGHASHState(block),
		tagMask:  tagMask,
		buf:      make([]byte, 64*1024),
	}, nil
}

func (ew *AESGCMEncryptWriter) Write(p []byte) (int, error) {
	if ew.closed {
		return 0, errors.New("write on closed AESGCMEncryptWriter")
	}
	if uint64(len(p))+ew.written > gcmMaxCiphertextBytes {
		return 0, errors.New("ciphertext exceeds AES-GCM maximum length")
	}
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > len(ew.buf) {
			n = len(ew.buf)
		}
		ew.ctr.XORKeyStream(ew.buf[:n], p[:n])
		ew.gh.Write(ew.buf[:n])
		if _, err := ew.w.WriteAt(ew.buf[:n], ew.writeOff); err != nil {
			return total, err
		}
		ew.writeOff += int64(n)
		ew.written += uint64(n)
		total += n
		p = p[n:]
	}
	return total, nil
}

func (ew *AESGCMEncryptWriter) Close() (int64, error) {
	if ew.closed {
		return int64(AESNonceSize + AESTagSize + ew.written), nil
	}
	ew.closed = true
	tag := ew.gh.Sum(ew.written, ew.tagMask)
	if _, err := ew.w.WriteAt(tag[:], ew.startOff+AESNonceSize); err != nil {
		return 0, fmt.Errorf("failed to write AES-GCM authentication tag: %w", err)
	}
	return int64(AESNonceSize+AESTagSize) + int64(ew.written), nil
}
