package main

import (
	"fmt"
	"io"
	"os"

	"github.com/klauspost/reedsolomon"
)

const fecStripeSize = 64 * 1024 // 64 KB * 255 shards <= ~16 MB peak RAM

// WriteFECFromFile computes Reed-Solomon parity shards for the data slice [dataOffset, dataOffset+dataLen)
// in f and writes them at fecOffset using bounded stripe memory. The output is bit-for-bit identical to CreateFEC.
func WriteFECFromFile(f *os.File, dataOffset, dataLen, fecOffset int64, fecLevel byte) (int64, error) {
	if dataLen <= 0 || fecLevel == 0 {
		return 0, nil
	}

	parityShardsCount := max((int(fecLevel)*(MaxFECLibShards-1))/100, MinFECShards)
	if parityShardsCount > MaxFECShards {
		parityShardsCount = MaxFECShards
	}
	dataShardsCount := MaxFECLibShards - parityShardsCount
	if dataShardsCount <= 0 {
		dataShardsCount = 1
	}

	enc, err := reedsolomon.New(dataShardsCount, parityShardsCount)
	if err != nil {
		return 0, err
	}

	// Match reedsolomon.Split padding: each shard has length ceil(dataLen / dataShardsCount).
	shardSize := (dataLen + int64(dataShardsCount) - 1) / int64(dataShardsCount)
	stripeLen := int64(fecStripeSize)
	if shardSize < stripeLen {
		stripeLen = shardSize
	}

	backing := make([]byte, int64(dataShardsCount+parityShardsCount)*stripeLen)
	shards := make([][]byte, dataShardsCount+parityShardsCount)
	for i := range shards {
		start := int64(i) * stripeLen
		shards[i] = backing[start : start+stripeLen]
	}

	for pos := int64(0); pos < shardSize; pos += stripeLen {
		curStripe := stripeLen
		if pos+curStripe > shardSize {
			curStripe = shardSize - pos
		}

		for d := 0; d < dataShardsCount; d++ {
			buf := shards[d][:curStripe]
			shardByteStart := int64(d)*shardSize + pos
			if shardByteStart >= dataLen {
				clear(buf)
				continue
			}
			avail := dataLen - shardByteStart
			if avail >= curStripe {
				if _, err := readFullAt(f, buf, dataOffset+shardByteStart); err != nil {
					return 0, fmt.Errorf("failed reading data shard %d for FEC: %w", d, err)
				}
			} else {
				if _, err := readFullAt(f, buf[:avail], dataOffset+shardByteStart); err != nil {
					return 0, fmt.Errorf("failed reading trailing data shard %d for FEC: %w", d, err)
				}
				clear(buf[avail:])
			}
		}

		for p := 0; p < parityShardsCount; p++ {
			shards[dataShardsCount+p] = shards[dataShardsCount+p][:curStripe]
		}
		if err := enc.Encode(shards[:dataShardsCount+parityShardsCount]); err != nil {
			return 0, err
		}

		for p := 0; p < parityShardsCount; p++ {
			parityOff := fecOffset + int64(p)*shardSize + pos
			if _, err := writeFullAt(f, shards[dataShardsCount+p][:curStripe], parityOff); err != nil {
				return 0, fmt.Errorf("failed writing parity shard %d: %w", p, err)
			}
		}

		// Restore full slice capacities for the next iteration.
		for i := range shards {
			start := int64(i) * stripeLen
			shards[i] = backing[start : start+stripeLen]
		}
	}

	return int64(parityShardsCount) * shardSize, nil
}

func readFullAt(r io.ReaderAt, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := r.ReadAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			if err == io.EOF && total == len(buf) {
				return total, nil
			}
			return total, err
		}
	}
	return total, nil
}

func writeFullAt(w io.WriterAt, buf []byte, off int64) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := w.WriteAt(buf[total:], off+int64(total))
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
