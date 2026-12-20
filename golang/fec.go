package g3fc

import (
	"fmt"
	"io"
	"os"

	"github.com/klauspost/reedsolomon"
)

func newRSEncoder(k, m uint8) (reedsolomon.Encoder, error) {
	if k < 1 || m < 1 || int(k)+int(m) > 255 {
		return nil, fmt.Errorf("%w: invalid RS shard counts k=%d m=%d", ErrInvalidArgument, k, m)
	}
	return reedsolomon.New(int(k), int(m), reedsolomon.WithCauchyMatrix())
}

// chooseMetadataShardSize selects a compact shard size S for Metadata FEC while staying <= DefaultFECShardSize.
func chooseMetadataShardSize(protectedLen uint64, k uint8, preferred uint32) uint32 {
	if preferred == 0 {
		preferred = DefaultFECShardSize
	}
	perShard := max((protectedLen+uint64(k)-1)/uint64(k), 64)
	if perShard < uint64(preferred) {
		return uint32(perShard)
	}
	return preferred
}

// encodeFECStream writes a complete FEC block (16-byte FECHeader + parity shards per stripe) to dst
// from a protected byte reader of known length.
func encodeFECStream(dst io.Writer, src io.Reader, protectedLen uint64, k, m uint8, shardSize uint32) (uint64, error) {
	if shardSize == 0 {
		shardSize = DefaultFECShardSize
	}
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return 0, err
	}

	hdr := FECHeader{
		ShardSize:       shardSize,
		ProtectedLength: protectedLen,
	}
	if _, err := dst.Write(hdr.MarshalBinary()); err != nil {
		return 0, err
	}
	written := uint64(FECHeaderSize)

	if protectedLen == 0 {
		return written, nil
	}

	s := int(shardSize)
	totalShards := int(k) + int(m)
	stripeBuf := make([]byte, int(k)*s)
	parityBuf := make([]byte, int(m)*s)
	shards := make([][]byte, totalShards)
	for i := range int(k) {
		shards[i] = stripeBuf[i*s : (i+1)*s]
	}
	for i := range int(m) {
		shards[int(k)+i] = parityBuf[i*s : (i+1)*s]
	}

	remaining := protectedLen
	for remaining > 0 {
		clear(stripeBuf)
		toRead := min(remaining, uint64(len(stripeBuf)))
		if _, err := io.ReadFull(src, stripeBuf[:toRead]); err != nil {
			return written, err
		}
		remaining -= toRead

		if err := enc.Encode(shards); err != nil {
			return written, err
		}
		if _, err := dst.Write(parityBuf); err != nil {
			return written, err
		}
		written += uint64(len(parityBuf))
	}
	return written, nil
}

// encodeFECBytes computes an in-memory FEC block (16-byte FECHeader + parity shards).
func encodeFECBytes(data []byte, k, m uint8, shardSize uint32) ([]byte, error) {
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return nil, err
	}
	if shardSize == 0 {
		shardSize = DefaultFECShardSize
	}
	s := int(shardSize)
	stripeBytes := int(k) * s
	numStripes := 0
	if len(data) > 0 {
		numStripes = (len(data) + stripeBytes - 1) / stripeBytes
	}

	out := make([]byte, FECHeaderSize+numStripes*int(m)*s)
	hdr := FECHeader{
		ShardSize:       shardSize,
		ProtectedLength: uint64(len(data)),
	}
	copy(out[:FECHeaderSize], hdr.MarshalBinary())

	if numStripes == 0 {
		return out, nil
	}

	totalShards := int(k) + int(m)
	shards := make([][]byte, totalShards)
	stripeScratch := make([]byte, stripeBytes)

	for st := range numStripes {
		clear(stripeScratch)
		start := st * stripeBytes
		end := min(start+stripeBytes, len(data))
		copy(stripeScratch, data[start:end])

		for i := range int(k) {
			shards[i] = stripeScratch[i*s : (i+1)*s]
		}
		parityOff := FECHeaderSize + st*int(m)*s
		for i := range int(m) {
			shards[int(k)+i] = out[parityOff+i*s : parityOff+(i+1)*s]
		}
		if err := enc.Encode(shards); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// verifyFECStream verifies every stripe of a protected stream against its FEC block.
func verifyFECStream(protected io.ReaderAt, fec io.ReaderAt, fecLen uint64, k, m uint8) (bool, error) {
	if fecLen < FECHeaderSize {
		return false, ErrFECCorrupted
	}
	var hdrBuf [FECHeaderSize]byte
	if _, err := fec.ReadAt(hdrBuf[:], 0); err != nil {
		return false, err
	}
	hdr, err := ParseFECHeader(hdrBuf[:])
	if err != nil {
		return false, err
	}
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return false, err
	}

	s := int(hdr.ShardSize)
	stripeDataBytes := uint64(k) * uint64(s)
	parityStripeBytes := uint64(m) * uint64(s)
	numStripes := uint64(0)
	if hdr.ProtectedLength > 0 {
		numStripes = (hdr.ProtectedLength + stripeDataBytes - 1) / stripeDataBytes
	}
	if fecLen < FECHeaderSize+numStripes*parityStripeBytes {
		return false, ErrFECCorrupted
	}

	stripeBuf := make([]byte, stripeDataBytes)
	parityBuf := make([]byte, parityStripeBytes)
	shards := make([][]byte, int(k)+int(m))
	for i := range int(k) {
		shards[i] = stripeBuf[i*s : (i+1)*s]
	}
	for i := range int(m) {
		shards[int(k)+i] = parityBuf[i*s : (i+1)*s]
	}

	for st := range numStripes {
		clear(stripeBuf)
		dataOff := st * stripeDataBytes
		toRead := min(stripeDataBytes, hdr.ProtectedLength-dataOff)
		if _, err := protected.ReadAt(stripeBuf[:toRead], int64(dataOff)); err != nil {
			return false, err
		}
		parityOff := FECHeaderSize + int64(st*parityStripeBytes)
		if _, err := fec.ReadAt(parityBuf, parityOff); err != nil {
			return false, err
		}
		ok, err := enc.Verify(shards)
		if err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

// repairStripeWithProbe attempts to recover a single corrupted stripe.
// candidates lists shard indices (0..k+m-1) suspected of damage.
// When 1 <= len(candidates) <= m, those shards are erased together and reconstructed directly;
// when len(candidates) > m (e.g., a large chunk spanning an entire stripe), or when candidates
// is empty, subsets of size 1..m are probed until Reed-Solomon verification (and optional validate)
// succeeds.
func repairStripeWithProbe(enc reedsolomon.Encoder, shards [][]byte, candidates []int, k, m int, validate func(candidate []byte) bool) (bool, error) {
	s := len(shards[0])
	total := k + m

	if len(candidates) > 0 && len(candidates) <= m {
		attempt := cloneShards(shards)
		for _, idx := range candidates {
			attempt[idx] = nil
		}
		if err := enc.Reconstruct(attempt); err != nil {
			return false, err
		}
		ok, err := enc.Verify(attempt)
		if err != nil || !ok {
			return false, fmt.Errorf("%w: verification failed after reconstruction", ErrTooManyMissingShards)
		}
		if validate != nil && !validate(flattenDataShards(attempt, k, s)) {
			return false, ErrTooManyMissingShards
		}
		copyShards(shards, attempt)
		return true, nil
	}

	ok, err := enc.Verify(shards)
	if err == nil && ok {
		return false, nil
	}

	probeList := candidates
	if len(probeList) == 0 {
		probeList = make([]int, total)
		for i := range total {
			probeList[i] = i
		}
	}

	// Probe 1 erased shard at a time. When m == 1, validate must confirm data integrity
	// (e.g., header hash or AEAD tag) so an arbitrary parity rewrite is never mistaken for truth.
	for _, candidateIdx := range probeList {
		attempt := cloneShards(shards)
		attempt[candidateIdx] = nil
		if err := enc.Reconstruct(attempt); err != nil {
			continue
		}
		ok, err := enc.Verify(attempt)
		if err != nil || !ok {
			continue
		}
		if m == 1 && candidateIdx >= k && validate != nil && !validate(flattenDataShards(attempt, k, s)) {
			continue
		}
		if validate != nil && candidateIdx < k && !validate(flattenDataShards(attempt, k, s)) {
			continue
		}
		copyShards(shards, attempt)
		return true, nil
	}

	// If m >= 2, also probe pairs of erased shards (e.g., two flipped bytes in the same stripe).
	if m >= 2 {
		for idxA := 0; idxA < len(probeList); idxA++ {
			for idxB := idxA + 1; idxB < len(probeList); idxB++ {
				a, b := probeList[idxA], probeList[idxB]
				attempt := cloneShards(shards)
				attempt[a] = nil
				attempt[b] = nil
				if err := enc.Reconstruct(attempt); err != nil {
					continue
				}
				ok, err := enc.Verify(attempt)
				if err != nil || !ok {
					continue
				}
				if validate != nil && !validate(flattenDataShards(attempt, k, s)) {
					continue
				}
				copyShards(shards, attempt)
				return true, nil
			}
		}
	}

	return false, ErrTooManyMissingShards
}

func cloneShards(src [][]byte) [][]byte {
	dst := make([][]byte, len(src))
	for i, s := range src {
		if s != nil {
			c := make([]byte, len(s))
			copy(c, s)
			dst[i] = c
		}
	}
	return dst
}

func copyShards(dst, src [][]byte) {
	for i := range dst {
		if dst[i] == nil {
			dst[i] = make([]byte, len(src[i]))
		}
		copy(dst[i], src[i])
	}
}

func flattenDataShards(shards [][]byte, k, s int) []byte {
	out := make([]byte, k*s)
	for i := range k {
		copy(out[i*s:(i+1)*s], shards[i])
	}
	return out
}

// repairMetadataWithFEC attempts to recover a corrupted Main Header and/or encrypted File Index
// using the Metadata FEC block.
func repairMetadataWithFEC(protected []byte, fecBytes []byte, k, m uint8, validate func(candidate []byte) bool) ([]byte, bool, error) {
	if len(fecBytes) < FECHeaderSize {
		return nil, false, ErrFECCorrupted
	}
	hdr, err := ParseFECHeader(fecBytes[:FECHeaderSize])
	if err != nil {
		return nil, false, err
	}
	if uint64(len(protected)) != hdr.ProtectedLength {
		return nil, false, fmt.Errorf("%w: protected length %d != expected %d", ErrFECCorrupted, len(protected), hdr.ProtectedLength)
	}
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return nil, false, err
	}

	s := int(hdr.ShardSize)
	stripeBytes := int(k) * s
	parityBytes := int(m) * s
	numStripes := (len(protected) + stripeBytes - 1) / stripeBytes
	if len(fecBytes) < FECHeaderSize+numStripes*parityBytes {
		return nil, false, ErrFECCorrupted
	}

	recovered := make([]byte, len(protected))
	copy(recovered, protected)
	changed := false

	for st := range numStripes {
		start := st * stripeBytes
		end := min(start+stripeBytes, len(recovered))
		stripeScratch := make([]byte, stripeBytes)
		copy(stripeScratch, recovered[start:end])

		shards := make([][]byte, int(k)+int(m))
		for i := range int(k) {
			shards[i] = stripeScratch[i*s : (i+1)*s]
		}
		pOff := FECHeaderSize + st*parityBytes
		for i := range int(m) {
			p := make([]byte, s)
			copy(p, fecBytes[pOff+i*s:pOff+(i+1)*s])
			shards[int(k)+i] = p
		}

		ok, err := enc.Verify(shards)
		if err == nil && ok {
			continue
		}

		stripeValidator := func(candStripe []byte) bool {
			if validate == nil {
				return true
			}
			fullCand := make([]byte, len(recovered))
			copy(fullCand, recovered)
			copy(fullCand[start:end], candStripe[:end-start])
			return validate(fullCand)
		}

		repaired, err := repairStripeWithProbe(enc, shards, nil, int(k), int(m), stripeValidator)
		if err != nil {
			return nil, false, err
		}
		if repaired {
			copy(recovered[start:end], flattenDataShards(shards, int(k), s)[:end-start])
			changed = true
		}
	}

	if validate != nil && !validate(recovered) {
		return nil, false, ErrTooManyMissingShards
	}
	return recovered, changed, nil
}

// encodeSplitDataFEC writes <archive>.fec0 .. <archive>.fec<m-1> across split data volumes.
func encodeSplitDataFEC(archivePath string, volumeCount int, volumeLengths []uint64, k, m uint8, shardSize uint32) error {
	if shardSize == 0 {
		shardSize = DefaultFECShardSize
	}
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return err
	}

	var totalProtected uint64
	for _, vl := range volumeLengths {
		totalProtected += vl
	}

	parityFiles := make([]*os.File, m)
	for j := range int(m) {
		pPath := splitFECVolumePath(archivePath, j)
		f, err := os.Create(pPath)
		if err != nil {
			for q := range j {
				_ = parityFiles[q].Close()
			}
			return err
		}
		parityFiles[j] = f
		hdr := FECHeader{
			ShardSize:       shardSize,
			ProtectedLength: totalProtected,
		}
		if _, err := f.Write(hdr.MarshalBinary()); err != nil {
			for q := range j + 1 {
				_ = parityFiles[q].Close()
			}
			return err
		}
	}
	defer func() {
		for _, f := range parityFiles {
			if f != nil {
				_ = f.Close()
			}
		}
	}()

	s := int(shardSize)
	numBatches := max((volumeCount+int(k)-1)/int(k), 1)
	shards := make([][]byte, int(k)+int(m))
	for i := range shards {
		shards[i] = make([]byte, s)
	}

	for b := range numBatches {
		batchStart := b * int(k)
		batchEnd := min(batchStart+int(k), volumeCount)
		var batchMaxLen uint64
		volFiles := make([]*os.File, int(k))
		for idx := batchStart; idx < batchEnd; idx++ {
			if volumeLengths[idx] > batchMaxLen {
				batchMaxLen = volumeLengths[idx]
			}
			vf, err := os.Open(splitVolumePath(archivePath, uint32(idx)))
			if err != nil {
				for _, openF := range volFiles {
					if openF != nil {
						_ = openF.Close()
					}
				}
				return err
			}
			volFiles[idx-batchStart] = vf
		}

		numStripes := (batchMaxLen + uint64(s) - 1) / uint64(s)
		if batchMaxLen == 0 {
			numStripes = 0
		}
		for st := range numStripes {
			off := int64(st * uint64(s))
			for i := range int(k) {
				clear(shards[i])
				if volFiles[i] == nil {
					continue
				}
				vLen := volumeLengths[batchStart+i]
				if uint64(off) < vLen {
					toRead := min(uint64(s), vLen-uint64(off))
					if _, err := volFiles[i].ReadAt(shards[i][:toRead], off); err != nil {
						for _, openF := range volFiles {
							if openF != nil {
								_ = openF.Close()
							}
						}
						return err
					}
				}
			}
			if err := enc.Encode(shards); err != nil {
				for _, openF := range volFiles {
					if openF != nil {
						_ = openF.Close()
					}
				}
				return err
			}
			for j := range int(m) {
				if _, err := parityFiles[j].Write(shards[int(k)+j]); err != nil {
					for _, openF := range volFiles {
						if openF != nil {
							_ = openF.Close()
						}
					}
					return err
				}
			}
		}
		for _, openF := range volFiles {
			if openF != nil {
				_ = openF.Close()
			}
		}
	}
	return nil
}

// verifyOrRepairSplitDataFEC checks all split volumes against .fec<n> parity files,
// and when repair is true reconstructs missing or damaged volumes in place.
func verifyOrRepairSplitDataFEC(archivePath string, volumeLengths []uint64, damagedVolumes map[int]bool, k, m uint8, repair bool) (bool, int, error) {
	enc, err := newRSEncoder(k, m)
	if err != nil {
		return false, 0, err
	}

	parityFiles := make([]*os.File, m)
	var shardSize uint32
	for j := range int(m) {
		f, err := os.Open(splitFECVolumePath(archivePath, j))
		if err != nil {
			continue
		}
		var hdrBuf [FECHeaderSize]byte
		if _, err := io.ReadFull(f, hdrBuf[:]); err != nil {
			_ = f.Close()
			continue
		}
		hdr, err := ParseFECHeader(hdrBuf[:])
		if err != nil {
			_ = f.Close()
			continue
		}
		if shardSize == 0 {
			shardSize = hdr.ShardSize
		} else if hdr.ShardSize != shardSize {
			_ = f.Close()
			continue
		}
		parityFiles[j] = f
	}
	defer func() {
		for _, f := range parityFiles {
			if f != nil {
				_ = f.Close()
			}
		}
	}()

	if shardSize == 0 {
		return false, 0, ErrFECCorrupted
	}

	s := int(shardSize)
	volumeCount := len(volumeLengths)
	numBatches := max((volumeCount+int(k)-1)/int(k), 1)
	allValid := true
	reconstructedVols := 0

	var parityStripeIdx uint64
	for b := range numBatches {
		batchStart := b * int(k)
		batchEnd := min(batchStart+int(k), volumeCount)
		var batchMaxLen uint64
		for idx := batchStart; idx < batchEnd; idx++ {
			if volumeLengths[idx] > batchMaxLen {
				batchMaxLen = volumeLengths[idx]
			}
		}
		numStripes := uint64(0)
		if batchMaxLen > 0 {
			numStripes = (batchMaxLen + uint64(s) - 1) / uint64(s)
		}

		// Identify damaged/missing data volumes in this batch.
		volFiles := make([]*os.File, int(k))
		missingInBatch := make(map[int]bool)
		for i := range int(k) {
			volIdx := batchStart + i
			if volIdx >= volumeCount {
				continue
			}
			if damagedVolumes[volIdx] {
				missingInBatch[i] = true
				continue
			}
			vp := splitVolumePath(archivePath, uint32(volIdx))
			info, err := os.Stat(vp)
			if err != nil || uint64(info.Size()) != volumeLengths[volIdx] {
				missingInBatch[i] = true
				continue
			}
			vf, err := os.Open(vp)
			if err != nil {
				missingInBatch[i] = true
				continue
			}
			volFiles[i] = vf
		}

		var repairOut map[int]*os.File
		if repair && len(missingInBatch) > 0 {
			repairOut = make(map[int]*os.File)
			for i := range missingInBatch {
				volIdx := batchStart + i
				f, err := os.Create(splitVolumePath(archivePath, uint32(volIdx)) + ".tmp_repair")
				if err != nil {
					for _, rf := range repairOut {
						_ = rf.Close()
					}
					for _, vf := range volFiles {
						if vf != nil {
							_ = vf.Close()
						}
					}
					return false, reconstructedVols, err
				}
				repairOut[i] = f
			}
		}

		shards := make([][]byte, int(k)+int(m))
		for st := range numStripes {
			off := int64(st * uint64(s))
			parityOff := int64(FECHeaderSize) + int64((parityStripeIdx+st)*uint64(s))

			for i := range int(k) {
				volIdx := batchStart + i
				if volIdx >= volumeCount {
					shards[i] = make([]byte, s)
					continue
				}
				if missingInBatch[i] {
					shards[i] = nil
					continue
				}
				buf := make([]byte, s)
				vLen := volumeLengths[volIdx]
				if uint64(off) < vLen {
					toRead := min(uint64(s), vLen-uint64(off))
					if _, err := volFiles[i].ReadAt(buf[:toRead], off); err != nil {
						shards[i] = nil
						continue
					}
				}
				shards[i] = buf
			}

			for j := range int(m) {
				if parityFiles[j] == nil {
					shards[int(k)+j] = nil
					continue
				}
				buf := make([]byte, s)
				if _, err := parityFiles[j].ReadAt(buf, parityOff); err != nil {
					shards[int(k)+j] = nil
					continue
				}
				shards[int(k)+j] = buf
			}

			if len(missingInBatch) > 0 {
				allValid = false
				if !repair {
					continue
				}
				if err := enc.ReconstructData(shards); err != nil {
					for _, rf := range repairOut {
						_ = rf.Close()
					}
					for _, vf := range volFiles {
						if vf != nil {
							_ = vf.Close()
						}
					}
					return false, reconstructedVols, fmt.Errorf("%w: %v", ErrTooManyMissingShards, err)
				}
				for i, rf := range repairOut {
					volIdx := batchStart + i
					vLen := volumeLengths[volIdx]
					if uint64(off) < vLen {
						toWrite := min(uint64(s), vLen-uint64(off))
						if _, err := rf.Write(shards[i][:toWrite]); err != nil {
							return false, reconstructedVols, err
						}
					}
				}
			} else {
				ok, err := enc.Verify(shards)
				if err != nil || !ok {
					allValid = false
					if !repair {
						continue
					}
					// Probe which shard in this stripe suffered bit-rot.
					_, err := repairStripeWithProbe(enc, shards, nil, int(k), int(m), nil)
					if err != nil {
						return false, reconstructedVols, err
					}
					// Mark repaired data volumes by writing full recovered volumes if needed.
					// Note: caller's chunk-level verify normally marks damagedVolumes[volIdx] = true first.
				}
			}
		}

		for _, vf := range volFiles {
			if vf != nil {
				_ = vf.Close()
			}
		}
		for i, rf := range repairOut {
			_ = rf.Close()
			volIdx := batchStart + i
			target := splitVolumePath(archivePath, uint32(volIdx))
			if err := os.Rename(target+".tmp_repair", target); err != nil {
				return false, reconstructedVols, err
			}
			reconstructedVols++
		}
		parityStripeIdx += numStripes
	}

	return allValid, reconstructedVols, nil
}
