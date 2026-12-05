package vm

import (
	byteorder "encoding/binary"
	"fmt"
)

// EncryptLivePayload reproduces the recovered ips.js runtime module's byte
// transform. It accepts byte sequences, not arbitrary JavaScript objects with
// getters or coercion hooks. This primitive does not construct a request body.
//
// The original uses signed >>5 in its 32-round block routine, encrypts the IV
// as the first block, and selects subsequent blocks from a five-entry queue.
// Its module input SHA-256 is
// 19fe8f18d919b1b13b1abe5e7c805c00639ef81a54b5e4eba6407a88a1396c38.
func EncryptLivePayload(key, iv, message []byte) ([]byte, error) {
	words, err := liveCipherKey(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != 8 {
		return nil, fmt.Errorf("iv must be 64-bit")
	}
	// The length block is a pair of 32-bit words; reject lengths that cannot
	// be represented rather than silently wrapping them.
	if uint64(len(message)) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("message length exceeds 32-bit length block")
	}
	blocks := len(message) / 8
	if len(message)%8 != 0 {
		blocks++
	}
	if blocks > int(^uint(0)>>1)/8-2 {
		return nil, fmt.Errorf("cipher output length overflows int")
	}
	out := make([]byte, 8*(blocks+2))
	previous := liveCipherBlock(words, liveCipherRead(iv, 0), false)
	liveCipherWrite(out, 0, previous)
	queue := [][2]int32{{0, int32(uint32(len(message)))}}
	next := 0
	for len(queue) < 5 && next < blocks {
		queue = append(queue, liveCipherRead(message, next))
		next++
	}
	index, outputIndex := 0, 1
	for len(queue) != 0 {
		// JavaScript adds as Number before applying remainder. In particular,
		// index+previous[0] must not overflow a signed 32-bit intermediate.
		index = liveCipherIndex(index, previous[0], len(queue))
		block := queue[index]
		block[0] ^= previous[0]
		block[1] ^= previous[1]
		previous = liveCipherBlock(words, block, false)
		liveCipherWrite(out, outputIndex, previous)
		outputIndex++
		if next < blocks {
			queue[index] = liveCipherRead(message, next)
			next++
		} else {
			queue = append(queue[:index], queue[index+1:]...)
		}
	}
	return out, nil
}

// DecryptLivePayload is a derived inverse for offline analysis, not a function
// observed in the original module. The transform has no authentication tag;
// valid length and padding do not establish authenticity.
func DecryptLivePayload(key, ciphertext []byte) (iv, message []byte, err error) {
	words, err := liveCipherKey(key)
	if err != nil {
		return nil, nil, err
	}
	if len(ciphertext) < 16 || len(ciphertext)%8 != 0 {
		return nil, nil, fmt.Errorf("ciphertext must contain at least two whole blocks")
	}
	blocks := len(ciphertext)/8 - 2
	previous := liveCipherRead(ciphertext, 0)
	iv = make([]byte, 8)
	liveCipherWrite(iv, 0, liveCipherBlock(words, previous, true))
	message = make([]byte, blocks*8)
	// -1 names the length block; the other labels name plaintext blocks.
	queue := []int{-1}
	next := 0
	for len(queue) < 5 && next < blocks {
		queue = append(queue, next)
		next++
	}
	index := 0
	var length uint32
	for inputIndex := 1; len(queue) != 0; inputIndex++ {
		index = liveCipherIndex(index, previous[0], len(queue))
		current := liveCipherRead(ciphertext, inputIndex)
		plain := liveCipherBlock(words, current, true)
		plain[0] ^= previous[0]
		plain[1] ^= previous[1]
		if queue[index] == -1 {
			if plain[0] != 0 {
				return nil, nil, fmt.Errorf("invalid length block")
			}
			length = uint32(plain[1])
		} else {
			liveCipherWrite(message, queue[index], plain)
		}
		previous = current
		if next < blocks {
			queue[index] = next
			next++
		} else {
			queue = append(queue[:index], queue[index+1:]...)
		}
	}
	if (uint64(length)+7)/8 != uint64(blocks) {
		return nil, nil, fmt.Errorf("length block disagrees with ciphertext size")
	}
	for _, b := range message[int(length):] {
		if b != 0 {
			return nil, nil, fmt.Errorf("invalid final block padding")
		}
	}
	return iv, message[:int(length)], nil
}

func liveCipherKey(key []byte) ([4]int32, error) {
	var result [4]int32
	if len(key) != 16 {
		return result, fmt.Errorf("key must be 128-bit")
	}
	for i := range result {
		result[i] = int32(byteorder.BigEndian.Uint32(key[i*4:]))
	}
	return result, nil
}

func liveCipherRead(data []byte, index int) [2]int32 {
	var padded [8]byte
	copy(padded[:], data[index*8:])
	return [2]int32{int32(byteorder.BigEndian.Uint32(padded[:4])), int32(byteorder.BigEndian.Uint32(padded[4:]))}
}

func liveCipherWrite(data []byte, index int, block [2]int32) {
	byteorder.BigEndian.PutUint32(data[index*8:], uint32(block[0]))
	byteorder.BigEndian.PutUint32(data[index*8+4:], uint32(block[1]))
}

func liveCipherIndex(index int, previous int32, count int) int {
	result := int((int64(index) + int64(previous)) % int64(count))
	if result < 0 {
		result += count
	}
	return result
}

func liveCipherBlock(key [4]int32, block [2]int32, inverse bool) [2]int32 {
	const delta int32 = -1640531527
	left, right := block[0], block[1]
	var sum int32
	if inverse {
		// 32 additions modulo 2^32, rather than overflowing a Go constant.
		for range 32 {
			sum += delta
		}
		for range 32 {
			right -= (((left << 4) ^ (left >> 5)) + left) ^ (sum + key[(sum>>11)&3])
			sum -= delta
			left -= (((right << 4) ^ (right >> 5)) + right) ^ (sum + key[sum&3])
		}
	} else {
		for range 32 {
			left += (((right << 4) ^ (right >> 5)) + right) ^ (sum + key[sum&3])
			sum += delta
			right += (((left << 4) ^ (left >> 5)) + left) ^ (sum + key[(sum>>11)&3])
		}
	}
	return [2]int32{left, right}
}
