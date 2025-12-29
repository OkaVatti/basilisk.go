package encrypto

// Serpent-like S-boxes (kept identical)
var serpentBox = [8][16]byte{
	{3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12},
	{15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4},
	{8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2},
	{0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14},
	{1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13},
	{15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1},
	{7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0},
	{1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6},
}

func SerpentTransform(data []byte, key []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	result := make([]byte, len(data))
	if len(key) == 0 {
		copy(result, data)
		return result
	}
	keyLen := len(key)
	for i, b := range data {
		sidx := i % 8
		k := key[i%keyLen]
		x := b ^ k
		hi := (x >> 4) & 0x0F
		lo := x & 0x0F
		result[i] = (serpentBox[sidx][hi] << 4) | serpentBox[sidx][lo]
	}
	return result
}
