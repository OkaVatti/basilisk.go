package encrypto

// Serpent S-boxes (8 different boxes for confusion)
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

// Inverse S-boxes for decryption
var serpentInvBox = [8][16]byte{
	{13, 3, 11, 0, 10, 6, 5, 12, 1, 14, 4, 7, 15, 9, 8, 2},
	{5, 8, 2, 14, 15, 6, 12, 3, 11, 4, 7, 9, 1, 13, 10, 0},
	{12, 9, 15, 4, 11, 14, 1, 2, 0, 3, 6, 13, 5, 8, 10, 7},
	{0, 9, 10, 7, 11, 14, 6, 13, 3, 5, 12, 2, 4, 8, 15, 1},
	{5, 0, 8, 3, 10, 9, 7, 14, 2, 12, 11, 6, 4, 15, 13, 1},
	{8, 15, 2, 9, 4, 1, 13, 14, 11, 6, 5, 3, 7, 12, 10, 0},
	{15, 10, 1, 13, 5, 3, 6, 0, 4, 9, 14, 7, 2, 12, 8, 11},
	{3, 0, 6, 13, 9, 14, 15, 8, 5, 12, 11, 7, 10, 1, 4, 2},
}

// SerpentTransform applies Serpent S-box substitution with key mixing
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

// SerpentInverseTransform reverses the Serpent transformation
func SerpentInverseTransform(data []byte, key []byte) []byte {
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
		hi := (b >> 4) & 0x0F
		lo := b & 0x0F
		x := (serpentInvBox[sidx][hi] << 4) | serpentInvBox[sidx][lo]
		k := key[i%keyLen]
		result[i] = x ^ k
	}
	return result
}

// SerpentRounds applies multiple rounds of Serpent transform for increased security
func SerpentRounds(data []byte, key []byte, rounds int) []byte {
	result := data
	for i := 0; i < rounds; i++ {
		result = SerpentTransform(result, key)
		// Rotate key for each round
		if len(key) > 0 {
			rotated := make([]byte, len(key))
			for j := range key {
				rotated[j] = key[(j+i+1)%len(key)]
			}
			key = rotated
		}
	}
	return result
}

// SerpentInverseRounds reverses multiple rounds
func SerpentInverseRounds(data []byte, key []byte, rounds int) []byte {
	// Build key schedule in reverse
	keys := make([][]byte, rounds)
	keys[0] = key
	for i := 1; i < rounds; i++ {
		rotated := make([]byte, len(key))
		for j := range key {
			rotated[j] = keys[i-1][(j+i)%len(keys[i-1])]
		}
		keys[i] = rotated
	}

	result := data
	for i := rounds - 1; i >= 0; i-- {
		result = SerpentInverseTransform(result, keys[i])
	}
	return result
}
