//go:build !windows

package clientcore

func protectBytes(plain []byte) ([]byte, error) {
	return plain, nil
}

func unprotectBytes(data []byte) ([]byte, error) {
	return data, nil
}
