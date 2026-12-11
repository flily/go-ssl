package hash

type Info struct {
	Name       string
	Usage      Usage
	BlockSize  int
	OutputSize Range
	NewHash    func(size int, key []byte) (Hash, error)
	NewXOF     func(size int, key []byte) (XOF, error)
}

func (i *Info) CanHash() bool {
	return i.NewHash != nil
}

func (i *Info) CanXOF() bool {
	return i.NewXOF != nil
}

func (i *Info) Check() error {
	return nil
}

func RegisterNewAlgorithm(a Algorithm, info *Info) {
	if _, found := algorithmInfo[a]; found {
		panic("algorithm already registered")
	}

	for _, alg := range algorithmInfo {
		if alg.Name == info.Name {
			panic("hash already registered")
		}
	}

	algorithmInfo[a] = *info
}

func GetAlgorithms() []Algorithm {
	algs := make([]Algorithm, 0, len(algorithmInfo))

	for a := range algorithmInfo {
		algs = append(algs, a)
	}

	return algs
}
