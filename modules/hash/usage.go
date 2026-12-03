package hash

type Usage int

const (
	_                          = iota
	UsageFixedLengthHash Usage = 1 << (iota - 1)
	UsageVariableLengthHash
	UsageXOF
	UsageKeyedHash

	// UsageHash is alias for UsageFixedLengthHash
	UsageHash Usage = UsageFixedLengthHash
)

func (u Usage) CanFixedLengthHash() bool {
	return u&UsageFixedLengthHash != 0
}

func (u Usage) CanVariableLengthHash() bool {
	return u&UsageVariableLengthHash != 0
}

func (u Usage) CanXOF() bool {
	return u&UsageXOF != 0
}

func (u Usage) CanKeyedHash() bool {
	return u&UsageKeyedHash != 0
}
