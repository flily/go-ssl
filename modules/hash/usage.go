package hash

type Usage int

const (
	_                    = iota
	UsageHash      Usage = 1 << (iota - 1) // Usage for standard hash functions, both fixed and variable length
	UsageKeyedHash                         // Usage for keyed hash functions
	UsageXOF                               // Usage for extendable-output functions
)

func (u Usage) CanHash() bool {
	return u&UsageHash != 0
}

func (u Usage) CanXOF() bool {
	return u&UsageXOF != 0
}

func (u Usage) CanKeyedHash() bool {
	return u&UsageKeyedHash != 0
}
