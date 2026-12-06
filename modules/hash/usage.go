package hash

type Usage int

const (
	_                  = iota
	UsageHash    Usage = 1 << (iota - 1) // Usage for standard hash functions, both fixed and variable length
	UsageXOF                             // Usage for extendable-output functions
	UsageKeyed                           // Usage for keyed hash functions
	UsageUnkeyed                         // Usage for unkeyed hash functions

	UsageUnkeyedHash = UsageHash | UsageUnkeyed
	UsageUnkeyedXOF  = UsageXOF | UsageUnkeyed
	UsageKeyedHash   = UsageHash | UsageKeyed
	UsageKeyedXOF    = UsageXOF | UsageKeyed
)

func (u Usage) CanHash() bool {
	return u&UsageHash != 0
}

func (u Usage) CanXOF() bool {
	return u&UsageXOF != 0
}

func (u Usage) CanKeyed() bool {
	return u&UsageKeyed != 0
}

func (u Usage) CanUnkeyed() bool {
	return u&UsageUnkeyed != 0
}

func (u Usage) IsKeyRequired() bool {
	return (u&UsageKeyed) != 0 && (u&UsageUnkeyed) == 0
}
