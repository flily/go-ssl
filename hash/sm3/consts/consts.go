package consts

const (
	SM3OutputSize     = 32 // 256 bits
	SM3BlockSize      = 64 // 512 bits
	SM3PaddingMaxSize = 64 - 8 - 1

	ConstHighOneByte        = 0x80
	TjSmall          uint32 = 0x79cc4519
	TjBig            uint32 = 0x7a879d8a
)

var (
	IV = [SM3OutputSize / 4]uint32{
		0x7380166f,
		0x4914b2b9,
		0x172442d7,
		0xda8a0600,
		0xa96f30bc,
		0x163138aa,
		0xe38dee4d,
		0xb0fb0e4e,
	}
)
