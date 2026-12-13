package digest

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/flily/go-ssl/common/clicontext"
	"github.com/flily/go-ssl/common/cliutils"
	"github.com/flily/go-ssl/hash"
)

func doFileHash(filename string, algo hash.Algorithm, opt *hash.HashOption) error {
	fd, err := cliutils.CLIReadFile(filename)
	if err != nil {
		return err
	}

	defer func() {
		_ = fd.Close()
	}()

	hasher, err := algo.NewHashWith(opt)
	if err != nil {
		return err
	}

	buffer := make([]byte, 1024*100)
	for {
		var n int
		n, err = fd.Read(buffer)
		if err != nil {
			break
		}

		if n > 0 {
			_, _ = hasher.Write(buffer[:n])
		}
	}

	if errors.Is(err, io.EOF) {
		err = nil
	}

	if err == nil {
		checksum := hasher.Sum(nil)
		if filename == "-" {
			fmt.Printf("%x\n", checksum)
		} else {
			fmt.Printf("%s(%s)= %x\n",
				strings.ToUpper(algo.Info().Name), filename, checksum)
		}
	}

	return err
}

func doFileXOF(filename string, algo hash.Algorithm, opt *hash.HashOption) error {
	fd, err := cliutils.CLIReadFile(filename)
	if err != nil {
		return err
	}

	defer func() {
		_ = fd.Close()
	}()

	xof, err := algo.NewXOFWith(opt)
	if err != nil {
		return err
	}

	buffer := make([]byte, 1024*100)
	for {
		var n int
		n, err = fd.Read(buffer)
		if err != nil {
			break
		}

		if n > 0 {
			_, _ = xof.Write(buffer[:n])
		}
	}

	if errors.Is(err, io.EOF) {
		err = nil
	}

	if err == nil {
		result := make([]byte, opt.OutputSize)
		_, _ = xof.Read(result)

		if filename == "-" {
			fmt.Printf("%x\n", result)
		} else {
			fmt.Printf("%s(%s)= %x\n",
				strings.ToUpper(algo.Info().Name), filename, result)
		}
	}

	return err
}

func checkHash(algo hash.Algorithm, opt *hash.HashOption) error {
	info := algo.Info()
	usage := info.Usage

	if !usage.CanHash() {
		return fmt.Errorf("%s does not support hash", info.Name)
	}

	if usage.IsKeyRequired() && !opt.HashKey() {
		return fmt.Errorf("%s requires a key, use -key to specify", info.Name)

	} else if !usage.CanKeyed() && opt.HashKey() {
		return fmt.Errorf("%s does not support keyed hash", info.Name)
	}

	if info.OutputSize.IsFixed() && opt.IsOutputSizeSpecified() {
		if !info.OutputSize.Contains(opt.OutputSize) {
			return fmt.Errorf("%s does not support output size %d, expect %v", info.Name, opt.OutputSize, info.OutputSize)
		}
	}

	if !info.OutputSize.IsFixed() {
		if !opt.IsOutputSizeSpecified() {
			return fmt.Errorf("%s requires an output size to be specified, use -size to specify", info.Name)

		} else if !info.OutputSize.Contains(opt.OutputSize) {
			return fmt.Errorf("%s does not support output size %d, expect %v", info.Name, opt.OutputSize, info.OutputSize)
		}
	}

	_, err := algo.NewHashWith(opt)
	if err != nil {
		return err
	}

	return nil
}

func checkXOF(algo hash.Algorithm, opt *hash.HashOption) error {
	info := algo.Info()
	usage := info.Usage

	if !usage.CanXOF() {
		return fmt.Errorf("%s does not support XOF", info.Name)
	}

	if usage.IsKeyRequired() && !opt.HashKey() {
		return fmt.Errorf("%s requires a key, use -key to specify", info.Name)

	} else if !usage.CanKeyed() && opt.HashKey() {
		return fmt.Errorf("%s does not support keyed XOF", info.Name)
	}

	if !opt.IsOutputSizeSpecified() {
		return fmt.Errorf("%s requires an output size to be specified, use -size to specify", info.Name)
	}

	if !info.OutputSize.Contains(opt.OutputSize) {
		return fmt.Errorf("%s does not support output size %d, expect %v", info.Name, opt.OutputSize, info.OutputSize)
	}

	_, err := algo.NewXOFWith(opt)
	if err != nil {
		return err
	}

	return nil
}

func checkAlgorithm(algo hash.Algorithm, opt *hash.HashOption, xof bool) error {
	if xof {
		return checkXOF(algo, opt)
	} else {
		return checkHash(algo, opt)
	}
}

func algoHandler(array *[]string, name string) func(string) error {
	return func(_ string) error {
		*array = append(*array, name)
		return nil
	}
}

func Main(ctx *clicontext.CommandContext) error {
	set := flag.NewFlagSet("digest", flag.ExitOnError)
	key := set.String("key", "", "a hex string used as keyed hash")
	size := set.Int("size", -1, "output size in bytes")
	xof := set.Bool("xof", false, "use extendable-output function")

	algorithms := make([]string, 0, len(algorithmMap))
	for name := range algorithmMap {
		set.BoolFunc(name, fmt.Sprintf("use %s algorithm", name),
			algoHandler(&algorithms, name))
	}

	err := ctx.Parse(set)
	if err != nil {
		return err
	}

	if len(algorithms) > 1 {
		fmt.Printf("gossl:Error: only one algorithm can be specified, got: %s\n",
			strings.Join(algorithms, ", "))
	}

	hashAlgo := hash.SHA256
	if len(algorithms) > 0 {
		hashAlgo = algorithmMap[algorithms[0]]
	}

	opt := hash.DefaultHashOption()
	if len(*key) > 0 {
		keyBytes, err := hex.DecodeString(*key)
		if err != nil {
			panic("invalid key: " + err.Error())
		}

		opt.WithKey(keyBytes)
	}

	if *size > 0 {
		opt.WithSize(*size)
	}

	if err := checkAlgorithm(hashAlgo, opt, *xof); err != nil {
		return err
	}

	fileList := cliutils.CLIFileList(set.Args())
	for _, filename := range fileList {
		var err error
		if *xof {
			err = doFileXOF(filename, hashAlgo, opt)
		} else {
			err = doFileHash(filename, hashAlgo, opt)
		}
		if err != nil {
			fmt.Printf("error: %s\n", err)
		}
	}

	return nil
}
