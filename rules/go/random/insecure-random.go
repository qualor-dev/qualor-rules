package randomness

import (
	crand "crypto/rand"
	"math/big"
	"math/rand"
	mrand "math/rand"
	randv2 "math/rand/v2"

	"example.com/other/rng"
)

func GenerateTokenV1() int {
	// ruleid: go.insecure-random
	return rand.Intn(1000000)
}

func GenerateZeroArgIntV1() int {
	// ruleid: go.insecure-random
	return rand.Int()
}

func GenerateMoreV1(buf []byte, items []string) {
	// ruleid: go.insecure-random
	_ = rand.Int31()
	// ruleid: go.insecure-random
	_ = rand.Int31n(100)
	// ruleid: go.insecure-random
	_ = rand.Int63()
	// ruleid: go.insecure-random
	_ = rand.Int63n(1000)
	// ruleid: go.insecure-random
	_ = rand.Uint32()
	// ruleid: go.insecure-random
	_ = rand.Uint64()
	// ruleid: go.insecure-random
	_ = rand.Float32()
	// ruleid: go.insecure-random
	_ = rand.Float64()
	// ruleid: go.insecure-random
	_ = rand.ExpFloat64()
	// ruleid: go.insecure-random
	_ = rand.NormFloat64()
	// ruleid: go.insecure-random
	_ = rand.Perm(len(items))
	// ruleid: go.insecure-random
	rand.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
	// ruleid: go.insecure-random
	_, _ = rand.Read(buf)
	// ruleid: go.insecure-random
	_, _ = mrand.Read(buf)
}

func LocalGeneratorV1(seed int64) int {
	// ruleid: go.insecure-random
	r := rand.New(
		// ok: go.insecure-random
		rand.NewSource(seed),
	)
	return r.Intn(100)
}

func StandaloneSourceV1(seed int64) int64 {
	// ruleid: go.insecure-random
	src := rand.NewSource(seed)
	return src.Int63()
}

func TypedRandParamV1(r *rand.Rand) int {
	// ruleid: go.insecure-random
	_ = rand.NewZipf(r, 1.1, 1.0, 100)
	// ruleid: go.insecure-random
	return r.Intn(64)
}

func GenerateV2(items []string) {
	// ruleid: go.insecure-random
	_ = randv2.Int()
	// ruleid: go.insecure-random
	_ = randv2.IntN(100)
	// ruleid: go.insecure-random
	_ = randv2.Int32()
	// ruleid: go.insecure-random
	_ = randv2.Int32N(100)
	// ruleid: go.insecure-random
	_ = randv2.Int64()
	// ruleid: go.insecure-random
	_ = randv2.Int64N(100)
	// ruleid: go.insecure-random
	_ = randv2.Uint()
	// ruleid: go.insecure-random
	_ = randv2.UintN(100)
	// ruleid: go.insecure-random
	_ = randv2.Uint32()
	// ruleid: go.insecure-random
	_ = randv2.Uint32N(100)
	// ruleid: go.insecure-random
	_ = randv2.Uint64()
	// ruleid: go.insecure-random
	_ = randv2.Uint64N(100)
	// ruleid: go.insecure-random
	_ = randv2.N(100)
	// ruleid: go.insecure-random
	_ = randv2.Float32()
	// ruleid: go.insecure-random
	_ = randv2.Float64()
	// ruleid: go.insecure-random
	_ = randv2.ExpFloat64()
	// ruleid: go.insecure-random
	_ = randv2.NormFloat64()
	// ruleid: go.insecure-random
	_ = randv2.Perm(len(items))
	// ruleid: go.insecure-random
	randv2.Shuffle(len(items), func(i, j int) { items[i], items[j] = items[j], items[i] })
}

func LocalGeneratorsV2(seed [32]byte) {
	// ruleid: go.insecure-random
	r1 := randv2.New(
		// ok: go.insecure-random
		randv2.NewPCG(1, 2),
	)
	_ = r1
	// ruleid: go.insecure-random
	r2 := randv2.New(
		// ok: go.insecure-random
		randv2.NewChaCha8(seed),
	)
	_ = r2
	// ruleid: go.insecure-random
	src1 := randv2.NewPCG(1, 2)
	_ = src1
	// ruleid: go.insecure-random
	src2 := randv2.NewChaCha8(seed)
	_ = src2
}

func TypedSourcesV2(c *randv2.ChaCha8, p *randv2.PCG, buf []byte) uint64 {
	// ruleid: go.insecure-random
	_, _ = c.Read(buf)
	// ruleid: go.insecure-random
	return p.Uint64()
}

// --- Safe uses: crypto/rand and look-alikes (ok:) ---

func CryptoRandSafe(buf []byte) error {
	// ok: go.insecure-random
	n, err := crand.Int(crand.Reader, big.NewInt(1000))
	if err != nil {
		return err
	}
	_ = n
	// ok: go.insecure-random
	p, err := crand.Prime(crand.Reader, 256)
	if err != nil {
		return err
	}
	_ = p
	// ok: go.insecure-random
	_ = crand.Text()
	// ok: go.insecure-random
	_, err = crand.Reader.Read(buf)
	return err
}

type customGen struct{}

func (customGen) Intn(n int) int             { return n }
func (customGen) Float64() float64           { return 0.5 }
func (customGen) Read(p []byte) (int, error) { return len(p), nil }

func LookAlikes(buf []byte, g customGen) {
	// ok: go.insecure-random
	_ = g.Intn(10)
	// ok: go.insecure-random
	_ = g.Float64()
	// ok: go.insecure-random
	_, _ = g.Read(buf)
	// ok: go.insecure-random
	_ = rng.Intn(10)
	// ok: go.insecure-random
	_ = rng.New(nil)
	// String literals mentioning Read are not calls.
	// ok: go.insecure-random
	_ = "rand.Read(buf)"
	// ok: go.insecure-random
	_ = "mrand.Read(buf)"
}

// --- Known limits ---

func KnownLimits(buf []byte) {
	// A local variable that shadows the package name is taken for math/rand.
	{
		rand := customGen{}
		// todook: go.insecure-random
		_ = rand.Intn(10)
	}
	// When a file imports both crypto/rand and math/rand under explicit aliases,
	// the aliased crypto/rand.Read is matched alongside math/rand.Read.
	// todook: go.insecure-random
	_, _ = crand.Read(buf)
}
