package voip

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math/big"

	"github.com/teamgram/proto/mtproto"
)

// This is the same public 2048-bit safe-prime group as the MTProto gateway.
// Clients generate their own private exponents and verify the shared key.
const dhPrimeHex = "c71caeb9c6b1c9048e6c522f70f13f73980d40238e3e21c14934d037563d930f" +
	"48198a0aa7c14058229493d22530f4dbfa336f6e0ac925139543aed44cce7c37" +
	"20fd51f69458705ac68cd4fe6b6b13abdc9746512969328454f18faf8c595f64" +
	"2477fe96bb2a941d5bcd1d4ac8cc49880708fa9b378e3c4f3a9060bee67cf9a4" +
	"a4a695811051907e162753b56b0f6b410dba74d8a84b2a14b3144e0ef1284754" +
	"fd17ed950d5965b4b9dd46582db1178d169c6bc465b0d6ff9ca3928fef5b9ae4" +
	"e418fc15e83ebea0f87fa9ff5eed70050ded2849f47bf959d956850ce929851f" +
	"0d8115f635b105ee2e4e15d04b2454bf6f4fadf034b10403119cd8e3b92fcc5b"

var (
	dhPrime, _ = hex.DecodeString(dhPrimeHex)
	dhLower    = new(big.Int).Lsh(big.NewInt(1), 2048-64)
	dhUpper    = new(big.Int).Sub(new(big.Int).SetBytes(dhPrime), dhLower)
)

func validPublic(value []byte) bool {
	if len(value) == 0 || len(value) > 256 {
		return false
	}
	n := new(big.Int).SetBytes(value)
	return n.Cmp(dhLower) >= 0 && n.Cmp(dhUpper) <= 0
}

func (s *Server) MessagesGetDhConfig(ctx context.Context, in *mtproto.TLMessagesGetDhConfig) (*mtproto.Messages_DhConfig, error) {
	if _, err := authenticatedDevice(ctx); err != nil {
		return nil, err
	}
	if in.GetRandomLength() < 0 || in.GetRandomLength() > 1024 {
		return nil, mtproto.ErrRandomLengthInvalid
	}
	random := make([]byte, in.GetRandomLength())
	if _, err := rand.Read(random); err != nil {
		return nil, mtproto.ErrInternalServerError
	}
	const version = 1
	if in.GetVersion() == version {
		return mtproto.MakeTLMessagesDhConfigNotModified(&mtproto.Messages_DhConfig{Random: random}).To_Messages_DhConfig(), nil
	}
	return mtproto.MakeTLMessagesDhConfig(&mtproto.Messages_DhConfig{G: 3, P: dhPrime, Version: version, Random: random}).To_Messages_DhConfig(), nil
}
