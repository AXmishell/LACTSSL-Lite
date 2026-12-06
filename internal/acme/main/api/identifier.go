package api

import (
	"cmp"
	"encoding/base64"
	"net"
	"slices"

	"lactssl/internal/acme/main"
)

func createIdentifiers(domains []string, challengeType string) []acme.Identifier {
	seen := make(map[string]struct{}, len(domains))

	var identifiers []acme.Identifier

	for _, domain := range domains {
		if _, ok := seen[domain]; ok {
			continue
		}

		ident := acme.Identifier{Value: domain, Type: "dns"}

		if net.ParseIP(domain) != nil {
			ident.Type = "ip"
		} else {
			// 零信等 CA 通过 identifier 上的 challengeType 扩展选择
			// CNAME 验证；标准 ACME 服务端会忽略该字段。
			ident.ChallengeType = challengeType
		}

		identifiers = append(identifiers, ident)

		seen[domain] = struct{}{}
	}

	return identifiers
}

// sameIdentifiers reports whether two identifier slices contain the same
// identifiers, ignoring order and duplicates.
func sameIdentifiers(a, b []acme.Identifier) bool {
	left := uniqueSortedIdentifiers(a)
	right := uniqueSortedIdentifiers(b)

	return slices.EqualFunc(left, right, func(x, y acme.Identifier) bool {
		return compareIdentifier(x, y) == 0
	})
}

func uniqueSortedIdentifiers(identifiers []acme.Identifier) []acme.Identifier {
	cloned := slices.Clone(identifiers)

	slices.SortStableFunc(cloned, compareIdentifier)

	return slices.CompactFunc(cloned, func(x, y acme.Identifier) bool {
		return compareIdentifier(x, y) == 0
	})
}

func compareIdentifier(left, right acme.Identifier) int {
	return cmp.Or(
		cmp.Compare(left.Type, right.Type),
		cmp.Compare(left.Value, right.Value),
	)
}

func base64RawURL(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}
