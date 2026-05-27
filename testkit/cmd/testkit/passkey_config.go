package main

import (
	"fmt"
	"net"
	"strings"

	"github.com/meigma/authkit/proof/passkey"
	"github.com/meigma/authkit/testkit/internal/authflow"
)

const (
	passkeyRPIDEnv        = "TESTKIT_PASSKEY_RP_ID"
	passkeyRPOriginsEnv   = "TESTKIT_PASSKEY_RP_ORIGINS"
	passkeyRPDisplayEnv   = "TESTKIT_PASSKEY_RP_DISPLAY_NAME"
	wildcardIPv4Address   = "0.0.0.0"
	wildcardIPv6Address   = "::"
	defaultPasskeyAddress = "http://localhost:8080" // #nosec G101 -- passkey relying-party metadata, not credentials.
)

func passkeyConfigFromEnv(addr string, getenv func(string) string) (passkey.Config, error) {
	config := authflow.DefaultPasskeyConfig()
	if rpID := strings.TrimSpace(getenv(passkeyRPIDEnv)); rpID != "" {
		config.RPID = rpID
	}
	if displayName := strings.TrimSpace(getenv(passkeyRPDisplayEnv)); displayName != "" {
		config.RPDisplayName = displayName
	}

	origins, err := optionalCSV(getenv, passkeyRPOriginsEnv)
	if err != nil {
		return passkey.Config{}, err
	}
	if len(origins) > 0 {
		config.RPOrigins = origins

		return config, nil
	}

	origin, err := passkeyOriginFromAddr(addr)
	if err != nil {
		return passkey.Config{}, err
	}
	config.RPOrigins = []string{origin}

	return config, nil
}

func passkeyOriginFromAddr(addr string) (string, error) {
	addr = strings.TrimSpace(addr)
	if addr == "" || addr == defaultAddr {
		return defaultPasskeyAddress, nil
	}
	if strings.HasPrefix(addr, ":") {
		return "http://localhost" + addr, nil
	}

	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", fmt.Errorf(
			"testkit: cannot derive passkey origin from %s=%q; set %s",
			addrEnv,
			addr,
			passkeyRPOriginsEnv,
		)
	}
	if host == "" || host == wildcardIPv4Address || host == wildcardIPv6Address {
		host = "localhost"
	}

	return "http://" + net.JoinHostPort(host, port), nil
}
