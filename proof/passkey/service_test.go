package passkey

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewServiceValidatesConfig(t *testing.T) {
	validConfig := testConfig()

	tests := []struct {
		name    string
		store   Store
		config  Config
		wantErr string
	}{
		{
			name:    "missing store",
			config:  validConfig,
			wantErr: "store is required",
		},
		{
			name:  "missing RP ID",
			store: newFakeStore(),
			config: Config{
				RPDisplayName: validConfig.RPDisplayName,
				RPOrigins:     validConfig.RPOrigins,
			},
			wantErr: "RP ID is required",
		},
		{
			name:  "missing RP display name",
			store: newFakeStore(),
			config: Config{
				RPID:      validConfig.RPID,
				RPOrigins: validConfig.RPOrigins,
			},
			wantErr: "RP display name is required",
		},
		{
			name:  "missing RP origins",
			store: newFakeStore(),
			config: Config{
				RPID:          validConfig.RPID,
				RPDisplayName: validConfig.RPDisplayName,
			},
			wantErr: "RP origins are required",
		},
		{
			name:  "blank RP origin",
			store: newFakeStore(),
			config: Config{
				RPID:          validConfig.RPID,
				RPDisplayName: validConfig.RPDisplayName,
				RPOrigins:     []string{""},
			},
			wantErr: "RP origin 0 is required",
		},
		{
			name:  "negative registration timeout",
			store: newFakeStore(),
			config: Config{
				RPID:                validConfig.RPID,
				RPDisplayName:       validConfig.RPDisplayName,
				RPOrigins:           validConfig.RPOrigins,
				RegistrationTimeout: -time.Second,
			},
			wantErr: "registration timeout must be positive",
		},
		{
			name:  "negative login timeout",
			store: newFakeStore(),
			config: Config{
				RPID:          validConfig.RPID,
				RPDisplayName: validConfig.RPDisplayName,
				RPOrigins:     validConfig.RPOrigins,
				LoginTimeout:  -time.Second,
			},
			wantErr: "login timeout must be positive",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, err := NewService(tt.store, tt.config)

			require.ErrorContains(t, err, tt.wantErr)
			assert.Nil(t, service)
		})
	}
}

func TestNewServiceAcceptsValidConfig(t *testing.T) {
	service, err := NewService(newFakeStore(), testConfig())

	require.NoError(t, err)
	assert.NotNil(t, service)
}

func TestNewServiceEnforcesDefaultCeremonyTimeouts(t *testing.T) {
	service, err := NewService(newFakeStore(), testConfig())
	require.NoError(t, err)

	registration, err := service.BeginRegistration(context.Background(), BeginRegistrationRequest{
		PrincipalID: testPrincipalID,
		Name:        "ada@example.test",
		DisplayName: "Ada Lovelace",
	})
	require.NoError(t, err)
	assert.Equal(t, int(defaultRegistrationTimeout.Milliseconds()), registration.Creation.Response.Timeout)
	assert.False(t, registration.SessionData.Expires.IsZero())

	login, err := service.BeginLogin(context.Background(), BeginLoginRequest{})
	require.NoError(t, err)
	assert.Equal(t, int(defaultLoginTimeout.Milliseconds()), login.Assertion.Response.Timeout)
	assert.False(t, login.SessionData.Expires.IsZero())
}

func TestNewServiceAcceptsCustomCeremonyTimeouts(t *testing.T) {
	const (
		registrationTimeout = 2 * time.Minute
		loginTimeout        = 90 * time.Second
	)
	config := testConfig()
	config.RegistrationTimeout = registrationTimeout
	config.LoginTimeout = loginTimeout
	service, err := NewService(newFakeStore(), config)
	require.NoError(t, err)

	registration, err := service.BeginRegistration(context.Background(), BeginRegistrationRequest{
		PrincipalID: testPrincipalID,
		Name:        "ada@example.test",
		DisplayName: "Ada Lovelace",
	})
	require.NoError(t, err)
	assert.Equal(t, int(registrationTimeout.Milliseconds()), registration.Creation.Response.Timeout)
	assert.False(t, registration.SessionData.Expires.IsZero())

	login, err := service.BeginLogin(context.Background(), BeginLoginRequest{})
	require.NoError(t, err)
	assert.Equal(t, int(loginTimeout.Milliseconds()), login.Assertion.Response.Timeout)
	assert.False(t, login.SessionData.Expires.IsZero())
}
