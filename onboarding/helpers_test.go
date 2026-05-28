package onboarding_test

import (
	"errors"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/onboarding"
)

const (
	testPrincipalID   = "principal_1"
	testProvider      = "passkey"
	testSubject       = "user-handle-1"
	testPrincipalName = "Test User"
	testRoleID        = "reader"
)

var errLinkConflict = errors.New("identity already linked to another principal")

func verifiedIdentity() authkit.Identity {
	return authkit.Identity{
		Provider:     testProvider,
		Subject:      testSubject,
		CredentialID: "credential_1",
	}
}

func testPrincipal() authkit.Principal {
	return authkit.Principal{
		ID:          testPrincipalID,
		Kind:        authkit.PrincipalKindUser,
		DisplayName: testPrincipalName,
	}
}

func testLink() authkit.ExternalIdentity {
	return authkit.ExternalIdentity{
		Provider:    testProvider,
		Subject:     testSubject,
		PrincipalID: testPrincipalID,
	}
}

func attachRequest() onboarding.AttachIdentityRequest {
	return onboarding.AttachIdentityRequest{
		Identity:    verifiedIdentity(),
		PrincipalID: testPrincipalID,
	}
}

func provisionRequest() authkit.ProvisionIdentityRequest {
	return authkit.ProvisionIdentityRequest{
		Identity: verifiedIdentity(),
		Principal: authkit.CreatePrincipalRequest{
			Kind:        authkit.PrincipalKindUser,
			DisplayName: testPrincipalName,
		},
		InitialRoleIDs: []string{testRoleID},
	}
}
