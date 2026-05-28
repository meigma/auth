package onboarding_test

import (
	"context"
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

type fakePrincipalFinder struct {
	findIDs   []string
	principal authkit.Principal
	err       error
}

func newFakePrincipalFinder() *fakePrincipalFinder {
	return &fakePrincipalFinder{
		principal: testPrincipal(),
	}
}

func (f *fakePrincipalFinder) FindPrincipal(
	ctx context.Context,
	id string,
) (authkit.Principal, error) {
	if err := ctx.Err(); err != nil {
		return authkit.Principal{}, err
	}

	f.findIDs = append(f.findIDs, id)
	if f.err != nil {
		return authkit.Principal{}, f.err
	}

	return f.principal, nil
}

type fakeIdentityLinker struct {
	requests []authkit.LinkIdentityRequest
	link     authkit.ExternalIdentity
	err      error
}

func newFakeIdentityLinker() *fakeIdentityLinker {
	return &fakeIdentityLinker{
		link: testLink(),
	}
}

func (f *fakeIdentityLinker) LinkIdentity(
	ctx context.Context,
	req authkit.LinkIdentityRequest,
) (authkit.ExternalIdentity, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ExternalIdentity{}, err
	}

	f.requests = append(f.requests, req)
	if f.err != nil {
		return authkit.ExternalIdentity{}, f.err
	}

	return f.link, nil
}

type fakeIdentityProvisioner struct {
	requests []authkit.ProvisionIdentityRequest
	result   authkit.ProvisionIdentityResult
	err      error
}

func newFakeIdentityProvisioner() *fakeIdentityProvisioner {
	return &fakeIdentityProvisioner{
		result: authkit.ProvisionIdentityResult{
			Principal: testPrincipal(),
			Link:      testLink(),
			Created:   true,
		},
	}
}

func (f *fakeIdentityProvisioner) ProvisionIdentity(
	ctx context.Context,
	req authkit.ProvisionIdentityRequest,
) (authkit.ProvisionIdentityResult, error) {
	if err := ctx.Err(); err != nil {
		return authkit.ProvisionIdentityResult{}, err
	}

	f.requests = append(f.requests, req)
	if f.err != nil {
		return authkit.ProvisionIdentityResult{}, f.err
	}

	return f.result, nil
}
