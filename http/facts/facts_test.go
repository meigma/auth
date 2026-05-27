package facts_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/meigma/authkit"
	"github.com/meigma/authkit/http/facts"
)

func TestRequestFactHelpers(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://api.example.test/images/123", nil)
	req.Host = "api.example.test"
	req.RemoteAddr = "192.0.2.10:12345"
	req.Header.Set("X-Tenant-Id", "tenant-1")
	req.SetPathValue("imageID", "123")

	got := authkit.MergeFacts(
		facts.Method(req),
		facts.Host(req),
		facts.Path(req),
		facts.RemoteAddr(req),
		facts.Header(req, "X-Tenant-Id"),
		facts.PathValue(req, "imageID"),
	)

	assert.Equal(t, authkit.Facts{
		facts.MethodKey:                http.MethodPost,
		facts.HostKey:                  "api.example.test",
		facts.PathKey:                  "/images/123",
		facts.RemoteAddrKey:            "192.0.2.10:12345",
		facts.HeaderKey("X-Tenant-Id"): "tenant-1",
		facts.PathValueKey("imageID"):  "123",
	}, got)
}

func TestHelpersReturnNilForMissingRequest(t *testing.T) {
	assert.Nil(t, facts.Method(nil))
	assert.Nil(t, facts.Host(nil))
	assert.Nil(t, facts.Path(nil))
	assert.Nil(t, facts.RemoteAddr(nil))
	assert.Nil(t, facts.Header(nil, "X-Tenant-Id"))
	assert.Nil(t, facts.PathValue(nil, "imageID"))
}

func TestHelpersReturnNilForMissingNames(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/", nil)

	assert.Nil(t, facts.Header(req, ""))
	assert.Nil(t, facts.PathValue(req, ""))
}
