// Package s3test is an in-memory, path-style S3 server for tests (put, ListObjectsV2, delete).
// It checks that requests are signed, not the signature itself: test/integration.sh does that against a real S3 server.
package s3test

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/specnet-io/specnet-account-manager/internal/s3"
)

// Fake is a running fake bucket.
type Fake struct {
	Server  *httptest.Server
	Bucket  string
	mu      sync.Mutex
	objects map[string][]byte
	Fail    bool // answer every request with 500
}

// New starts a fake for bucket and returns it with a client.
func New(t *testing.T, bucket string) (*Fake, *s3.Client) {
	f := &Fake{Bucket: bucket, objects: map[string][]byte{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Server.Close)
	c, err := s3.New(s3.Config{Endpoint: f.Server.URL, Region: "us-east-1", Bucket: bucket, AccessKey: "AK", SecretKey: "SK", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	return f, c
}

// Keys lists stored keys, sorted.
func (f *Fake) Keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for k := range f.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Get returns an object.
func (f *Fake) Get(key string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.objects[key]
}

func (f *Fake) serve(w http.ResponseWriter, r *http.Request) {
	if f.Fail {
		http.Error(w, "<Error><Code>InternalError</Code><Message>fake failure</Message></Error>", 500)
		return
	}
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") || r.Header.Get("X-Amz-Content-Sha256") == "" {
		http.Error(w, "<Error><Code>AccessDenied</Code><Message>unsigned</Message></Error>", 403)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(path, "/")
	if bucket != f.Bucket {
		http.Error(w, "<Error><Code>NoSuchBucket</Code><Message>no</Message></Error>", 404)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPut && key != "":
		b, _ := io.ReadAll(r.Body)
		f.objects[key] = b
	case r.Method == http.MethodDelete && key != "":
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		type obj struct {
			Key  string `xml:"Key"`
			Size int    `xml:"Size"`
		}
		var res struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []obj    `xml:"Contents"`
		}
		prefix := r.URL.Query().Get("prefix")
		for k, v := range f.objects {
			if strings.HasPrefix(k, prefix) {
				res.Contents = append(res.Contents, obj{k, len(v)})
			}
		}
		b, _ := xml.Marshal(res)
		w.Write(b)
	default:
		http.Error(w, "unsupported", 400)
	}
}
